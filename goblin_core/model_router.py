"""Portable local and OpenAI-compatible model adapters for Goblin runtimes."""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx


class ModelRouterError(RuntimeError):
    pass


class ModelRouter:
    def __init__(
        self,
        *,
        provider: str = "external_mcp",
        base_url: str = "",
        model_name: str = "claude",
        api_key: str | None = None,
        timeout_seconds: float = 30.0,
        fast_model_name: str | None = None,
        deep_model_name: str | None = None,
        num_ctx: int = 2048,
        keep_alive: str = "30m",
        load_retries: int = 0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.provider = provider
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.fast_model_name = fast_model_name
        self.deep_model_name = deep_model_name
        self.num_ctx = num_ctx
        self.keep_alive = keep_alive
        self.load_retries = load_retries
        self.transport = transport

    def health_check(self) -> dict[str, Any]:
        if self.provider in {"external_mcp", "disabled"}:
            return {
                "provider": self.provider,
                "base_url": self.base_url,
                "model": self.model_name,
                "reachable": False,
                "configured": False,
                "reasoning_host": "external_mcp_client",
            }
        if self.provider in {"ollama_openai_compat", "openai_compat"}:
            payload = self._request("GET", self._models_path())
            return {
                "provider": self.provider,
                "base_url": self.base_url,
                "model": self.model_name,
                "reachable": True,
                "models": payload,
            }
        if self.provider == "ollama_native":
            payload = self._request("GET", "/api/tags")
            return {
                "provider": self.provider,
                "base_url": self.base_url,
                "model": self.model_name,
                "reachable": True,
                "models": payload,
            }
        raise ModelRouterError(f"Unsupported model provider: {self.provider}")

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        profile: str | None = None,
        response_format: dict[str, Any] | str | None = None,
        request_timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        selected_model = self._model_for_profile(profile)
        if self.provider in {"external_mcp", "disabled"}:
            raise ModelRouterError(
                "Embedded model routing is disabled; connect Claude or another frontier host through Goblin MCP."
            )
        if self.provider in {"ollama_openai_compat", "openai_compat"}:
            payload = self._request(
                "POST",
                self._chat_completions_path(),
                {
                    "model": selected_model,
                    "messages": messages,
                },
                retries=self.load_retries,
                timeout_seconds=request_timeout_seconds,
            )
            try:
                content = payload["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError) as exc:
                raise ModelRouterError("Model response did not include chat completion content") from exc
            return {"content": content, "raw": payload}

        if self.provider == "ollama_native":
            prompt = self._collapse_messages(messages)
            body: dict[str, Any] = {
                "model": selected_model,
                "prompt": prompt,
                "stream": False,
                "keep_alive": self.keep_alive,
                "options": {"num_ctx": self.num_ctx},
            }
            if response_format is not None:
                body["format"] = response_format
                # Planner/triage calls need compact structured decisions, not a
                # long hidden reasoning trace that can consume the loop budget.
                body["think"] = False
            payload = self._request(
                "POST",
                "/api/generate",
                body,
                retries=self.load_retries,
                timeout_seconds=request_timeout_seconds,
            )
            content = str(payload.get("response") or "")
            return {"content": content, "raw": payload}

        raise ModelRouterError(f"Unsupported model provider: {self.provider}")

    def chat_with_tools(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]],
        *,
        request_timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Return a native model tool decision without running any tool."""
        if not tools:
            raise ValueError("Offer at least one bounded tool")
        if self.provider in {"external_mcp", "disabled"}:
            raise ModelRouterError("Select a local or hosted model for tool decisions")
        body: dict[str, Any] = {
            "model": self._model_for_profile("tactical"),
            "messages": messages,
            "tools": tools,
            "stream": False,
        }
        if self.provider == "ollama_native":
            body.update({
                "think": False, "keep_alive": self.keep_alive,
                "options": {"num_ctx": self.num_ctx},
            })
            payload = self._request(
                "POST", "/api/chat", body, timeout_seconds=request_timeout_seconds,
            )
            message = payload.get("message") if isinstance(payload, dict) else None
        elif self.provider in {"ollama_openai_compat", "openai_compat"}:
            body.pop("stream")
            body["tool_choice"] = "auto"
            payload = self._request(
                "POST", self._chat_completions_path(), body,
                timeout_seconds=request_timeout_seconds,
            )
            try:
                message = payload["choices"][0]["message"]
            except (KeyError, IndexError, TypeError) as exc:
                raise ModelRouterError("Model response omitted the tool decision") from exc
        else:
            raise ModelRouterError(f"Unsupported model provider: {self.provider}")
        if not isinstance(message, dict):
            raise ModelRouterError("Model response omitted the tool decision")
        calls = message.get("tool_calls") or []
        if not isinstance(calls, list):
            raise ModelRouterError("Model tool calls must be a list")
        return {
            "content": message.get("content"),
            "tool_calls": calls,
            "raw": payload,
        }

    def generate_json(
        self,
        messages: list[dict[str, str]],
        *,
        schema: dict[str, Any] | None = None,
        profile: str | None = None,
        request_timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        system_instruction = "Return valid JSON only."
        if schema:
            system_instruction += f" Match this shape as closely as possible: {json.dumps(schema, sort_keys=True)}"

        next_messages = [
            {
                "role": "system",
                "content": system_instruction,
            },
            *messages,
        ]
        response = self.chat(
            next_messages,
            profile=profile,
            response_format=(self._json_schema(schema) if schema else "json")
            if self.provider == "ollama_native"
            else None,
            request_timeout_seconds=request_timeout_seconds,
        )
        content = self._coerce_json_text(response["content"])
        try:
            return json.loads(content)
        except json.JSONDecodeError as exc:
            repaired = self._repair_json(
                raw_content=response["content"],
                schema=schema,
                profile=profile,
                request_timeout_seconds=request_timeout_seconds,
            )
            if repaired is not None:
                return repaired
            fallback = self._schema_fallback(raw_content=response["content"], schema=schema)
            if fallback is not None:
                return fallback
            raise ModelRouterError(f"Model did not return valid JSON: {content[:200]}") from exc

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        retries: int = 0,
        timeout_seconds: float | None = None,
    ) -> Any:
        headers = ({"Authorization": f"Bearer {self.api_key}"}
                   if self.provider == "openai_compat" and self.api_key else {})
        with httpx.Client(
            base_url=self.base_url,
            headers=headers,
            timeout=timeout_seconds if timeout_seconds is not None else self.timeout_seconds,
            transport=self.transport,
        ) as client:
            for attempt in range(max(retries, 0) + 1):
                response = client.request(method, path, json=body)
                if response.status_code != 500 or attempt >= retries:
                    response.raise_for_status()
                    return response.json()
                time.sleep(2)
        raise ModelRouterError("Model request exhausted retries without a response")

    def _model_for_profile(self, profile: str | None) -> str:
        normalized = str(profile or "").strip().lower()
        if normalized in {"deep", "agent", "agentic", "autonomy", "tactical"}:
            return self.deep_model_name or self.model_name
        return self.fast_model_name or self.model_name

    def _models_path(self) -> str:
        return "/models" if self.base_url.endswith("/v1") else "/v1/models"

    def _chat_completions_path(self) -> str:
        return "/chat/completions" if self.base_url.endswith("/v1") else "/v1/chat/completions"

    @staticmethod
    def _coerce_json_text(content: str) -> str:
        text = str(content or "").strip()
        if text.startswith("```"):
            fence_match = re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL | re.IGNORECASE)
            if fence_match:
                text = fence_match.group(1).strip()

        if text and text[0] not in "[{":
            start_positions = [pos for pos in (text.find("{"), text.find("[")) if pos != -1]
            if start_positions:
                text = text[min(start_positions) :].strip()

        if text:
            for closer in ("}", "]"):
                if closer in text:
                    candidate = text[: text.rfind(closer) + 1].strip()
                    try:
                        json.loads(candidate)
                        return candidate
                    except json.JSONDecodeError:
                        continue
        return text

    @classmethod
    def _json_schema(cls, shape: Any) -> dict[str, Any]:
        """Convert Goblin's compact example-shape notation into JSON Schema."""
        if isinstance(shape, dict):
            properties = {str(key): cls._json_schema(value) for key, value in shape.items()}
            return {"type": "object", "properties": properties, "required": list(properties)}
        if isinstance(shape, list):
            return {"type": "array", "items": cls._json_schema(shape[0] if shape else "string")}
        if shape == "integer":
            return {"type": "integer"}
        if shape == "boolean" or isinstance(shape, bool):
            return {"type": "boolean"}
        if shape == "number" or isinstance(shape, (int, float)):
            return {"type": "number"}
        if shape == "string" or isinstance(shape, str):
            return {"type": "string"}
        return {}

    @staticmethod
    def _collapse_messages(messages: list[dict[str, str]]) -> str:
        blocks: list[str] = []
        for message in messages:
            role = message.get("role", "user").upper()
            content = message.get("content", "")
            blocks.append(f"{role}:\n{content}")
        return "\n\n".join(blocks)

    def _repair_json(
        self,
        *,
        raw_content: str,
        schema: dict[str, Any] | None,
        profile: str | None,
        request_timeout_seconds: float | None = None,
    ) -> dict[str, Any] | None:
        repair_instruction = "Rewrite the assistant response into valid JSON only."
        if schema:
            repair_instruction += f" Match this shape as closely as possible: {json.dumps(schema, sort_keys=True)}"
        repair_messages = [
            {"role": "system", "content": repair_instruction},
            {
                "role": "user",
                "content": raw_content,
            },
        ]
        repair_response = self.chat(
            repair_messages,
            profile=profile,
            response_format=(self._json_schema(schema) if schema else "json")
            if self.provider == "ollama_native"
            else None,
            request_timeout_seconds=request_timeout_seconds,
        )
        repaired_content = self._coerce_json_text(repair_response["content"])
        try:
            return json.loads(repaired_content)
        except json.JSONDecodeError:
            return None

    @staticmethod
    def _schema_fallback(raw_content: str, schema: dict[str, Any] | None) -> dict[str, Any] | None:
        if not schema:
            return None
        summary = str(raw_content or "").strip()
        if not summary:
            return None
        summary = summary[:400]
        fallback: dict[str, Any] = {}
        for key, shape in schema.items():
            if isinstance(shape, list):
                fallback[key] = []
            elif shape == "string":
                fallback[key] = ""
            elif shape == "number":
                fallback[key] = 0
            elif shape == "boolean":
                fallback[key] = False
            else:
                fallback[key] = None
        if "summary" in fallback:
            fallback["summary"] = summary
        if "answer" in fallback:
            fallback["answer"] = summary
        if "why_it_matters" in fallback:
            fallback["why_it_matters"] = [
                "Model returned non-JSON output, so Goblin preserved the raw analyst text instead of failing."
            ]
        if "suggested_next_actions" in fallback:
            fallback["suggested_next_actions"] = []
        if "confidence" in fallback:
            fallback["confidence"] = 45
        if "what_to_ignore" in fallback:
            fallback["what_to_ignore"] = ["Treat this as low-confidence until a cleaner structured answer lands."]
        return fallback
