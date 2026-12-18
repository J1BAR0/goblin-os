"""Three exact, read-only query probes for owner-reviewed SQLi validation."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from urllib.parse import urlencode, urlsplit

import httpx

from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_discovery import PublicDiscoveryRunner
from goblin_core.public_proof_gateway import ScopedProofGateway
from goblin_core.public_setup import url_allowed

_PARAMETER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_CONTROL = re.compile(r"[A-Za-z0-9_-]{1,40}\Z")
_SYNTAX_VALUES = frozenset({"'", "')", "'))"})
_ERROR_MARKERS = ("SQLITE_ERROR", "SQL syntax", "syntax error")


class PublicQueryValidationRunner(PublicDiscoveryRunner):
    """Compare one normal value, a quote imbalance, and its comment closure."""

    def run_once(
        self, candidate_id: str, *, parameter: str, control: str,
        syntax: str,
    ) -> dict:
        if not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter):
            raise ValueError("Select one simple query parameter")
        if not isinstance(control, str) or not _CONTROL.fullmatch(control):
            raise ValueError("Use one short alphanumeric control value")
        if syntax not in _SYNTAX_VALUES:
            raise ValueError("Select a reviewed quote/parenthesis syntax probe")
        values = (control, syntax, syntax + "--")
        with self._run_lock(), self.setup.action_lock():
            context = PublicBurpHandoff(self.setup.root)
            setup, candidate, source, _ = context._context(
                candidate_id, result_artifact_id="query-validation",
            )
            if urlsplit(source).query:
                raise ValueError("Query validation needs a candidate URL without a query")
            if any(item["artifact_id"] == "query-validation"
                   for item in candidate["artifact_lineage"]):
                raise ValueError("Query validation is already recorded")
            config = setup["configuration"]
            if config["max_requests_per_cycle"] < 3:
                raise ValueError("Query validation needs a three-request saved budget")
            for value in values:
                variant = source + "?" + urlencode({parameter: value})
                if not url_allowed(config, variant):
                    raise ValueError("Query variant is outside saved scope")
            gateway = ScopedProofGateway(
                config, source, parameter=parameter, request_cap=3,
            )
            server = gateway.serve_tcp()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            parsed = urlsplit(source)
            local = f"http://127.0.0.1:{server.server_address[1]}" + (parsed.path or "/")

            def task() -> dict:
                observations: list[dict] = []
                with httpx.Client(timeout=6, trust_env=False, follow_redirects=False) as client:
                    for role, value in zip(("control", "syntax", "closure"), values):
                        response = client.get(
                            local, params={parameter: value},
                            headers={"Accept-Encoding": "identity"},
                        )
                        if response.headers.get("X-Goblin-Gateway") != "scoped-v1":
                            raise ValueError("Query proof did not pass through the scoped gateway")
                        body = response.content
                        try:
                            payload = response.json()
                        except ValueError:
                            payload = None
                        rows = payload.get("data") if isinstance(payload, dict) else None
                        count = len(rows) if isinstance(rows, list) else None
                        text = body.decode("utf-8", errors="replace")
                        marker = next((item for item in _ERROR_MARKERS if item in text), None)
                        observations.append({
                            "role": role, "value": value, "status": response.status_code,
                            "body_sha256": hashlib.sha256(body).hexdigest(),
                            "result_count": count, "sql_error_marker": marker,
                        })
                if len(gateway.requests) != 3 or gateway.blocked:
                    raise ValueError("Query proof did not complete three scoped requests")
                if any(item["status"] is None for item in gateway.requests):
                    raise ValueError("Query proof could not observe every response")
                for item, forwarded in zip(observations, gateway.requests):
                    if (
                        item["status"] != forwarded["status"]
                        or item["body_sha256"] != forwarded["body_sha256"]
                    ):
                        raise ValueError("Query proof body differs from the scoped gateway")
                    item["query_sha256"] = forwarded["query_sha256"]
                normal, malformed, closed = observations
                signal = (
                    normal["status"] == 200
                    and normal["result_count"] is not None
                    and 500 <= malformed["status"] <= 599
                    and malformed["sql_error_marker"] is not None
                    and closed["status"] == 200
                    and closed["result_count"] is not None
                    and closed["result_count"] > normal["result_count"]
                )
                summary = {
                    "candidate_id": candidate_id, "source_url": source,
                    "setup_fingerprint": setup["fingerprint"],
                    "parameter": parameter, "request_count": 3, "request_cap": 3,
                    "blocked_requests": gateway.blocked,
                    "observations": observations,
                    "observation": "sql_filter_bypass_signal" if signal else "inconclusive",
                    "meaning": "read_only_query_differential_requires_owner_review",
                }
                content = json.dumps(
                    summary, sort_keys=True, separators=(",", ":"),
                ).encode("utf-8")
                self.store.attach_artifact(
                    candidate_id, "query-validation",
                    kind="automated_proof_observation", content=content,
                    source_refs=("baseline-control", "browser-context"),
                )
                self.store.record_validation_round(
                    candidate_id, state="CONTINUE" if signal else "INCONCLUSIVE",
                    artifact_ids=("query-validation",),
                    next_action="Review the exact query differential and classify this candidate.",
                )
                summary["evidence_sha256"] = hashlib.sha256(content).hexdigest()
                return summary

            try:
                return self._run_recorded(
                    "query_validation", source, setup["fingerprint"], task,
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
