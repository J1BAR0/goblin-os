"""Portable experiment identity and evidence-directed tool-agent contract."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


class ToolDecision(StrEnum):
    EXECUTE = "execute"
    EXPAND = "expand"
    PIVOT = "pivot"
    STOP = "stop"


@dataclass(frozen=True)
class ToolExperiment:
    agent: str
    hypothesis: str
    expected_artifact: str
    targets: tuple[str, ...]
    budget_seconds: int
    max_requests: int
    expand_when: str
    stop_when: str
    decision: ToolDecision = ToolDecision.EXECUTE

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ToolAgentSpec:
    name: str
    phase: str
    requires: tuple[str, ...]
    produces: tuple[str, ...]
    autonomous: bool
    max_targets: int
    max_seconds: int
    max_requests: int = 600


def _normalized_text(value: str) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip()).lower()


def _normalized_target(value: str) -> str:
    raw = str(value or "").strip()
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return raw.lower()
    host = parsed.hostname.lower()
    if parsed.port:
        host = f"{host}:{parsed.port}"
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)), doseq=True)
    return urlunsplit((parsed.scheme.lower(), host, parsed.path or "/", query, ""))


def experiment_fingerprint(experiment: ToolExperiment) -> str:
    """Stable semantic identity; budgets and retry decisions do not fork work."""
    payload = {
        "agent": experiment.agent.strip().lower(),
        "hypothesis": _normalized_text(experiment.hypothesis),
        "expected_artifact": _normalized_text(experiment.expected_artifact),
        "targets": sorted({_normalized_target(item) for item in experiment.targets}),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def unseen_tool_experiments(
    experiments: list[ToolExperiment],
    seen_fingerprints: set[str] | frozenset[str],
) -> list[ToolExperiment]:
    seen = set(seen_fingerprints)
    accepted: list[ToolExperiment] = []
    for experiment in experiments:
        fingerprint = experiment_fingerprint(validate_tool_experiment(experiment))
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        accepted.append(experiment)
    return accepted


TOOL_AGENT_REGISTRY: dict[str, ToolAgentSpec] = {
    "subfinder": ToolAgentSpec("subfinder", "inventory", ("scope_domain",), ("hostname",), True, 6, 120),
    "dnsx": ToolAgentSpec("dnsx", "inventory", ("hostname",), ("resolved_host",), True, 500, 120),
    "httpx": ToolAgentSpec("httpx", "inventory", ("resolved_host",), ("live_url", "technology"), True, 500, 120),
    "gau": ToolAgentSpec("gau", "history", ("scope_domain",), ("historical_url",), True, 3, 120),
    "waybackurls": ToolAgentSpec("waybackurls", "history", ("scope_domain",), ("historical_url",), True, 3, 120),
    "katana": ToolAgentSpec("katana", "surface", ("live_url",), ("route", "script"), True, 8, 120, max_requests=360),
    "js": ToolAgentSpec("js", "surface", ("live_url",), ("js_route", "script_signal"), True, 12, 120, max_requests=48),
    "browser": ToolAgentSpec("browser", "context", ("response_differential",), ("browser_context",), False, 1, 60, max_requests=4),
    "baseline_control": ToolAgentSpec(
        "baseline_control",
        "proof",
        ("live_url",),
        ("response_differential",),
        True,
        2,
        30,
        max_requests=2,
    ),
    "ffuf": ToolAgentSpec("ffuf", "surface", ("route_gap", "wordlist"), ("verified_route",), False, 2, 45, max_requests=60),
    "rustscan": ToolAgentSpec("rustscan", "network", ("network_scope_allowed", "host"), ("open_port",), False, 16, 60),
    "nuclei": ToolAgentSpec("nuclei", "signal", ("live_url", "template_family"), ("template_finding",), True, 20, 120),
    "vulnx": ToolAgentSpec("vulnx", "signal", ("cve_finding",), ("cve_context",), True, 8, 60),
    "dalfox": ToolAgentSpec("dalfox", "proof", ("parameterized_request", "xss_hypothesis"), ("xss_signal",), True, 4, 90),
    "xssfinder": ToolAgentSpec("xssfinder", "proof", ("parameterized_request", "xss_hypothesis"), ("xss_signal",), False, 4, 90),
    "ghauri": ToolAgentSpec("ghauri", "proof", ("parameterized_request", "sqli_hypothesis"), ("timing_signal",), True, 4, 90),
    "interactsh": ToolAgentSpec("interactsh", "proof", ("oob_hypothesis",), ("callback",), True, 24, 300),
    "burp": ToolAgentSpec("burp", "proof", ("replay_ready_request",), ("proof_differential",), False, 4, 180, max_requests=8),
}


def tool_agent_manifest() -> list[dict[str, Any]]:
    return [asdict(TOOL_AGENT_REGISTRY[name]) for name in sorted(TOOL_AGENT_REGISTRY)]


def eligible_tool_agents(
    artifact_types: set[str] | frozenset[str],
    *,
    include_review_gated: bool = False,
) -> list[dict[str, Any]]:
    """Return deterministic next lanes whose evidence prerequisites are satisfied."""
    available = {str(item).strip() for item in artifact_types if str(item).strip()}
    eligible: list[dict[str, Any]] = []
    for name in sorted(TOOL_AGENT_REGISTRY):
        spec = TOOL_AGENT_REGISTRY[name]
        missing = sorted(set(spec.requires) - available)
        if missing or (not spec.autonomous and not include_review_gated):
            continue
        payload = asdict(spec)
        payload["matched_artifacts"] = sorted(set(spec.requires) & available)
        eligible.append(payload)
    return eligible


def materialized_artifact_types(
    *,
    agent: str,
    status: str,
    differential: dict[str, Any],
    artifacts: list[Any],
) -> tuple[str, ...]:
    """Translate completed persisted collector artifacts into semantic evidence."""
    if status != "completed" or not bool(differential.get("complete", True)):
        return ()
    saved = {str(item.artifact_type): dict(item.metadata_json or {}) for item in artifacts}
    observed: set[str] = set()
    if agent in {"gau", "waybackurls"} and "historical_url_set" in saved:
        if int(differential.get("url_count") or 0) > 0:
            observed.add("historical_url")
    if agent == "katana" and "katana_url_set" in saved:
        if int(differential.get("new_route_count") or 0) > 0:
            observed.add("route")
    if agent == "js" and "js_probe_result" in saved:
        if int(differential.get("route_count") or 0) > 0:
            observed.add("js_route")
        if int(differential.get("signal_count") or 0) > int(differential.get("route_count") or 0):
            observed.add("script_signal")
    if agent == "nuclei" and ({"nuclei_findings", "nuclei_summary"} & saved.keys()):
        if int(differential.get("signal_count") or 0) > 0:
            observed.add("template_finding")
    return tuple(sorted(observed))


def validate_tool_experiment(experiment: ToolExperiment) -> ToolExperiment:
    spec = TOOL_AGENT_REGISTRY.get(experiment.agent)
    if spec is None:
        raise ValueError(f"Unknown tool agent: {experiment.agent}")
    if not experiment.hypothesis.strip() or not experiment.expected_artifact.strip():
        raise ValueError("Tool experiment requires a hypothesis and expected artifact")
    if not experiment.targets or len(experiment.targets) > spec.max_targets:
        raise ValueError(f"{experiment.agent} target budget exceeds {spec.max_targets}")
    if experiment.budget_seconds <= 0 or experiment.budget_seconds > spec.max_seconds:
        raise ValueError(f"{experiment.agent} time budget exceeds {spec.max_seconds}s")
    if experiment.max_requests <= 0:
        raise ValueError("Tool experiment requires a positive request budget")
    if experiment.max_requests > spec.max_requests:
        raise ValueError(f"{experiment.agent} request budget exceeds {spec.max_requests}")
    if not experiment.expand_when.strip() or not experiment.stop_when.strip():
        raise ValueError("Tool experiment requires explicit expand and stop conditions")
    return experiment
