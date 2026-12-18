"""Read-only, model-neutral validation of candidate tool hypotheses."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
from ipaddress import ip_address
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from goblin_core.candidate_store import CandidateStore
from goblin_core.public_setup import PublicSetupStore, url_allowed
from goblin_core.scope import canonical_endpoint
from goblin_core.tool_agents import (
    TOOL_AGENT_REGISTRY, ToolExperiment, experiment_fingerprint,
    tool_agent_manifest, validate_tool_experiment,
)

OWNER_DISPATCH_MIN_SECONDS = {
    "baseline_control": 30, "browser": 30, "gau": 30, "waybackurls": 30,
    "rustscan": 35, "ffuf": 40, "subfinder": 40,
    "dnsx": 20, "httpx": 20, "js": 25, "nuclei": 35, "katana": 35,
    "burp": 30, "dalfox": 45, "xssfinder": 30, "ghauri": 60,
    "interactsh": 60, "vulnx": 30,
}
OWNER_DISPATCH = frozenset(OWNER_DISPATCH_MIN_SECONDS)

PUBLIC_ADAPTER_REQUEST_CAP = {
    "baseline_control": 2, "browser": 4, "gau": 1, "waybackurls": 1,
    "rustscan": 16, "ffuf": 32, "subfinder": 1,
    "dnsx": 1, "httpx": 1, "js": 3,
    "nuclei": 1, "katana": 1, "vulnx": 1, "burp": 2,
    "dalfox": 8, "xssfinder": 4, "ghauri": 12, "interactsh": 1,
}

_PUBLIC_CLI = {
    "rustscan": "discover-once", "ffuf": "discover-once",
    "gau": "history-once", "waybackurls": "history-once",
    "baseline_control": "baseline-once", "browser": "browser-once", "subfinder": "inventory-once",
    "dnsx": "resolve-once", "httpx": "probe-once",
    "js": "script-once", "nuclei": "nuclei-once",
    "vulnx": "vulnx-once", "katana": "katana-once",
    "burp": "burp-once",
    "dalfox": "proof-once", "xssfinder": "proof-once",
    "ghauri": "proof-once", "interactsh": "interactsh-once",
}
def _execution_mode(agent: str) -> str:
    if agent == "vulnx":
        return "scoped_provider_lookup"
    if agent in {"burp", "dalfox", "xssfinder", "ghauri", "interactsh"}:
        return "scoped_proof_cli"
    if agent in {"rustscan", "ffuf"}:
        return "combined_cli"
    return "explicit_cli" if agent in _PUBLIC_CLI else "unavailable"


_PROOF_PARAMETERS = frozenset({"dalfox", "xssfinder", "ghauri", "interactsh"})
_PARAMETER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,8}\Z")

_FIELDS = {
    "candidate_id", "agent", "hypothesis", "expected_artifact", "targets",
    "budget_seconds", "max_requests", "expand_when", "stop_when",
}


def public_tool_manifest() -> list[dict[str, Any]]:
    """Expose contract capabilities without implying missing adapters run."""
    return [
        {**spec,
         "autonomous": False,
         "max_requests": min(
             spec["max_requests"],
             PUBLIC_ADAPTER_REQUEST_CAP.get(spec["name"], spec["max_requests"]),
         ),
         "public_cli": _PUBLIC_CLI.get(spec["name"]),
         "execution_mode": _execution_mode(spec["name"]),
         "owner_dispatch": spec["name"] in OWNER_DISPATCH,
         "mcp_dispatch_after_owner_grant": spec["name"] in OWNER_DISPATCH,
         "min_dispatch_seconds": OWNER_DISPATCH_MIN_SECONDS.get(spec["name"])}
        for spec in tool_agent_manifest()
    ]


def _same_candidate_path(source: str, target: str) -> bool:
    seed, requested = urlsplit(source), urlsplit(target)
    if (seed.scheme, seed.hostname, seed.port) != (
        requested.scheme, requested.hostname, requested.port,
    ):
        return False
    prefix, path = seed.path or "/", requested.path or "/"
    return prefix == "/" or path == prefix or path.startswith(prefix.rstrip("/") + "/")


class PublicToolPlanner:
    """Check a model's proposal against current saved scope, never execute it."""

    def __init__(self, state: Path | str) -> None:
        self.setup = PublicSetupStore(state)
        self.candidates = CandidateStore(self.setup.root / "candidates")

    def validate(self, proposal: dict[str, Any]) -> dict[str, Any]:
        if (not isinstance(proposal, dict) or not _FIELDS <= set(proposal)
                or set(proposal) - _FIELDS - {"parameter", "cve_id"}):
            raise ValueError("Experiment proposal fields do not match the public contract")
        candidate_id = proposal["candidate_id"]
        if not isinstance(candidate_id, str) or not candidate_id:
            raise ValueError("A saved candidate ID is required")
        agent = proposal["agent"]
        if not isinstance(agent, str) or agent not in TOOL_AGENT_REGISTRY:
            raise ValueError("Unknown tool agent")
        parameter = proposal.get("parameter", "")
        if not isinstance(parameter, str):
            raise ValueError("Proof parameter must be a string")
        if agent in _PROOF_PARAMETERS:
            if not _PARAMETER.fullmatch(parameter):
                raise ValueError("Proof agent needs one reviewed query parameter")
        elif parameter:
            raise ValueError("Only proof agents accept a query parameter")
        cve_id = proposal.get("cve_id", "")
        if not isinstance(cve_id, str):
            raise ValueError("CVE ID must be a string")
        if agent == "vulnx":
            if not _CVE.fullmatch(cve_id):
                raise ValueError("VulnX needs one uppercase CVE ID")
        elif cve_id:
            raise ValueError("Only VulnX accepts a CVE ID")
        targets = proposal["targets"]
        if not isinstance(targets, list) or any(not isinstance(item, str) for item in targets):
            raise ValueError("Experiment targets must be a list of HTTP URLs")
        if any(type(proposal[key]) is not int for key in ("budget_seconds", "max_requests")):
            raise ValueError("Experiment budgets must be integers")
        for key, limit in (
            ("hypothesis", 500), ("expected_artifact", 200),
            ("expand_when", 500), ("stop_when", 500),
        ):
            value = proposal[key]
            if not isinstance(value, str) or len(value) > limit:
                raise ValueError(f"Invalid experiment {key}")
        experiment = validate_tool_experiment(ToolExperiment(
            agent=agent, hypothesis=proposal["hypothesis"],
            expected_artifact=proposal["expected_artifact"],
            targets=tuple(targets), budget_seconds=proposal["budget_seconds"],
            max_requests=proposal["max_requests"],
            expand_when=proposal["expand_when"], stop_when=proposal["stop_when"],
        ))
        with self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before planning an experiment")
            config = record["configuration"]
            self.candidates.verify_candidate(candidate_id)
            candidate = self.candidates.get_candidate(candidate_id)
            source = candidate.get("source_url")
            if not isinstance(source, str):
                raise ValueError("Candidate needs a saved HTTP source URL")
            canonical_endpoint(source)
            if (
                candidate["source_trigger"].get("setup_fingerprint") != record["fingerprint"]
                or not url_allowed(config, source)
            ):
                raise ValueError("Candidate is outside the current saved target revision")
            if candidate["candidate_state"]["state"] in {"NO_SIGNAL", "DISPROVEN"}:
                raise ValueError("Terminal candidate cannot admit a new experiment")
            if (candidate.get("review_outcomes") or [{}])[-1].get("decision") == "DEAD":
                raise ValueError("Owner marked this candidate dead; record a new outcome before planning")
            if experiment.max_requests > config["max_requests_per_cycle"]:
                raise ValueError("Experiment exceeds the saved per-cycle request budget")
            root_lanes = {"rustscan", "ffuf", "gau", "waybackurls", "subfinder", "dnsx"}
            for target in experiment.targets:
                canonical_endpoint(target)
                saved_root = (
                    agent in root_lanes and target in config["target_urls"]
                    and urlsplit(target).path in {"", "/"}
                    and _same_candidate_path(target, source)
                )
                if (not url_allowed(config, target)
                        or not (_same_candidate_path(source, target) or saved_root)):
                    raise ValueError("Experiment target is outside this candidate and saved scope")
            if agent in {"rustscan", "ffuf", "gau", "waybackurls", "subfinder", "dnsx"}:
                for target in experiment.targets:
                    if target not in config["target_urls"] or urlsplit(target).path not in {"", "/"}:
                        raise ValueError("This adapter requires an exact saved root target")
            if agent in {"gau", "waybackurls", "subfinder", "dnsx"}:
                for target in experiment.targets:
                    try:
                        ip_address(urlsplit(target).hostname or "")
                    except ValueError:
                        pass
                    else:
                        raise ValueError("This lookup requires a domain, not an IP")
            if agent in {"dnsx", "httpx"} and (
                len(experiment.targets) != 1 or experiment.max_requests != 1
            ):
                raise ValueError("This adapter accepts one exact target and one request or query")
            if agent == "httpx":
                for target in experiment.targets:
                    if target not in config["target_urls"]:
                        raise ValueError("HTTPx requires one exact saved URL")
            if agent == "katana" and (
                len(experiment.targets) != 1
                or experiment.targets[0] not in config["target_urls"]
                or experiment.max_requests != 1
            ):
                raise ValueError("Katana needs one exact saved URL and one snapshot request")
            if agent == "nuclei" and (
                experiment.targets != (source,) or experiment.max_requests != 1
            ):
                raise ValueError("Nuclei passive review needs this candidate URL and one GET request")
            if agent == "vulnx" and (
                experiment.targets != (source,) or experiment.max_requests != 1
            ):
                raise ValueError("VulnX needs this candidate URL and one provider query")
            if agent == "js":
                if (len(experiment.targets) != 1 or experiment.targets[0] not in config["target_urls"]
                        or experiment.max_requests > 3 or (
                            experiment.max_requests < 2
                            and not urlsplit(experiment.targets[0]).path.lower().endswith((".js", ".mjs"))
                        )):
                    raise ValueError("JavaScript probe needs one exact saved URL and one to three requests")
            if agent in _PROOF_PARAMETERS | {"burp"}:
                if experiment.targets != (source,):
                    raise ValueError("Proof needs one exact candidate URL")
                cap = PUBLIC_ADAPTER_REQUEST_CAP[agent]
                if experiment.max_requests > cap or (
                    agent == "burp" and experiment.max_requests != 2
                ) or (agent == "interactsh" and experiment.max_requests != 1):
                    raise ValueError("Proof request budget exceeds the reviewed adapter cap")
                from goblin_core.public_burp import PublicBurpHandoff

                PublicBurpHandoff(self.setup.root)._context(
                    candidate_id, result_artifact_id=agent + "-automated",
                )
            if agent == "browser":
                if (experiment.targets != (source,) or experiment.max_requests > 4
                        or not any("baseline-control" in round_["artifact_ids"]
                                   for round_ in candidate["validation_rounds"])
                        or any(item["artifact_id"] == "browser-context"
                               for item in candidate["artifact_lineage"])):
                    raise ValueError("Browser needs a saved baseline, one candidate URL, and no prior browser capture")
            if agent == "baseline_control":
                if (experiment.targets != (source,) or experiment.max_requests != 2
                        or not candidate["validation_rounds"]
                        or candidate["candidate_state"]["current_round"] >= candidate["candidate_state"]["max_rounds"]):
                    raise ValueError("Baseline/control needs a prior watch round, the candidate URL, two requests, and a free round")
            semantic = experiment_fingerprint(experiment)
            if agent in _PROOF_PARAMETERS | {"vulnx"}:
                detail = parameter if agent in _PROOF_PARAMETERS else cve_id
                semantic = hashlib.sha256(
                    f"{semantic}:{detail}".encode("utf-8")
                ).hexdigest()
            bound = hashlib.sha256(
                f"{candidate_id}:{record['fingerprint']}:{semantic}".encode("utf-8")
            ).hexdigest()
            return {
                "contract_version": "goblin-public-plan-v1", "candidate_id": candidate_id,
                "setup_fingerprint": record["fingerprint"], "fingerprint": bound,
                "experiment": {
                    **asdict(experiment),
                    **({"parameter": parameter} if agent in _PROOF_PARAMETERS else {}),
                    **({"cve_id": cve_id} if agent == "vulnx" else {}),
                },
                "public_cli": _PUBLIC_CLI.get(agent),
                "execution_mode": _execution_mode(agent),
                "owner_dispatch": agent in OWNER_DISPATCH,
                "min_dispatch_seconds": OWNER_DISPATCH_MIN_SECONDS.get(agent),
                "executed": False, "persisted": False,
                "next_action": "operator_review",
            }
