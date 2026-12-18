"""Candidate-linked baseline/control proof step for saved public targets."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import time
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from goblin_core.public_discovery import PublicDiscoveryRunner
from goblin_core.public_probe import build_probe_opener, check_http_observation
from goblin_core.public_setup import url_allowed
from goblin_core.scope import canonical_endpoint


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def invalid_child_url(target_url: str) -> str:
    """Keep the negative control inside the target's saved path prefix."""
    parsed = urlsplit(canonical_endpoint(target_url))
    path = (parsed.path or "/").rstrip("/") + "/__goblin_invalid_control__"
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _variant(url: str, observed: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(observed, dict):
        raise ValueError("Baseline probe returned an invalid observation")
    status = observed.get("http_status")
    digest = observed.get("content_fingerprint")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("Baseline probe returned an invalid status")
    if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
        raise ValueError("Baseline probe returned an invalid digest")
    return {"url": url, "http_status": status, "content_fingerprint": digest}


def _decision(baseline: dict[str, Any], control: dict[str, Any]) -> tuple[str, str]:
    status, control_status = baseline["http_status"], control["http_status"]
    digest, control_digest = baseline["content_fingerprint"], control["content_fingerprint"]
    if status is None or control_status is None:
        return "INCONCLUSIVE", "A response could not be observed for both paths."
    if status in {404, 410} and control_status in {404, 410}:
        return "NO_SIGNAL", "Both paths returned a missing-route status."
    if status in {401, 403}:
        return "NEEDS_OWNED_ACCOUNT_CONTEXT", "The candidate path requires an owned account."
    if status != control_status or (digest is not None and control_digest is not None and digest != control_digest):
        return "CONTINUE", "The candidate path differs from its invalid child control."
    return "INCONCLUSIVE", "The bounded responses did not establish a route difference."


class PublicBaselineRunner(PublicDiscoveryRunner):
    """Use exactly two pinned, redirect-free GETs before advancing one candidate."""

    def __init__(
        self, state: Path | str, *,
        probe: Callable[[Any, str], dict[str, Any]] | None = None,
        pause: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(state, clock=clock)
        self.opener = build_probe_opener()
        self.probe = probe or (
            lambda opener, endpoint: check_http_observation(
                opener, endpoint, capture_content=True,
            )
        )
        self.pause = pause

    def run_once(self, candidate_id: str) -> dict[str, Any]:
        with self._run_lock(), self.setup.action_lock():
            setup_record = self.setup.load()
            if setup_record is None:
                raise ValueError("Save a target list before baseline/control")
            fingerprint = setup_record["fingerprint"]
            config = setup_record["configuration"]
            if config["max_requests_per_cycle"] < 2:
                raise ValueError("Baseline/control needs a request budget of at least two")
            self.store.verify_candidate(candidate_id)
            candidate = self.store.get_candidate(candidate_id)
            target = candidate.get("source_url")
            if not isinstance(target, str):
                raise ValueError("Candidate needs a saved HTTP source URL")
            canonical_endpoint(target)
            control = invalid_child_url(target)
            if (
                candidate["source_trigger"].get("setup_fingerprint") != fingerprint
                or not url_allowed(config, target) or not url_allowed(config, control)
            ):
                raise ValueError("Candidate or control is outside the current saved target revision")
            state = candidate["candidate_state"]
            if not candidate["validation_rounds"]:
                raise ValueError("Candidate needs its first watch validation round before baseline/control")
            if state["state"] in {"NO_SIGNAL", "DISPROVEN"}:
                raise ValueError("Terminal candidate cannot run baseline/control")
            if (candidate.get("review_outcomes") or [{}])[-1].get("decision") == "DEAD":
                raise ValueError("Owner marked this candidate dead; record a new outcome before baseline/control")
            if state["current_round"] >= state["max_rounds"]:
                raise ValueError("Candidate validation budget exhausted")
            if any(item["artifact_id"] == "baseline-control" for item in candidate["artifact_lineage"]):
                raise ValueError("Baseline/control already recorded for this candidate")
            self._reserve(fingerprint)

            def task() -> dict[str, Any]:
                baseline = _variant(target, self.probe(self.opener, target))
                self.pause(1.0)
                if self.setup.load()["fingerprint"] != fingerprint:
                    raise ValueError("Saved target revision changed during baseline/control")
                negative = _variant(control, self.probe(self.opener, control))
                outcome, reason = _decision(baseline, negative)
                evidence = {
                    "candidate_id": candidate_id, "setup_fingerprint": fingerprint,
                    "request_count": 2, "method": "GET", "redirects_followed": False,
                    "baseline": baseline, "control": negative,
                    "state": outcome, "reason": reason,
                    "meaning": "route_differential_not_vulnerability_proof",
                }
                content = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("utf-8")
                refs = tuple(item["artifact_id"] for item in candidate["artifact_lineage"][-1:])
                self.store.attach_artifact(
                    candidate_id, "baseline-control", kind="baseline_control",
                    content=content, source_refs=refs,
                )
                self.store.record_validation_round(
                    candidate_id, state=outcome, artifact_ids=("baseline-control",),
                    next_action={
                        "CONTINUE": "Review route difference; use browser context before narrowed replay.",
                        "NO_SIGNAL": "Stop this candidate unless new evidence appears.",
                        "NEEDS_OWNED_ACCOUNT_CONTEXT": "Use an owned account for browser context.",
                        "INCONCLUSIVE": "Review response metadata or browser routing.",
                    }[outcome],
                )
                return {
                    "candidate_id": candidate_id, "request_count": 2,
                    "state": outcome, "artifact_id": "baseline-control",
                    "evidence_sha256": hashlib.sha256(content).hexdigest(),
                }

            return self._run_recorded("baseline_control", target, fingerprint, task)
