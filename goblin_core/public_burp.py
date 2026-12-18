"""Owner-reviewed, offline Burp handoff after public baseline and browser context.

This lane prepares two scoped GET requests for manual Repeater use. It does
not launch Burp or send target traffic. Imported statuses and digests are
operator observations, not automatically validated vulnerability proof.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any
from urllib.parse import urlsplit

from goblin_core.artifacts import write_private_json
from goblin_core.candidate_store import CandidateStore
from goblin_core.public_baseline import invalid_child_url
from goblin_core.public_setup import PublicSetupStore, url_allowed
from goblin_core.scope import canonical_endpoint

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MAX_RESULT_BYTES = 16 * 1024


def _encoded(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _request(url: str) -> str:
    parsed = urlsplit(canonical_endpoint(url))
    path = parsed.path or "/"
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {parsed.netloc}\r\n"
        "User-Agent: Goblin-Manual-Burp-Handoff/1\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    )


def _read_owner_result(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ValueError("Burp result file cannot be a symlink")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        details = os.fstat(descriptor)
        if (not stat.S_ISREG(details.st_mode)
                or details.st_size > _MAX_RESULT_BYTES
                or details.st_mode & 0o077):
            raise ValueError("Burp result needs an owner-only regular file under 16 KiB")
        raw = os.read(descriptor, _MAX_RESULT_BYTES + 1)
        if len(raw) > _MAX_RESULT_BYTES:
            raise ValueError("Burp result exceeds 16 KiB")
    finally:
        os.close(descriptor)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Burp result is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("Burp result must be an object")
    return payload


class PublicBurpHandoff:
    """Export narrow requests and import one owner-entered observation pair."""

    def __init__(self, state: Path | str) -> None:
        self.setup = PublicSetupStore(state)
        self.candidates = CandidateStore(self.setup.root / "candidates")
        self.root = self.setup.root / "burp-handoffs"
        if self.root.is_symlink():
            raise ValueError("Burp handoff root cannot be a symlink")

    def _context(self, candidate_id: str, *, result_artifact_id: str = "burp-observations") -> tuple[dict[str, Any], dict[str, Any], str, str]:
        setup = self.setup.load()
        if setup is None:
            raise ValueError("Save a target list before Burp handoff")
        self.candidates.verify_candidate(candidate_id)
        candidate = self.candidates.get_candidate(candidate_id)
        source = candidate.get("source_url")
        if not isinstance(source, str):
            raise ValueError("Candidate needs a saved HTTP source URL")
        canonical_endpoint(source)
        control = invalid_child_url(source)
        config = setup["configuration"]
        if (candidate["source_trigger"].get("setup_fingerprint") != setup["fingerprint"]
                or not url_allowed(config, source)
                or not url_allowed(config, control)):
            raise ValueError("Burp requests are outside the current saved target revision")
        if config["max_requests_per_cycle"] < 2:
            raise ValueError("Burp handoff needs a saved request budget of at least two")
        state = candidate["candidate_state"]
        if state["state"] in {"NO_SIGNAL", "DISPROVEN"}:
            raise ValueError("Terminal candidate cannot enter Burp handoff")
        if (candidate.get("review_outcomes") or [{}])[-1].get("decision") == "DEAD":
            raise ValueError("Owner marked this candidate dead")
        if (state["current_round"] >= state["max_rounds"]
                and not any(result_artifact_id in item["artifact_ids"]
                            for item in candidate["validation_rounds"])):
            raise ValueError("Candidate validation budget exhausted")
        if not all(any(
            artifact_id in round_record["artifact_ids"]
            for round_record in candidate["validation_rounds"]
        ) for artifact_id in ("baseline-control", "browser-context")):
            raise ValueError("Run baseline/control and browser context before Burp handoff")
        baseline = json.loads(self.candidates.read_artifact(candidate_id, "baseline-control"))
        browser = json.loads(self.candidates.read_artifact(candidate_id, "browser-context"))
        if (not isinstance(baseline, dict) or baseline.get("candidate_id") != candidate_id
                or baseline.get("setup_fingerprint") != setup["fingerprint"]
                or baseline.get("method") != "GET"
                or baseline.get("redirects_followed") is not False
                or baseline.get("request_count") != 2
                or not isinstance(baseline.get("baseline"), dict)
                or baseline["baseline"].get("url") != source
                or not isinstance(baseline.get("control"), dict)
                or baseline["control"].get("url") != control
                or not isinstance(browser, dict)
                or browser.get("candidate_id") != candidate_id
                or browser.get("setup_fingerprint") != setup["fingerprint"]):
            raise ValueError("Saved baseline or browser evidence does not match this candidate")
        return setup, candidate, source, control

    def export(self, candidate_id: str) -> dict[str, Any]:
        with self.setup.action_lock():
            setup, candidate, source, control = self._context(candidate_id)
            content = _encoded({
                "schema_version": 1,
                "candidate_id": candidate_id,
                "setup_fingerprint": setup["fingerprint"],
                "source_artifacts": {
                    artifact_id: next(
                        item["sha256"] for item in candidate["artifact_lineage"]
                        if item["artifact_id"] == artifact_id
                    )
                    for artifact_id in ("baseline-control", "browser-context")
                },
                "requests": [
                    {"label": "candidate", "url": source, "raw_http": _request(source)},
                    {"label": "invalid_child", "url": control, "raw_http": _request(control)},
                ],
                "request_cap": 2,
                "meaning": "manual_burp_handoff_not_vulnerability_proof",
            })
            if len(content) > _MAX_RESULT_BYTES:
                raise ValueError("Burp handoff exceeds 16 KiB")
            try:
                self.candidates.attach_artifact(
                    candidate_id, "burp-handoff", kind="burp_handoff", content=content,
                    source_refs=("baseline-control", "browser-context"),
                )
            except FileExistsError:
                if self.candidates.read_artifact(candidate_id, "burp-handoff") != content:
                    raise ValueError("Existing Burp handoff differs from current evidence") from None
            digest = hashlib.sha256(content).hexdigest()
            folder = self.root / candidate_id
            if folder.is_symlink():
                raise ValueError("Burp handoff directory cannot be a symlink")
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            folder.chmod(0o700)
            handoff_file = folder / "handoff.json"
            template_file = folder / "result-template.json"
            if handoff_file.is_symlink() or template_file.is_symlink():
                raise ValueError("Burp handoff file cannot be a symlink")
            write_private_json(handoff_file, json.loads(content))
            if not template_file.exists():
                write_private_json(template_file, {
                    "schema_version": 1, "candidate_id": candidate_id,
                    "handoff_sha256": digest, "request_count": 2,
                    "variants": [
                        {"label": label, "url": url, "http_status": None, "body_sha256": None}
                        for label, url in (("candidate", source), ("invalid_child", control))
                    ],
                    "notes": "",
                })
            return {
                "candidate_id": candidate_id, "artifact_id": "burp-handoff",
                "handoff_sha256": digest, "handoff_file": str(handoff_file),
                "result_template_file": str(template_file),
                "target_requests": 0, "manual_replay_cap": 2,
            }

    def import_result(self, candidate_id: str, path: Path | str) -> dict[str, Any]:
        payload = _read_owner_result(Path(path))
        with self.setup.action_lock():
            setup, candidate, source, control = self._context(candidate_id)
            handoff = self.candidates.read_artifact(candidate_id, "burp-handoff")
            if (set(payload) != {
                    "schema_version", "candidate_id", "handoff_sha256",
                    "request_count", "variants", "notes",
                } or type(payload["schema_version"]) is not int
                    or payload["schema_version"] != 1
                    or payload["candidate_id"] != candidate_id
                    or payload["handoff_sha256"] != hashlib.sha256(handoff).hexdigest()
                    or type(payload["request_count"]) is not int
                    or payload["request_count"] != 2
                    or not isinstance(payload["notes"], str)
                    or len(payload["notes"]) > 500
                    or not isinstance(payload["variants"], list)
                    or len(payload["variants"]) != 2):
                raise ValueError("Burp result does not match this handoff")
            for variant, label, url in zip(
                payload["variants"], ("candidate", "invalid_child"), (source, control), strict=True,
            ):
                if (not isinstance(variant, dict)
                        or set(variant) != {"label", "url", "http_status", "body_sha256"}
                        or variant["label"] != label or variant["url"] != url
                        or type(variant["http_status"]) is not int
                        or not 100 <= variant["http_status"] <= 599
                        or (variant["body_sha256"] is not None
                            and (not isinstance(variant["body_sha256"], str)
                                 or not _DIGEST.fullmatch(variant["body_sha256"])))):
                    raise ValueError("Burp variant is invalid or outside this candidate")
            if setup["fingerprint"] != candidate["source_trigger"]["setup_fingerprint"]:
                raise ValueError("Saved target revision changed")
            content = _encoded({
                **payload,
                "setup_fingerprint": setup["fingerprint"],
                "meaning": "owner_supplied_burp_observations_not_vulnerability_proof",
            })
            try:
                self.candidates.attach_artifact(
                    candidate_id, "burp-observations", kind="burp_observations", content=content,
                    source_refs=("baseline-control", "browser-context", "burp-handoff"),
                )
            except FileExistsError:
                if self.candidates.read_artifact(candidate_id, "burp-observations") != content:
                    raise ValueError("Burp observations already differ") from None
            candidate = self.candidates.get_candidate(candidate_id)
            if not any(
                "burp-observations" in item["artifact_ids"]
                for item in candidate["validation_rounds"]
            ):
                first, second = payload["variants"]
                different = (
                    first["http_status"] != second["http_status"]
                    or (first["body_sha256"] is not None
                        and second["body_sha256"] is not None
                        and first["body_sha256"] != second["body_sha256"])
                )
                state = "CONTINUE" if different else "INCONCLUSIVE"
                self.candidates.record_validation_round(
                    candidate_id, state=state, artifact_ids=("burp-observations",),
                    next_action="Review the manual Burp differential and classify the candidate.",
                )
            return {
                "candidate_id": candidate_id, "artifact_id": "burp-observations",
                "evidence_sha256": hashlib.sha256(content).hexdigest(),
                "state": self.candidates.get_candidate(candidate_id)["candidate_state"]["state"],
                "target_requests": 0,
            }
