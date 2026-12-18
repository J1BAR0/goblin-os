"""Owner-only, offline handoffs for external proof tools.

Goblin does not launch these scanners. Imported observations are bounded
owner reports tied to immutable candidate evidence, not vulnerability proof.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from goblin_core.artifacts import write_private_json
from goblin_core.candidate_store import CandidateStore
from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_setup import PublicSetupStore

MANUAL_PROOF_TOOLS = {
    "dalfox": 4,
    "xssfinder": 4,
    "ghauri": 4,
    "interactsh": 24,
}
_PARAMETER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MAX_RESULT_BYTES = 16 * 1024


def _encoded(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _read_owner_result(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ValueError("Proof result cannot be a symlink")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        details = os.fstat(descriptor)
        if (not stat.S_ISREG(details.st_mode)
                or details.st_size > _MAX_RESULT_BYTES
                or details.st_mode & 0o077):
            raise ValueError("Proof result needs an owner-only regular file under 16 KiB")
        raw = os.read(descriptor, _MAX_RESULT_BYTES + 1)
        if len(raw) > _MAX_RESULT_BYTES:
            raise ValueError("Proof result exceeds 16 KiB")
    finally:
        os.close(descriptor)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Proof result is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("Proof result must be an object")
    return payload


class PublicProofHandoff:
    """Bind external owner work to a saved public candidate and review round."""

    def __init__(self, state: Path | str) -> None:
        self.setup = PublicSetupStore(state)
        self.candidates = CandidateStore(self.setup.root / "candidates")
        self.burp_context = PublicBurpHandoff(self.setup.root)
        self.root = self.setup.root / "proof-handoffs"
        if self.root.is_symlink():
            raise ValueError("Proof handoff root cannot be a symlink")

    @staticmethod
    def _artifact_id(tool: str, suffix: str) -> str:
        return f"{tool}-{suffix}"

    def _context(self, candidate_id: str, tool: str) -> tuple[dict, dict, str]:
        if tool not in MANUAL_PROOF_TOOLS:
            raise ValueError("Unknown manual proof tool")
        observations = self._artifact_id(tool, "observations")
        setup, candidate, source, _ = self.burp_context._context(
            candidate_id, result_artifact_id=observations,
        )
        return setup, candidate, source

    def export(
        self, candidate_id: str, tool: str, *, parameter: str | None = None,
    ) -> dict[str, Any]:
        with self.setup.action_lock():
            setup, candidate, source = self._context(candidate_id, tool)
            if tool == "interactsh":
                if parameter is not None:
                    raise ValueError("Interactsh handoff has no query parameter")
            elif not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter):
                raise ValueError("Select one reviewed query parameter name")
            lineage = {item["artifact_id"]: item["sha256"]
                       for item in candidate["artifact_lineage"]}
            content = _encoded({
                "schema_version": 1,
                "candidate_id": candidate_id,
                "tool": tool,
                "target_url": source,
                "parameter": parameter,
                "setup_fingerprint": setup["fingerprint"],
                "source_artifacts": {
                    name: lineage[name] for name in ("baseline-control", "browser-context")
                },
                "manual_reported_request_limit": min(
                    MANUAL_PROOF_TOOLS[tool], setup["configuration"]["max_requests_per_cycle"],
                ),
                "meaning": "offline_owner_handoff_no_goblin_target_execution",
            })
            if len(content) > _MAX_RESULT_BYTES:
                raise ValueError("Proof handoff exceeds 16 KiB")
            artifact = self._artifact_id(tool, "handoff")
            try:
                self.candidates.attach_artifact(
                    candidate_id, artifact, kind="manual_proof_handoff",
                    content=content, source_refs=("baseline-control", "browser-context"),
                )
            except FileExistsError:
                if self.candidates.read_artifact(candidate_id, artifact) != content:
                    raise ValueError("Existing proof handoff differs from current evidence") from None
            digest = hashlib.sha256(content).hexdigest()
            folder = self.root / hashlib.sha256(candidate_id.encode()).hexdigest()[:32] / tool
            if folder.is_symlink():
                raise ValueError("Proof handoff directory cannot be a symlink")
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            folder.chmod(0o700)
            handoff_file = folder / "handoff.json"
            template_file = folder / "result-template.json"
            if handoff_file.is_symlink() or template_file.is_symlink():
                raise ValueError("Proof handoff file cannot be a symlink")
            write_private_json(handoff_file, json.loads(content))
            if not template_file.exists():
                write_private_json(template_file, {
                    "schema_version": 1,
                    "candidate_id": candidate_id,
                    "tool": tool,
                    "target_url": source,
                    "parameter": parameter,
                    "handoff_sha256": digest,
                    "observation": "inconclusive",
                    "reported_requests": 0,
                    "external_evidence_sha256": None,
                    "notes": "",
                })
            return {
                "candidate_id": candidate_id,
                "tool": tool,
                "artifact_id": artifact,
                "handoff_sha256": digest,
                "handoff_file": str(handoff_file),
                "result_template_file": str(template_file),
                "target_requests": 0,
                "execution_mode": "manual_handoff",
            }

    def import_result(
        self, candidate_id: str, tool: str, path: Path | str,
    ) -> dict[str, Any]:
        payload = _read_owner_result(Path(path))
        with self.setup.action_lock():
            setup, candidate, source = self._context(candidate_id, tool)
            handoff_id = self._artifact_id(tool, "handoff")
            handoff = self.candidates.read_artifact(candidate_id, handoff_id)
            handoff_payload = json.loads(handoff)
            if (set(payload) != {
                    "schema_version", "candidate_id", "tool", "target_url",
                    "parameter", "handoff_sha256", "observation",
                    "reported_requests", "external_evidence_sha256", "notes",
                } or type(payload["schema_version"]) is not int
                    or payload["schema_version"] != 1
                    or payload["candidate_id"] != candidate_id
                    or payload["tool"] != tool
                    or payload["target_url"] != source
                    or payload["parameter"] != handoff_payload["parameter"]
                    or payload["handoff_sha256"] != hashlib.sha256(handoff).hexdigest()
                    or not isinstance(payload["observation"], str)
                    or payload["observation"] not in {"signal", "no_signal", "inconclusive"}
                    or type(payload["reported_requests"]) is not int
                    or not 0 <= payload["reported_requests"] <= handoff_payload["manual_reported_request_limit"]
                    or not isinstance(payload["notes"], str)
                    or len(payload["notes"]) > 500
                    or (payload["external_evidence_sha256"] is not None
                        and (not isinstance(payload["external_evidence_sha256"], str)
                             or not _DIGEST.fullmatch(payload["external_evidence_sha256"])))):
                raise ValueError("Proof result does not match this handoff")
            if setup["fingerprint"] != candidate["source_trigger"]["setup_fingerprint"]:
                raise ValueError("Saved target revision changed")
            content = _encoded({
                **payload,
                "setup_fingerprint": setup["fingerprint"],
                "meaning": "owner_report_not_vulnerability_proof",
            })
            artifact = self._artifact_id(tool, "observations")
            try:
                self.candidates.attach_artifact(
                    candidate_id, artifact, kind="manual_proof_observation",
                    content=content,
                    source_refs=("baseline-control", "browser-context", handoff_id),
                )
            except FileExistsError:
                if self.candidates.read_artifact(candidate_id, artifact) != content:
                    raise ValueError("Proof observations already differ") from None
            current = self.candidates.get_candidate(candidate_id)
            if not any(artifact in item["artifact_ids"]
                       for item in current["validation_rounds"]):
                self.candidates.record_validation_round(
                    candidate_id,
                    state="CONTINUE" if payload["observation"] == "signal" else "INCONCLUSIVE",
                    artifact_ids=(artifact,),
                    next_action=f"Review owner-supplied {tool} observation and classify the candidate.",
                )
            return {
                "candidate_id": candidate_id,
                "tool": tool,
                "artifact_id": artifact,
                "evidence_sha256": hashlib.sha256(content).hexdigest(),
                "state": self.candidates.get_candidate(candidate_id)["candidate_state"]["state"],
                "target_requests": 0,
            }
