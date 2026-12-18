"""Ingest scoped watch observations into replayable candidates without probing targets."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

from goblin_core.artifacts import write_private_json
from goblin_core.candidate_store import CandidateStore
from goblin_core.public_setup import PublicSetupStore, url_allowed
from goblin_core.scope import canonical_endpoint

_MAX_WATCHED_URLS = 64
_MAX_TRANSITIONS_PER_URL = 1000
_CANDIDATE_ID = re.compile(r"watch-[0-9a-f]{32}\Z")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_STRUCTURE_PATH = re.compile(
    r"\$(?:\.[A-Za-z_][A-Za-z0-9_-]{0,63}|\[\]){0,6}:"
    r"(?:object|array|string|number|boolean|null)\Z"
)


def _valid_structure(value: Any) -> bool:
    return (
        isinstance(value, list) and len(value) <= 128
        and all(isinstance(path, str) and len(path) <= 192
                and _STRUCTURE_PATH.fullmatch(path) for path in value)
        and value == sorted(set(value))
    )


def _set_content_structure(row: dict[str, Any], structure: list[str] | None) -> None:
    if structure is None:
        row.pop("content_structure", None)
    else:
        row["content_structure"] = structure


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _valid_status(value: Any) -> bool:
    return value is None or (type(value) is int and 100 <= value <= 599)


class PublicWatchIngest:
    """Deduplicate status transitions and recover a candidate after an interrupted write."""

    def __init__(
        self, root: Path | str, *, setup: PublicSetupStore, candidates: CandidateStore,
    ) -> None:
        path = Path(root).expanduser()
        if path.is_symlink():
            raise ValueError("Watch state root cannot be a symlink")
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.chmod(0o700)
        self.root = path.resolve()
        self.state_path = self.root / "watch-state.json"
        self.lock_path = self.root / "watch-state.lock"
        self.archives = self.root / "watch-state-archives"
        if any(item.is_symlink() for item in (self.state_path, self.lock_path, self.archives)):
            raise ValueError("Watch state paths cannot be symlinks")
        self.setup = setup
        self.candidates = candidates

    @contextmanager
    def _lock(self) -> Iterator[None]:
        descriptor = os.open(
            self.lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600,
        )
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def _read_state(self, fingerprint: str) -> dict[str, Any]:
        if self.state_path.is_symlink():
            raise ValueError("Watch state cannot be a symlink")
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"schema_version": 1, "setup_fingerprint": fingerprint, "observations": {}}
        if (
            not isinstance(state, dict) or type(state.get("schema_version")) is not int
            or state["schema_version"] != 1
        ):
            raise ValueError("Watch state is invalid")
        observations = state.get("observations")
        if not isinstance(observations, dict) or len(observations) > _MAX_WATCHED_URLS:
            raise ValueError("Watch observations are invalid")
        for url, row in observations.items():
            if (
                not isinstance(url, str) or not isinstance(row, dict)
                or "http_status" not in row or not _valid_status(row["http_status"])
                or not isinstance(row.get("seen_at"), str)
                or type(row.get("sequence")) is not int
                or not 0 <= row["sequence"] <= _MAX_TRANSITIONS_PER_URL
                or ("pending_candidate_id" in row and (
                    not isinstance(row["pending_candidate_id"], str)
                    or not _CANDIDATE_ID.fullmatch(row["pending_candidate_id"])
                ))
                or (row.get("validator_fingerprint") is not None and (
                    not isinstance(row["validator_fingerprint"], str)
                    or not _FINGERPRINT.fullmatch(row["validator_fingerprint"])
                ))
                or (row.get("content_fingerprint") is not None and (
                    not isinstance(row["content_fingerprint"], str)
                    or not _FINGERPRINT.fullmatch(row["content_fingerprint"])
                ))
                or ("content_structure" in row and not _valid_structure(row["content_structure"]))
                or ("pending_validator_fingerprint" in row and (
                    not isinstance(row["pending_validator_fingerprint"], str)
                    or not _FINGERPRINT.fullmatch(row["pending_validator_fingerprint"])
                    or not isinstance(row.get("pending_validator_seen_at"), str)
                ))
                or ("pending_content_fingerprint" in row and (
                    not isinstance(row["pending_content_fingerprint"], str)
                    or not _FINGERPRINT.fullmatch(row["pending_content_fingerprint"])
                    or not isinstance(row.get("pending_content_seen_at"), str)
                ))
            ):
                raise ValueError("Watch observation entry is invalid")
        previous = state.get("setup_fingerprint")
        if (
            not isinstance(previous, str) or len(previous) != 64
            or any(char not in "0123456789abcdef" for char in previous)
        ):
            raise ValueError("Watch setup fingerprint is invalid")
        if previous != fingerprint:
            if self.archives.is_symlink():
                raise ValueError("Watch archive root cannot be a symlink")
            self.archives.mkdir(exist_ok=True, mode=0o700)
            self.archives.chmod(0o700)
            state_digest = hashlib.sha256(json.dumps(
                state, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")).hexdigest()[:16]
            archive = self.archives / f"{previous}-{state_digest}.json"
            if archive.is_symlink():
                raise ValueError("Watch archive cannot be a symlink")
            if not archive.exists():
                write_private_json(archive, state)
            return {"schema_version": 1, "setup_fingerprint": fingerprint, "observations": {}}
        return state

    def _record_followup(
        self, candidate_id: str, *, endpoint: str, fingerprint: str,
        previous_status: int | None, current_status: int | None, repeated: bool,
    ) -> None:
        """Persist a replayable second observation before advancing the baseline."""
        self.candidates.verify_candidate(candidate_id)
        trigger = self.candidates.get_candidate(candidate_id)["source_trigger"]
        if (trigger.get("endpoint") != endpoint
                or trigger.get("setup_fingerprint") != fingerprint
                or trigger.get("http_status") != previous_status):
            raise ValueError("Watch follow-up candidate lineage mismatch")
        evidence = {
            "endpoint": endpoint, "previous_status": previous_status,
            "http_status": current_status, "method": "HEAD",
            "result": "repeated" if repeated else "changed_again",
            "meaning": "availability_observation_not_vulnerability_proof",
        }
        content = json.dumps(evidence, sort_keys=True).encode("utf-8")
        try:
            self.candidates.attach_artifact(
                candidate_id, "followup", kind="watch_status_followup",
                content=content, source_refs=("transition",),
            )
        except FileExistsError:
            if self.candidates.read_artifact(candidate_id, "followup") != content:
                raise ValueError("Watch follow-up artifact mismatch") from None
        record = self.candidates.get_candidate(candidate_id)
        if record["validation_rounds"]:
            saved = record["validation_rounds"][0]
            if saved["artifact_ids"] != ["transition", "followup"]:
                raise ValueError("Watch follow-up validation mismatch")
            return
        confirmed_status = repeated and current_status is not None
        self.candidates.record_validation_round(
            candidate_id, state="CONTINUE" if confirmed_status else "INCONCLUSIVE",
            artifact_ids=("transition", "followup"),
            next_action=(
                "Review repeated status change; use browser or narrowed replay only if needed"
                if confirmed_status else "Review uncertain status before further testing"
            ),
        )

    def _record_fingerprint_candidate(
        self, *, kind: str, endpoint: str, status: int, fingerprint: str,
        prior: dict[str, Any], setup_fingerprint: str,
        content_structure: list[str] | None = None,
    ) -> dict[str, Any]:
        """Promote a second scheduled observation of one changed digest."""
        if kind not in {"validator", "content"}:
            raise ValueError("Unsupported watch fingerprint kind")
        field = f"{kind}_fingerprint"
        sequence = prior["sequence"] + 1
        if sequence > _MAX_TRANSITIONS_PER_URL:
            raise ValueError("Watch transition budget exhausted")
        old = prior[field]
        material = json.dumps(
            [kind, setup_fingerprint, endpoint, sequence, old, fingerprint],
            separators=(",", ":"),
        ).encode("utf-8")
        candidate_id = "watch-" + hashlib.sha256(material).hexdigest()[:32]
        trigger = {
            "source": f"scheduled_watch_{kind}_diff", "endpoint": endpoint,
            "http_status": status, "previous_fingerprint": old,
            field: fingerprint, "first_seen_at": prior[f"pending_{kind}_seen_at"],
            "sequence": sequence, "setup_fingerprint": setup_fingerprint,
        }
        meaning = (
            "confirmed_metadata_change_not_vulnerability_proof"
            if kind == "validator"
            else "confirmed_bounded_content_change_not_vulnerability_proof"
        )
        if kind == "content" and content_structure is not None:
            previous_structure = prior.get("content_structure")
            if previous_structure is not None:
                added = sorted(set(content_structure) - set(previous_structure))
                removed = sorted(set(previous_structure) - set(content_structure))
                trigger["semantic_diff"] = {
                    "format": "json_structure", "added_count": len(added),
                    "removed_count": len(removed), "added": added[:16],
                    "removed": removed[:16],
                    "paths_unchanged": not added and not removed,
                }
        content = json.dumps({**trigger, "meaning": meaning}, sort_keys=True).encode("utf-8")
        try:
            self.candidates.create_candidate(
                candidate_id, title=f"Watch {kind} change: {endpoint}"[:255],
                source_trigger=trigger, signals=[f"{kind}_change"], url=endpoint,
                evidence={"status_code": status}, max_rounds=6,
            )
        except FileExistsError:
            if self.candidates.get_candidate(candidate_id)["source_trigger"] != trigger:
                raise ValueError("Watch candidate ID collision") from None
        artifact_id = f"{kind}-diff"
        try:
            self.candidates.attach_artifact(
                candidate_id, artifact_id, kind=f"watch_{kind}_diff", content=content,
            )
        except FileExistsError:
            if self.candidates.read_artifact(candidate_id, artifact_id) != content:
                raise ValueError("Watch fingerprint artifact mismatch") from None
        record = self.candidates.get_candidate(candidate_id)
        if not record["validation_rounds"]:
            next_action = (
                "Review confirmed metadata change and capture content evidence if useful"
                if kind == "validator"
                else "Review bounded content change and capture browser evidence if needed"
            )
            self.candidates.record_validation_round(
                candidate_id, state="CONTINUE", artifact_ids=(artifact_id,),
                next_action=next_action,
            )
        elif record["validation_rounds"][0]["artifact_ids"] != [artifact_id]:
            raise ValueError("Watch fingerprint validation mismatch")
        prior["sequence"] = sequence
        prior["seen_at"] = _now()
        prior[field] = fingerprint
        if kind == "content":
            _set_content_structure(prior, content_structure)
        prior.pop(f"pending_{kind}_fingerprint", None)
        prior.pop(f"pending_{kind}_seen_at", None)
        return {"result": "candidate", "candidate_id": candidate_id}

    def ingest(
        self, observation: Any, *, expected_setup_fingerprint: str | None = None,
        collected_by_watch: bool = False, validator_fingerprint: str | None = None,
        content_fingerprint: str | None = None,
        content_structure: list[str] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(observation, dict) or set(observation) != {"endpoint", "http_status"}:
            raise ValueError("Watch observation needs only endpoint and http_status")
        endpoint = canonical_endpoint(observation["endpoint"])
        if len(endpoint) > 2048:
            raise ValueError("Watch endpoint exceeds 2048 characters")
        status = observation["http_status"]
        if not _valid_status(status):
            raise ValueError("Watch HTTP status must be 100-599 or null")
        if validator_fingerprint is not None and (
            not collected_by_watch or not isinstance(validator_fingerprint, str)
            or not _FINGERPRINT.fullmatch(validator_fingerprint)
        ):
            raise ValueError("Watch validator fingerprint must come from a bounded probe")
        if content_fingerprint is not None and (
            not collected_by_watch or not isinstance(content_fingerprint, str)
            or not _FINGERPRINT.fullmatch(content_fingerprint)
        ):
            raise ValueError("Watch content fingerprint must come from a bounded probe")
        if content_structure is not None and (
            not collected_by_watch or content_fingerprint is None
            or not _valid_structure(content_structure)
        ):
            raise ValueError("Watch JSON structure must come from a bounded content probe")
        with self.setup.action_lock(), self._lock():
            setup_record = self.setup.load()
            if setup_record is None:
                raise ValueError("Authorized setup is required before watch ingestion")
            config = setup_record["configuration"]
            content_mode = config.get("watch_content", False)
            if (content_mode and validator_fingerprint is not None
                    or not content_mode and content_fingerprint is not None):
                raise ValueError("Watch fingerprint does not match authorized setup mode")
            fingerprint = setup_record["fingerprint"]
            if expected_setup_fingerprint is not None and fingerprint != expected_setup_fingerprint:
                raise ValueError("Authorized setup changed before watch ingestion")
            if not url_allowed(config, endpoint):
                raise ValueError("Watch observation is outside current authorized scope")
            state = self._read_state(fingerprint)
            observations = state["observations"]
            prior = observations.get(endpoint)
            if prior is None:
                if len(observations) >= _MAX_WATCHED_URLS:
                    raise ValueError("Watch observation URL budget exhausted")
                observations[endpoint] = {
                    "http_status": status, "sequence": 0, "seen_at": _now(),
                    "validator_fingerprint": validator_fingerprint,
                    "content_fingerprint": content_fingerprint,
                }
                _set_content_structure(observations[endpoint], content_structure)
                write_private_json(self.state_path, state)
                return {"result": "baseline"}
            old_status = prior["http_status"]
            pending = prior.get("pending_candidate_id")
            if old_status == status:
                if pending and collected_by_watch:
                    self._record_followup(
                        pending, endpoint=endpoint, fingerprint=fingerprint,
                        previous_status=old_status, current_status=status, repeated=True,
                    )
                    prior.pop("pending_candidate_id")
                    prior["seen_at"] = _now()
                    prior["validator_fingerprint"] = validator_fingerprint
                    prior["content_fingerprint"] = content_fingerprint
                    _set_content_structure(prior, content_structure)
                    for kind in ("validator", "content"):
                        prior.pop(f"pending_{kind}_fingerprint", None)
                        prior.pop(f"pending_{kind}_seen_at", None)
                    write_private_json(self.state_path, state)
                    return {"result": "validated", "candidate_id": pending}
                if not collected_by_watch or status is None:
                    return {"result": "unchanged"}
                kind = "content" if content_mode else "validator"
                field = f"{kind}_fingerprint"
                current_fingerprint = content_fingerprint if content_mode else validator_fingerprint
                old_fingerprint = prior.get(field)
                pending_field = f"pending_{kind}_fingerprint"
                pending_seen = f"pending_{kind}_seen_at"
                if current_fingerprint is None or old_fingerprint == current_fingerprint:
                    if pending_field in prior:
                        prior.pop(pending_field)
                        prior.pop(pending_seen, None)
                        write_private_json(self.state_path, state)
                    return {"result": "unchanged"}
                if old_fingerprint is None:
                    prior[field] = current_fingerprint
                    if content_mode:
                        _set_content_structure(prior, content_structure)
                    write_private_json(self.state_path, state)
                    return {"result": "unchanged"}
                if prior.get(pending_field) != current_fingerprint:
                    prior[pending_field] = current_fingerprint
                    prior[pending_seen] = _now()
                    write_private_json(self.state_path, state)
                    return {"result": "content_pending" if content_mode else "metadata_pending"}
                result = self._record_fingerprint_candidate(
                    kind=kind, endpoint=endpoint, status=status,
                    fingerprint=current_fingerprint, prior=prior,
                    setup_fingerprint=fingerprint, content_structure=content_structure,
                )
                write_private_json(self.state_path, state)
                return result
            if pending and collected_by_watch:
                self._record_followup(
                    pending, endpoint=endpoint, fingerprint=fingerprint,
                    previous_status=old_status, current_status=status, repeated=False,
                )
            sequence = prior["sequence"] + 1
            if sequence > _MAX_TRANSITIONS_PER_URL:
                raise ValueError("Watch transition budget exhausted")
            material = json.dumps(
                [fingerprint, endpoint, sequence, old_status, status], separators=(",", ":")
            ).encode("utf-8")
            candidate_id = "watch-" + hashlib.sha256(material).hexdigest()[:32]
            trigger = {
                "source": "operator_watch_observation", "endpoint": endpoint,
                "previous_status": old_status, "http_status": status,
                "sequence": sequence, "setup_fingerprint": fingerprint,
            }
            evidence = {
                **trigger, "meaning": "availability_change_not_vulnerability_proof",
            }
            content = json.dumps(evidence, sort_keys=True).encode("utf-8")
            try:
                self.candidates.create_candidate(
                    candidate_id, title=f"Watch status change: {endpoint}"[:255],
                    source_trigger=trigger, signals=["status_change"], url=endpoint,
                    evidence={"status_change": True}, max_rounds=6,
                )
            except FileExistsError:
                existing = self.candidates.get_candidate(candidate_id)
                if existing.get("source_trigger") != trigger:
                    raise ValueError("Watch candidate ID collision") from None
            try:
                self.candidates.attach_artifact(
                    candidate_id, "transition", kind="watch_status_transition", content=content,
                )
            except FileExistsError:
                saved = self.candidates.read_artifact(candidate_id, "transition")
                if saved != content:
                    raise ValueError("Watch transition artifact mismatch") from None
            observations[endpoint] = {
                "http_status": status, "sequence": sequence, "seen_at": _now(),
                "pending_candidate_id": candidate_id,
                "validator_fingerprint": validator_fingerprint,
                "content_fingerprint": content_fingerprint,
            }
            _set_content_structure(observations[endpoint], content_structure)
            write_private_json(self.state_path, state)
            return {"result": "candidate", "candidate_id": candidate_id}
