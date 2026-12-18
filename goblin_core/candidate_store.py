"""Portable, owner-only candidate and evidence ledger with bounded transitions.

This store records operator evidence. It never grants target authority or runs tools.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterator

from goblin_core.tool_agents import TOOL_AGENT_REGISTRY
from goblin_core.candidates import (
    append_candidate_runtime_event,
    build_candidate_proof_state,
    normalize_candidate_record,
)


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_KIND = re.compile(r"[a-z][a-z0-9_]{0,39}\Z")
_MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
_MAX_ARTIFACTS_PER_CANDIDATE = 64
_MAX_REVIEW_NOTES = 200
_MAX_REVIEW_OUTCOMES = 32
_REVIEW_DECISIONS = {"VALID", "DEAD", "INTERESTING_LATER", "NEEDS_PROOF"}
_ALLOWED_ROUND_STATES = {
    "CONTINUE", "NO_SIGNAL", "DISPROVEN", "INCONCLUSIVE",
    "NEEDS_OWNED_ACCOUNT_CONTEXT", "NEEDS_CONTENT_REVIEW",
}


def _identifier(value: str, label: str) -> str:
    text = str(value or "")
    if not _IDENTIFIER.fullmatch(text):
        raise ValueError(f"Invalid {label}")
    return text


def _timestamp() -> str:
    return datetime.now(UTC).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class CandidateStore:
    """Persist candidate state, replayable events, and bounded evidence blobs."""

    def __init__(self, root: Path | str) -> None:
        root_path = Path(root).expanduser()
        if root_path.is_symlink():
            raise ValueError("Candidate store root cannot be a symlink")
        root_path.mkdir(parents=True, exist_ok=True, mode=0o700)
        root_path.chmod(0o700)
        self.root = root_path.resolve()
        self.database = self.root / "candidates.sqlite3"
        if self.database.is_symlink():
            raise ValueError("Candidate database cannot be a symlink")
        descriptor = os.open(self.database, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(descriptor)
        self.database.chmod(0o600)
        with self._connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS candidates (
                    candidate_id TEXT PRIMARY KEY,
                    record_json TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    candidate_id TEXT NOT NULL REFERENCES candidates(candidate_id) ON DELETE CASCADE,
                    sequence INTEGER NOT NULL,
                    event_json TEXT NOT NULL,
                    PRIMARY KEY(candidate_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS artifacts (
                    candidate_id TEXT NOT NULL REFERENCES candidates(candidate_id) ON DELETE CASCADE,
                    artifact_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    content BLOB NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(candidate_id, artifact_id)
                );
                CREATE TABLE IF NOT EXISTS watch_cycles (
                    cycle_id TEXT PRIMARY KEY,
                    setup_fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('RUNNING', 'COMPLETED', 'FAILED', 'INTERRUPTED')),
                    started_unix REAL NOT NULL,
                    finished_unix REAL,
                    summary_json TEXT NOT NULL,
                    error_type TEXT,
                    error_message TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_watch_cycles_started
                    ON watch_cycles(started_unix DESC);
                CREATE TABLE IF NOT EXISTS tool_runs (
                    run_id TEXT PRIMARY KEY,
                    setup_fingerprint TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('RUNNING', 'COMPLETED', 'FAILED', 'INTERRUPTED')),
                    started_unix REAL NOT NULL,
                    finished_unix REAL,
                    summary_json TEXT NOT NULL,
                    error_type TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_tool_runs_started
                    ON tool_runs(started_unix DESC);
                """
            )
            # Existing portable installs used a two-tool CHECK constraint. Rebuild
            # that table once so every registered lane can share the same ledger.
            schema = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'tool_runs'"
            ).fetchone()[0]
            if "CHECK(tool IN ('rustscan', 'ffuf'))" in schema:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("ALTER TABLE tool_runs RENAME TO tool_runs_legacy")
                connection.execute("DROP INDEX IF EXISTS idx_tool_runs_started")
                connection.execute(
                    "CREATE TABLE tool_runs ("
                    "run_id TEXT PRIMARY KEY, setup_fingerprint TEXT NOT NULL, "
                    "tool TEXT NOT NULL, target_url TEXT NOT NULL, "
                    "status TEXT NOT NULL CHECK(status IN "
                    "('RUNNING', 'COMPLETED', 'FAILED', 'INTERRUPTED')), "
                    "started_unix REAL NOT NULL, finished_unix REAL, "
                    "summary_json TEXT NOT NULL, error_type TEXT)"
                )
                connection.execute(
                    "INSERT INTO tool_runs SELECT run_id, setup_fingerprint, tool, "
                    "target_url, status, started_unix, finished_unix, summary_json, "
                    "error_type FROM tool_runs_legacy"
                )
                connection.execute("DROP TABLE tool_runs_legacy")
                connection.execute(
                    "CREATE INDEX idx_tool_runs_started ON tool_runs(started_unix DESC)"
                )

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _record(connection: sqlite3.Connection, candidate_id: str) -> dict[str, Any]:
        row = connection.execute(
            "SELECT record_json FROM candidates WHERE candidate_id = ?", (candidate_id,)
        ).fetchone()
        if row is None:
            raise KeyError(candidate_id)
        return json.loads(row["record_json"])

    @staticmethod
    def _save_event(
        connection: sqlite3.Connection,
        candidate_id: str,
        record: dict[str, Any],
        entry: dict[str, Any],
    ) -> None:
        sequence = connection.execute(
            "SELECT COALESCE(MAX(sequence), 0) + 1 FROM events WHERE candidate_id = ?", (candidate_id,)
        ).fetchone()[0]
        connection.execute(
            "UPDATE candidates SET record_json = ?, revision = revision + 1, updated_at = ? "
            "WHERE candidate_id = ?",
            (_json(record), record["updated_at"], candidate_id),
        )
        connection.execute(
            "INSERT INTO events(candidate_id, sequence, event_json) VALUES (?, ?, ?)",
            (candidate_id, sequence, _json(entry)),
        )

    @staticmethod
    def _require_artifacts(
        connection: sqlite3.Connection, candidate_id: str, artifact_ids: tuple[str, ...]
    ) -> None:
        for artifact_id in artifact_ids:
            _identifier(artifact_id, "artifact ID")
            exists = connection.execute(
                "SELECT 1 FROM artifacts WHERE candidate_id = ? AND artifact_id = ?",
                (candidate_id, artifact_id),
            ).fetchone()
            if exists is None:
                raise ValueError(f"Unknown artifact reference: {artifact_id}")

    def create_candidate(
        self,
        candidate_id: str,
        *,
        title: str,
        source_trigger: dict[str, Any],
        signals: list[str] | tuple[str, ...] | set[str],
        url: str | None = None,
        evidence: dict[str, Any] | None = None,
        max_rounds: int = 2,
    ) -> dict[str, Any]:
        candidate_id = _identifier(candidate_id, "candidate ID")
        if not isinstance(source_trigger, dict) or not source_trigger:
            raise ValueError("A source trigger is required")
        if not 1 <= len(str(title or "").strip()) <= 255:
            raise ValueError("A candidate title must be between 1 and 255 characters")
        if url is not None and len(str(url)) > 2048:
            raise ValueError("Candidate URL exceeds 2048 characters")
        if len(signals) > 64 or len(_json(source_trigger)) > 16384 or len(_json(evidence or {})) > 16384:
            raise ValueError("Candidate source context exceeds its bounded size")
        if not 1 <= max_rounds <= 10:
            raise ValueError("Validation rounds must be between 1 and 10")
        now = _timestamp()
        proof = build_candidate_proof_state(
            signals=signals, source=str(source_trigger.get("source") or "unknown"),
            url=url, evidence=evidence,
        )
        record = normalize_candidate_record({
            "candidate_id": candidate_id,
            "title": str(title).strip(),
            "source_trigger": dict(source_trigger),
            "source_url": url,
            "proof_state": proof,
            "candidate_state": {"state": "NEW", "current_round": 0, "max_rounds": max_rounds},
            "next_action": proof["cheapest_next_action"],
            "artifact_lineage": [],
            "validation_rounds": [],
            "review_notes": [],
            "runtime_events": [],
            "created_at": now,
            "updated_at": now,
        })
        initial_record = json.loads(_json({key: value for key, value in record.items() if key != "runtime_events"}))
        entry = append_candidate_runtime_event(
            record, timestamp=now, event="candidate_created", state="NEW",
            payload={"record": initial_record},
        )
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT INTO candidates(candidate_id, record_json, revision, created_at, updated_at) "
                    "VALUES (?, ?, 1, ?, ?)",
                    (candidate_id, _json(record), now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise FileExistsError(candidate_id) from exc
            connection.execute(
                "INSERT INTO events(candidate_id, sequence, event_json) VALUES (?, 1, ?)",
                (candidate_id, _json(entry)),
            )
        return record

    def get_candidate(self, candidate_id: str) -> dict[str, Any]:
        candidate_id = _identifier(candidate_id, "candidate ID")
        with self._connection() as connection:
            return self._record(connection, candidate_id)

    def list_candidates(self, *, limit: int = 50) -> list[dict[str, Any]]:
        if not 1 <= limit <= 100:
            raise ValueError("Candidate list limit must be between 1 and 100")
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT record_json FROM candidates ORDER BY updated_at DESC, candidate_id LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    def replay_events(self, candidate_id: str) -> list[dict[str, Any]]:
        candidate_id = _identifier(candidate_id, "candidate ID")
        with self._connection() as connection:
            self._record(connection, candidate_id)
            rows = connection.execute(
                "SELECT event_json FROM events WHERE candidate_id = ? ORDER BY sequence", (candidate_id,)
            ).fetchall()
        return [json.loads(row["event_json"]) for row in rows]

    @staticmethod
    def _replay(events: list[dict[str, Any]]) -> dict[str, Any]:
        if not events or events[0].get("event") != "candidate_created":
            raise ValueError("Candidate creation event is missing")
        initial = events[0].get("payload", {}).get("record")
        if not isinstance(initial, dict):
            raise ValueError("Candidate creation snapshot is missing")
        record = json.loads(_json(initial))
        record["runtime_events"] = []
        for index, entry in enumerate(events):
            kind = entry.get("event")
            payload = entry.get("payload") or {}
            if index == 0:
                pass
            elif kind == "artifact_attached":
                record["artifact_lineage"].append(payload["artifact"])
            elif kind == "validation_round":
                round_record = payload["round_record"]
                record["validation_rounds"].append(round_record)
                record["candidate_state"]["state"] = round_record["state"]
                record["candidate_state"]["current_round"] = round_record["round"]
                record["next_action"] = round_record["next_action"]
            elif kind == "review_note":
                record["review_notes"].append(payload["review"])
            elif kind == "review_outcome":
                record.setdefault("review_outcomes", []).append(payload["outcome"])
            else:
                raise ValueError("Unknown candidate event")
            record["runtime_events"].append(entry)
            record["updated_at"] = entry["timestamp"]
        return record

    def replay_candidate(self, candidate_id: str) -> dict[str, Any]:
        """Rebuild the candidate record from its durable event sequence."""
        return self._replay(self.replay_events(candidate_id))

    def attach_artifact(
        self,
        candidate_id: str,
        artifact_id: str,
        *,
        kind: str,
        content: bytes,
        source_refs: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        candidate_id = _identifier(candidate_id, "candidate ID")
        artifact_id = _identifier(artifact_id, "artifact ID")
        if not _KIND.fullmatch(str(kind or "")):
            raise ValueError("Invalid artifact kind")
        if not isinstance(content, bytes) or len(content) > _MAX_ARTIFACT_BYTES:
            raise ValueError("Artifact content must be bytes no larger than 2 MiB")
        if len(source_refs) > 16 or len(set(source_refs)) != len(source_refs):
            raise ValueError("Artifact lineage must contain at most 16 unique references")
        now = _timestamp()
        metadata = {
            "artifact_id": artifact_id, "kind": kind,
            "sha256": hashlib.sha256(content).hexdigest(),
            "size_bytes": len(content), "source_refs": list(source_refs), "created_at": now,
        }
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            record = self._record(connection, candidate_id)
            if len(record["artifact_lineage"]) >= _MAX_ARTIFACTS_PER_CANDIDATE:
                raise ValueError("Candidate artifact budget exhausted")
            self._require_artifacts(connection, candidate_id, source_refs)
            try:
                connection.execute(
                    "INSERT INTO artifacts(candidate_id, artifact_id, kind, sha256, content, metadata_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (candidate_id, artifact_id, kind, metadata["sha256"], content, _json(metadata), now),
                )
            except sqlite3.IntegrityError as exc:
                raise FileExistsError(artifact_id) from exc
            record["artifact_lineage"].append(metadata)
            record["updated_at"] = now
            entry = append_candidate_runtime_event(
                record, timestamp=now, event="artifact_attached", state=record["candidate_state"]["state"],
                payload={"artifact": metadata},
            )
            self._save_event(connection, candidate_id, record, entry)
        return metadata

    def read_artifact(self, candidate_id: str, artifact_id: str) -> bytes:
        candidate_id = _identifier(candidate_id, "candidate ID")
        artifact_id = _identifier(artifact_id, "artifact ID")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT content, sha256 FROM artifacts WHERE candidate_id = ? AND artifact_id = ?",
                (candidate_id, artifact_id),
            ).fetchone()
        if row is None:
            raise KeyError(artifact_id)
        content = bytes(row["content"])
        if hashlib.sha256(content).hexdigest() != row["sha256"]:
            raise ValueError("Artifact digest mismatch")
        return content

    def verify_candidate(self, candidate_id: str) -> dict[str, Any]:
        """Check event replay, artifact lineage, and every persisted content digest."""
        candidate_id = _identifier(candidate_id, "candidate ID")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT record_json, revision FROM candidates WHERE candidate_id = ?", (candidate_id,)
            ).fetchone()
            if row is None:
                raise KeyError(candidate_id)
            record = json.loads(row["record_json"])
            event_rows = list(connection.execute(
                "SELECT sequence, event_json FROM events WHERE candidate_id = ? ORDER BY sequence", (candidate_id,)
            ))
            events = [json.loads(event["event_json"]) for event in event_rows]
            artifacts = list(connection.execute(
                "SELECT metadata_json, content, sha256 FROM artifacts WHERE candidate_id = ? ORDER BY rowid",
                (candidate_id,),
            ))
        if [event["sequence"] for event in event_rows] != list(range(1, len(events) + 1)):
            raise ValueError("Candidate event sequence mismatch")
        if record != self._replay(events):
            raise ValueError("Candidate event replay mismatch")
        metadata = [json.loads(artifact["metadata_json"]) for artifact in artifacts]
        if record.get("artifact_lineage") != metadata:
            raise ValueError("Candidate artifact lineage mismatch")
        if any(
            hashlib.sha256(bytes(artifact["content"])).hexdigest() != artifact["sha256"]
            or item["sha256"] != artifact["sha256"]
            or item["size_bytes"] != len(artifact["content"])
            for item, artifact in zip(metadata, artifacts, strict=True)
        ):
            raise ValueError("Candidate artifact digest mismatch")
        return {
            "candidate_id": candidate_id, "revision": row["revision"],
            "event_count": len(events), "artifact_count": len(artifacts),
            "validation_round_count": len(record.get("validation_rounds") or []),
        }

    def record_validation_round(
        self,
        candidate_id: str,
        *,
        state: str,
        artifact_ids: tuple[str, ...] = (),
        next_action: str | None = None,
    ) -> dict[str, Any]:
        candidate_id = _identifier(candidate_id, "candidate ID")
        if state not in _ALLOWED_ROUND_STATES:
            raise ValueError("Unsupported validation state")
        if not artifact_ids or len(artifact_ids) > 16 or len(set(artifact_ids)) != len(artifact_ids):
            raise ValueError("A round must reference between 1 and 16 unique artifacts")
        now = _timestamp()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            record = self._record(connection, candidate_id)
            self._require_artifacts(connection, candidate_id, artifact_ids)
            current = record["candidate_state"]
            if current["state"] in {"NO_SIGNAL", "DISPROVEN"}:
                raise ValueError("Terminal candidate cannot run another validation round")
            number = int(current["current_round"]) + 1
            if number > int(current["max_rounds"]):
                raise ValueError("Candidate validation budget exhausted")
            round_record = {
                "round": number, "state": state, "artifact_ids": list(artifact_ids),
                "next_action": str(next_action).strip() if next_action else None,
                "recorded_at": now,
            }
            record["validation_rounds"].append(round_record)
            current["state"] = state
            current["current_round"] = number
            record["next_action"] = round_record["next_action"]
            record["updated_at"] = now
            entry = append_candidate_runtime_event(
                record, timestamp=now, event="validation_round", state=state,
                payload={"round_record": round_record},
            )
            self._save_event(connection, candidate_id, record, entry)
        return round_record

    def add_review_note(self, candidate_id: str, note: str) -> dict[str, Any]:
        candidate_id = _identifier(candidate_id, "candidate ID")
        text = str(note or "").strip()
        if not text or len(text) > 2000:
            raise ValueError("Review note must be between 1 and 2000 characters")
        now = _timestamp()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            record = self._record(connection, candidate_id)
            if len(record["review_notes"]) >= _MAX_REVIEW_NOTES:
                raise ValueError("Candidate review-note budget exhausted")
            review = {"note": text, "recorded_at": now}
            record["review_notes"].append(review)
            record["updated_at"] = now
            entry = append_candidate_runtime_event(
                record, timestamp=now, event="review_note", state=record["candidate_state"]["state"],
                payload={"review": review},
            )
            self._save_event(connection, candidate_id, record, entry)
        return review


    def record_review_outcome(
        self, candidate_id: str, *, decision: str, note: str,
    ) -> dict[str, Any]:
        """Save one owner's classification with the evidence present at review time."""
        candidate_id = _identifier(candidate_id, "candidate ID")
        if not isinstance(decision, str) or decision not in _REVIEW_DECISIONS:
            raise ValueError("Unsupported review outcome")
        if not isinstance(note, str) or not 1 <= len(note.strip()) <= 500:
            raise ValueError("Review rationale must be between 1 and 500 characters")
        self.verify_candidate(candidate_id)
        now = _timestamp()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            record = self._record(connection, candidate_id)
            if not record["validation_rounds"]:
                raise ValueError("Review outcome requires a validation round")
            if len(record.get("review_outcomes") or []) >= _MAX_REVIEW_OUTCOMES:
                raise ValueError("Candidate review outcome budget exhausted")
            outcome = {
                "decision": decision, "note": note.strip(), "recorded_at": now,
                "basis_round": record["candidate_state"]["current_round"],
                "basis_artifact_ids": [
                    item["artifact_id"] for item in record["artifact_lineage"]
                ],
                "meaning": "owner_classification_not_vulnerability_proof",
            }
            record.setdefault("review_outcomes", []).append(outcome)
            record["updated_at"] = now
            entry = append_candidate_runtime_event(
                record, timestamp=now, event="review_outcome",
                state=record["candidate_state"]["state"], payload={"outcome": outcome},
            )
            self._save_event(connection, candidate_id, record, entry)
        return outcome

    def begin_watch_cycle(
        self, cycle_id: str, *, setup_fingerprint: str, started_unix: float,
    ) -> None:
        cycle_id = _identifier(cycle_id, "watch cycle ID")
        if not isinstance(setup_fingerprint, str) or not _FINGERPRINT.fullmatch(setup_fingerprint):
            raise ValueError("Invalid watch setup fingerprint")
        if type(started_unix) not in {int, float} or not math.isfinite(started_unix) or started_unix < 0:
            raise ValueError("Invalid watch cycle start time")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            # The cross-process cycle lock excludes a live older cycle here.
            connection.execute(
                "UPDATE watch_cycles SET status = 'INTERRUPTED', finished_unix = ?, "
                "error_type = 'ProcessInterrupted' WHERE status = 'RUNNING'",
                (started_unix,),
            )
            connection.execute(
                "INSERT INTO watch_cycles("
                "cycle_id, setup_fingerprint, status, started_unix, summary_json"
                ") VALUES (?, ?, 'RUNNING', ?, '{}')",
                (cycle_id, setup_fingerprint, started_unix),
            )

    def finish_watch_cycle(
        self, cycle_id: str, *, status: str, finished_unix: float,
        summary: dict[str, Any], error_type: str | None = None,
        error_message: str | None = None,
    ) -> None:
        cycle_id = _identifier(cycle_id, "watch cycle ID")
        if status not in {"COMPLETED", "FAILED"}:
            raise ValueError("Unsupported watch cycle outcome")
        if type(finished_unix) not in {int, float} or not math.isfinite(finished_unix) or finished_unix < 0:
            raise ValueError("Invalid watch cycle finish time")
        if not isinstance(summary, dict) or len(_json(summary)) > 16384:
            raise ValueError("Watch cycle summary exceeds its bound")
        if status == "FAILED" and (not isinstance(error_type, str) or not 1 <= len(error_type) <= 64):
            raise ValueError("Failed watch cycle requires an error type")
        if error_message is not None and (not isinstance(error_message, str) or len(error_message) > 512):
            raise ValueError("Watch cycle error message exceeds its bound")
        if status == "COMPLETED" and (error_type is not None or error_message is not None):
            raise ValueError("Completed watch cycle cannot carry an error")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT started_unix FROM watch_cycles WHERE cycle_id = ? AND status = 'RUNNING'",
                (cycle_id,),
            ).fetchone()
            if row is None:
                raise ValueError("Watch cycle is missing or already terminal")
            if finished_unix < row["started_unix"]:
                raise ValueError("Watch cycle finish precedes its start")
            changed = connection.execute(
                "UPDATE watch_cycles SET status = ?, finished_unix = ?, summary_json = ?, "
                "error_type = ?, error_message = ? WHERE cycle_id = ? AND status = 'RUNNING'",
                (status, finished_unix, _json(summary), error_type, error_message, cycle_id),
            ).rowcount
            if changed != 1:
                raise ValueError("Watch cycle is missing or already terminal")

    def list_watch_cycles(self, *, limit: int = 20) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Watch cycle list limit must be between 1 and 100")
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT cycle_id, setup_fingerprint, status, started_unix, finished_unix, "
                "summary_json, error_type, error_message FROM watch_cycles "
                "ORDER BY started_unix DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "summary": json.loads(row["summary_json"])} for row in rows]

    def latest_watch_cycle(self) -> dict[str, Any] | None:
        rows = self.list_watch_cycles(limit=1)
        return rows[0] if rows else None


    def begin_tool_run(
        self, run_id: str, *, setup_fingerprint: str, tool: str,
        target_url: str, started_unix: float,
    ) -> None:
        run_id = _identifier(run_id, "tool run ID")
        if not isinstance(setup_fingerprint, str) or not _FINGERPRINT.fullmatch(setup_fingerprint):
            raise ValueError("Invalid tool setup fingerprint")
        if tool not in TOOL_AGENT_REGISTRY and tool not in {"browser", "query_validation", "dom_xss_validation", "owned_idor_validation"}:
            raise ValueError("Unsupported tool")
        if not isinstance(target_url, str) or len(target_url) > 2048:
            raise ValueError("Invalid tool target URL")
        if type(started_unix) not in {int, float} or not math.isfinite(started_unix) or started_unix < 0:
            raise ValueError("Invalid tool start time")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "UPDATE tool_runs SET status = 'INTERRUPTED', finished_unix = ?, "
                "error_type = 'ProcessInterrupted' WHERE status = 'RUNNING'",
                (started_unix,),
            )
            connection.execute(
                "INSERT INTO tool_runs(run_id, setup_fingerprint, tool, target_url, "
                "status, started_unix, summary_json) VALUES (?, ?, ?, ?, 'RUNNING', ?, '{}')",
                (run_id, setup_fingerprint, tool, target_url, started_unix),
            )

    def finish_tool_run(
        self, run_id: str, *, status: str, finished_unix: float,
        summary: dict[str, Any], error_type: str | None = None,
    ) -> None:
        run_id = _identifier(run_id, "tool run ID")
        if status not in {"COMPLETED", "FAILED"}:
            raise ValueError("Unsupported tool outcome")
        if type(finished_unix) not in {int, float} or not math.isfinite(finished_unix) or finished_unix < 0:
            raise ValueError("Invalid tool finish time")
        if not isinstance(summary, dict) or len(_json(summary)) > 16384:
            raise ValueError("Tool summary exceeds its bound")
        if status == "FAILED" and (not isinstance(error_type, str) or not 1 <= len(error_type) <= 64):
            raise ValueError("Failed tool run requires an error type")
        if status == "COMPLETED" and error_type is not None:
            raise ValueError("Completed tool run cannot carry an error")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT started_unix FROM tool_runs WHERE run_id = ? AND status = 'RUNNING'",
                (run_id,),
            ).fetchone()
            if row is None or finished_unix < row["started_unix"]:
                raise ValueError("Tool run is missing, terminal, or has invalid time")
            connection.execute(
                "UPDATE tool_runs SET status = ?, finished_unix = ?, summary_json = ?, "
                "error_type = ? WHERE run_id = ? AND status = 'RUNNING'",
                (status, finished_unix, _json(summary), error_type, run_id),
            )

    def get_tool_run(self, run_id: str) -> dict[str, Any]:
        run_id = _identifier(run_id, "tool run ID")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT run_id, setup_fingerprint, tool, target_url, status, "
                "started_unix, finished_unix, summary_json, error_type "
                "FROM tool_runs WHERE run_id = ?", (run_id,),
            ).fetchone()
        if row is None:
            raise KeyError(run_id)
        return {**dict(row), "summary": json.loads(row["summary_json"])}

    def list_tool_runs(self, *, limit: int = 20) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Tool run limit must be between 1 and 100")
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT run_id, setup_fingerprint, tool, target_url, status, "
                "started_unix, finished_unix, summary_json, error_type "
                "FROM tool_runs ORDER BY started_unix DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "summary": json.loads(row["summary_json"])} for row in rows]

    def latest_tool_run(self) -> dict[str, Any] | None:
        rows = self.list_tool_runs(limit=1)
        return rows[0] if rows else None
