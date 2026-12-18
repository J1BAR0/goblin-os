"""Review-gated, model-neutral public experiment ledger.

MCP clients may propose bounded work. Only the local owner can approve a plan,
link a recorded tool run, or dispatch a reviewed bounded adapter.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import secrets
from pathlib import Path
import sqlite3
import time
from typing import Any, Iterator

from goblin_core.candidate_store import CandidateStore
from goblin_core.public_planning import OWNER_DISPATCH_MIN_SECONDS, PublicToolPlanner
from goblin_core.public_setup import PublicSetupStore


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class PublicExperimentStore:
    def __init__(self, state: Path | str) -> None:
        self.setup = PublicSetupStore(state)
        self.candidates = CandidateStore(self.setup.root / "candidates")
        self.planner = PublicToolPlanner(self.setup.root)
        self.database = self.setup.root / "experiments.sqlite3"
        if self.database.is_symlink():
            raise ValueError("Experiment database cannot be a symlink")
        descriptor = os.open(
            self.database, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600,
        )
        os.close(descriptor)
        self.database.chmod(0o600)
        with self._connection() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS experiments (
                    experiment_id TEXT PRIMARY KEY,
                    candidate_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL UNIQUE,
                    setup_fingerprint TEXT NOT NULL,
                    proposal_json TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN
                        ('PROPOSED', 'APPROVED', 'REJECTED', 'RECORDED')),
                    created_unix REAL NOT NULL,
                    reviewed_unix REAL,
                    model_execution_allowed INTEGER NOT NULL DEFAULT 0,
                    archive_query_allowed INTEGER NOT NULL DEFAULT 0,
                    provider_query_allowed INTEGER NOT NULL DEFAULT 0,
                    result_run_id TEXT UNIQUE,
                    result_artifact_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_experiments_candidate
                    ON experiments(candidate_id, created_unix DESC);
                CREATE TABLE IF NOT EXISTS experiment_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    experiment_id TEXT NOT NULL,
                    attempt_number INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN
                        ('RUNNING', 'COMPLETED', 'FAILED', 'INTERRUPTED')),
                    started_unix REAL NOT NULL,
                    deadline_unix REAL NOT NULL,
                    finished_unix REAL,
                    result_run_id TEXT,
                    error_type TEXT,
                    handoff_error_type TEXT,
                    initiator TEXT NOT NULL DEFAULT 'OWNER_CLI',
                    UNIQUE(experiment_id, attempt_number)
                );
                CREATE INDEX IF NOT EXISTS idx_experiment_attempts
                    ON experiment_attempts(experiment_id, attempt_number DESC);
                CREATE TABLE IF NOT EXISTS experiment_budget_revisions (
                    experiment_id TEXT NOT NULL,
                    revision_number INTEGER NOT NULL,
                    revised_unix REAL NOT NULL,
                    prior_status TEXT NOT NULL,
                    old_budget_seconds INTEGER NOT NULL,
                    old_max_requests INTEGER NOT NULL,
                    new_budget_seconds INTEGER NOT NULL,
                    new_max_requests INTEGER NOT NULL,
                    PRIMARY KEY(experiment_id, revision_number)
                );
            """)
            connection.execute("BEGIN IMMEDIATE")
            experiment_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(experiments)")
            }
            for name in (
                "model_execution_allowed", "archive_query_allowed", "provider_query_allowed",
            ):
                if name not in experiment_columns:
                    connection.execute(
                        f"ALTER TABLE experiments ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0"
                    )
            attempt_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(experiment_attempts)")
            }
            if "initiator" not in attempt_columns:
                connection.execute(
                    "ALTER TABLE experiment_attempts ADD COLUMN initiator "
                    "TEXT NOT NULL DEFAULT 'OWNER_CLI'"
                )

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database, timeout=10.0)
        connection.row_factory = sqlite3.Row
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
    def _record(row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["proposal"] = json.loads(record.pop("proposal_json"))
        record["plan"] = json.loads(record.pop("plan_json"))
        record["plan"]["persisted"] = True
        for name in (
            "model_execution_allowed", "archive_query_allowed", "provider_query_allowed",
        ):
            record[name] = bool(record[name])
        return record

    @staticmethod
    def _latest_attempt(
        connection: sqlite3.Connection, experiment_id: str,
    ) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT attempt_id, attempt_number, status, started_unix, deadline_unix, "
            "finished_unix, result_run_id, error_type, handoff_error_type, initiator "
            "FROM experiment_attempts "
            "WHERE experiment_id = ? ORDER BY attempt_number DESC LIMIT 1",
            (experiment_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def _budget_revisions(
        connection: sqlite3.Connection, experiment_id: str,
    ) -> list[dict[str, Any]]:
        rows = connection.execute(
            "SELECT revision_number, revised_unix, prior_status, "
            "old_budget_seconds, old_max_requests, "
            "new_budget_seconds, new_max_requests "
            "FROM experiment_budget_revisions WHERE experiment_id = ? "
            "ORDER BY revision_number",
            (experiment_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get(self, experiment_id: str) -> dict[str, Any]:
        if not isinstance(experiment_id, str) or not experiment_id.startswith("exp-") or len(experiment_id) != 52:
            raise ValueError("Invalid experiment ID")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM experiments WHERE experiment_id = ?", (experiment_id,),
            ).fetchone()
            if row is None:
                raise KeyError(experiment_id)
            attempt = self._latest_attempt(connection, experiment_id)
            revisions = self._budget_revisions(connection, experiment_id)
        result = self._record(row)
        result["attempt"] = attempt
        result["budget_revisions"] = revisions
        return result

    def list(self, *, candidate_id: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Experiment limit must be between 1 and 100")
        if candidate_id is not None:
            self.candidates.verify_candidate(candidate_id)
        with self._connection() as connection:
            if candidate_id is None:
                rows = connection.execute(
                    "SELECT * FROM experiments ORDER BY created_unix DESC, rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM experiments WHERE candidate_id = ? "
                    "ORDER BY created_unix DESC, rowid DESC LIMIT ?",
                    (candidate_id, limit),
                ).fetchall()
            results = []
            for row in rows:
                item = self._record(row)
                item["attempt"] = self._latest_attempt(connection, item["experiment_id"])
                item["budget_revisions"] = self._budget_revisions(
                    connection, item["experiment_id"],
                )
                results.append(item)
        return results

    def propose(self, proposal: dict[str, Any]) -> dict[str, Any]:
        with self.setup.action_lock():
            plan = {**self.planner.validate(proposal), "persisted": True}
            experiment_id = "exp-" + plan["fingerprint"][:48]
            self.candidates.verify_candidate(plan["candidate_id"])
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                count = connection.execute(
                    "SELECT COUNT(*) FROM experiments WHERE candidate_id = ?",
                    (plan["candidate_id"],),
                ).fetchone()[0]
                existing = connection.execute(
                    "SELECT * FROM experiments WHERE experiment_id = ?", (experiment_id,),
                ).fetchone()
                already_existed = existing is not None
                if existing is None:
                    if count >= 16:
                        raise ValueError("Candidate experiment budget exhausted")
                    connection.execute(
                        "INSERT INTO experiments(experiment_id, candidate_id, fingerprint, "
                        "setup_fingerprint, proposal_json, plan_json, status, created_unix) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'PROPOSED', ?)",
                        (
                            experiment_id, plan["candidate_id"], plan["fingerprint"],
                            plan["setup_fingerprint"], _json(proposal), _json(plan), time.time(),
                        ),
                    )
                    existing = connection.execute(
                        "SELECT * FROM experiments WHERE experiment_id = ?", (experiment_id,),
                    ).fetchone()
        result = self._record(existing)
        result["already_existed"] = already_existed
        return result

    def revise_budget(
        self, experiment_id: str, *, budget_seconds: int, max_requests: int,
        confirmed_owner: bool,
    ) -> dict[str, Any]:
        """Owner changes only budgets; previous approval is withdrawn before dispatch."""
        if confirmed_owner is not True:
            raise ValueError("Explicit local owner budget revision confirmation is required")
        with self.setup.action_lock():
            existing = self.get(experiment_id)
            if existing["status"] not in {"PROPOSED", "APPROVED"}:
                raise ValueError("Only an unrecorded experiment can be revised")
            if existing["attempt"] is not None or existing["result_run_id"] is not None:
                raise ValueError("An attempted experiment cannot be revised")
            if len(existing["budget_revisions"]) >= 16:
                raise ValueError("Experiment budget revision limit reached")
            old = existing["proposal"]
            if old["budget_seconds"] == budget_seconds and old["max_requests"] == max_requests:
                raise ValueError("Experiment budgets are unchanged")
            proposal = {
                **old, "budget_seconds": budget_seconds, "max_requests": max_requests,
            }
            checked = self.planner.validate(proposal)
            if (
                checked["fingerprint"] != existing["fingerprint"]
                or checked["setup_fingerprint"] != existing["setup_fingerprint"]
            ):
                raise ValueError("Experiment scope or identity changed")
            plan = {**checked, "persisted": True}
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                changed = connection.execute(
                    "UPDATE experiments SET proposal_json = ?, plan_json = ?, "
                    "status = 'PROPOSED', reviewed_unix = NULL, "
                    "model_execution_allowed = 0, archive_query_allowed = 0, "
                    "provider_query_allowed = 0 "
                    "WHERE experiment_id = ? AND status = ? AND proposal_json = ? "
                    "AND NOT EXISTS (SELECT 1 FROM experiment_attempts "
                    "WHERE experiment_id = ?)",
                    (
                        _json(proposal), _json(plan), experiment_id,
                        existing["status"], _json(old), experiment_id,
                    ),
                ).rowcount
                if changed != 1:
                    raise ValueError("Experiment changed during budget revision")
                number = len(existing["budget_revisions"]) + 1
                connection.execute(
                    "INSERT INTO experiment_budget_revisions("
                    "experiment_id, revision_number, revised_unix, prior_status, "
                    "old_budget_seconds, old_max_requests, "
                    "new_budget_seconds, new_max_requests) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        experiment_id, number, time.time(), existing["status"],
                        old["budget_seconds"], old["max_requests"],
                        budget_seconds, max_requests,
                    ),
                )
        return self.get(experiment_id)

    def review(
        self, experiment_id: str, *, decision: str, confirmed_owner: bool,
        allow_model_execution: bool = False,
        allow_archive_query: bool = False,
        allow_provider_query: bool = False,
    ) -> dict[str, Any]:
        if confirmed_owner is not True:
            raise ValueError("Explicit local owner review confirmation is required")
        if decision not in {"approve", "reject"}:
            raise ValueError("Review decision must be approve or reject")
        if any(type(value) is not bool for value in (
            allow_model_execution, allow_archive_query, allow_provider_query,
        )):
            raise ValueError("Execution grants must be booleans")
        if decision == "reject" and any((
            allow_model_execution, allow_archive_query, allow_provider_query,
        )):
            raise ValueError("Rejected plans cannot receive execution grants")
        if not allow_model_execution and (allow_archive_query or allow_provider_query):
            raise ValueError("Provider grants require model execution approval")
        existing = self.get(experiment_id)
        if existing["status"] != "PROPOSED":
            raise ValueError("Experiment was already reviewed")
        with self.setup.action_lock():
            if decision == "approve":
                checked = self.planner.validate(existing["proposal"])
                if (
                    checked["fingerprint"] != existing["fingerprint"]
                    or _json(checked["experiment"]) != _json(existing["plan"]["experiment"])
                    or checked["setup_fingerprint"] != existing["setup_fingerprint"]
                ):
                    raise ValueError("Experiment plan changed")
                if checked["execution_mode"] in {"unavailable", "direct_cli_only"}:
                    raise ValueError("Public approved experiment adapter is unavailable for this agent")
                current = self.setup.load()
                if current is None or current["fingerprint"] != existing["setup_fingerprint"]:
                    raise ValueError("Saved target revision changed before approval")
                agent = checked["experiment"]["agent"]
                if allow_archive_query and agent not in {"gau", "waybackurls"}:
                    raise ValueError("Archive query consent applies only to archive agents")
                if allow_provider_query and agent not in {"subfinder", "dnsx", "interactsh", "vulnx"}:
                    raise ValueError("Provider query consent applies only to provider agents")
                if allow_model_execution:
                    if agent in {"gau", "waybackurls"} and not allow_archive_query:
                        raise ValueError("Model archive execution needs owner archive consent")
                    if agent in {"subfinder", "dnsx", "interactsh", "vulnx"} and not allow_provider_query:
                        raise ValueError("Model provider execution needs owner provider consent")
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                changed = connection.execute(
                    "UPDATE experiments SET status = ?, reviewed_unix = ?, "
                    "model_execution_allowed = ?, archive_query_allowed = ?, "
                    "provider_query_allowed = ? "
                    "WHERE experiment_id = ? AND status = 'PROPOSED' "
                    "AND proposal_json = ?",
                    (
                        "APPROVED" if decision == "approve" else "REJECTED",
                        time.time(), int(allow_model_execution), int(allow_archive_query),
                        int(allow_provider_query), experiment_id,
                        _json(existing["proposal"]),
                    ),
                ).rowcount
                if changed != 1:
                    raise ValueError("Experiment was already reviewed")
        return self.get(experiment_id)

    def run_approved(
        self, experiment_id: str, *,
        confirmed_permission: bool,
        confirmed_archive_query: bool = False,
        confirmed_provider_query: bool = False,
        retry_failed: bool = False,
        burp_proxy: str = "http://127.0.0.1:8080",
        xssfinder_path: Path | str | None = None,
        interactsh_server: str = "https://oast.pro",
        mcp_invoked: bool = False,
    ) -> dict[str, Any]:
        """Claim one reviewed lease and dispatch only a supported bounded adapter."""
        if confirmed_permission is not True:
            raise ValueError("Confirm permission for this active experiment run")
        with self.setup.action_lock():
            existing = self.get(experiment_id)
            if existing["status"] != "APPROVED":
                raise ValueError("Only an approved experiment can be dispatched")
            if mcp_invoked:
                if not existing["model_execution_allowed"]:
                    raise ValueError("Owner did not grant MCP execution for this experiment")
                confirmed_archive_query = existing["archive_query_allowed"]
                confirmed_provider_query = existing["provider_query_allowed"]
            checked = self.planner.validate(existing["proposal"])
            if (
                checked["fingerprint"] != existing["fingerprint"]
                or _json(checked["experiment"]) != _json(existing["plan"]["experiment"])
            ):
                raise ValueError("Approved experiment no longer matches current scope")
            experiment = checked["experiment"]
            agent = experiment["agent"]
            if agent not in OWNER_DISPATCH_MIN_SECONDS:
                raise ValueError("This agent has no reviewed experiment dispatcher")
            if agent in {"gau", "waybackurls"} and confirmed_archive_query is not True:
                raise ValueError("Confirm third-party archive disclosure for this run")
            if agent in {"subfinder", "dnsx", "interactsh", "vulnx"} and confirmed_provider_query is not True:
                raise ValueError("Confirm third-party passive provider disclosure for this run")
            minimum = OWNER_DISPATCH_MIN_SECONDS[agent]
            if experiment["budget_seconds"] < minimum:
                raise ValueError(f"{agent} experiment needs at least a {minimum}-second time budget")
            if len(experiment["targets"]) != 1:
                raise ValueError("Reviewed dispatcher accepts one exact target")
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                current_plan = connection.execute(
                    "SELECT status, proposal_json, reviewed_unix FROM experiments "
                    "WHERE experiment_id = ?",
                    (experiment_id,),
                ).fetchone()
                if (
                    current_plan is None or current_plan["status"] != "APPROVED"
                    or current_plan["proposal_json"] != _json(existing["proposal"])
                    or current_plan["reviewed_unix"] != existing["reviewed_unix"]
                ):
                    raise ValueError("Approved experiment changed before dispatch")
                previous = connection.execute(
                    "SELECT status, deadline_unix, attempt_number FROM experiment_attempts "
                    "WHERE experiment_id = ? ORDER BY attempt_number DESC LIMIT 1",
                    (experiment_id,),
                ).fetchone()
                now = time.time()
                if previous is not None:
                    if previous["status"] == "RUNNING" and now <= previous["deadline_unix"]:
                        raise ValueError("Experiment already has an active lease")
                    if not retry_failed:
                        raise ValueError("Explicit retry is required after an earlier attempt")
                    if previous["status"] == "RUNNING":
                        connection.execute(
                            "UPDATE experiment_attempts SET status = 'INTERRUPTED', "
                            "finished_unix = ?, error_type = 'LeaseExpired' "
                            "WHERE experiment_id = ? AND attempt_number = ? AND status = 'RUNNING'",
                            (now, experiment_id, previous["attempt_number"]),
                        )
                number = int(previous["attempt_number"]) + 1 if previous is not None else 1
                if number > 3:
                    raise ValueError("Experiment attempt budget exhausted")
                attempt_id = "attempt-" + secrets.token_hex(16)
                connection.execute(
                    "INSERT INTO experiment_attempts(attempt_id, experiment_id, "
                    "attempt_number, status, started_unix, deadline_unix, initiator) "
                    "VALUES (?, ?, ?, 'RUNNING', ?, ?, ?)",
                    (
                        attempt_id, experiment_id, number, now,
                        now + experiment["budget_seconds"] + 30,
                        "MCP" if mcp_invoked else "OWNER_CLI",
                    ),
                )
        run_id: str | None = None
        status = "FAILED"
        error_type: str | None = None
        candidate_handoff: dict[str, Any] | None = None
        handoff_error_type: str | None = None
        try:
            if agent == "baseline_control":
                from goblin_core.public_baseline import PublicBaselineRunner

                result = PublicBaselineRunner(self.setup.root).run_once(existing["candidate_id"])
                run_id = result["run_id"]
            elif agent in {"gau", "waybackurls"}:
                from goblin_core.public_history import PublicHistoryRunner

                result = PublicHistoryRunner(self.setup.root).run_once(
                    experiment["targets"][0], sources=(agent,),
                )
                run_id = result[0]["run_id"]
            elif agent == "subfinder":
                from goblin_core.public_inventory import PublicInventoryRunner

                result = PublicInventoryRunner(self.setup.root).run_once(
                    experiment["targets"][0],
                )
                run_id = result["run_id"]
            elif agent == "dnsx":
                from goblin_core.public_resolve import PublicDnsxRunner

                result = PublicDnsxRunner(self.setup.root).run_once(
                    experiment["targets"][0],
                )
                run_id = result["run_id"]
            elif agent == "katana":
                from goblin_core.public_katana import PublicKatanaRunner

                result = PublicKatanaRunner(self.setup.root).run_once(
                    experiment["targets"][0],
                )
                run_id = result["run_id"]
            elif agent == "js":
                from goblin_core.public_script import PublicScriptRunner

                result = PublicScriptRunner(self.setup.root).run_once(
                    experiment["targets"][0], max_requests=experiment["max_requests"],
                )
                run_id = result["run_id"]
            elif agent == "httpx":
                from goblin_core.public_httpx_probe import PublicHttpxRunner

                result = PublicHttpxRunner(self.setup.root).run_once(
                    experiment["targets"][0],
                )
                run_id = result["run_id"]
            elif agent == "browser":
                from goblin_core.public_browser import PublicBrowserRunner

                result = PublicBrowserRunner(self.setup.root).run_once(
                    existing["candidate_id"], max_requests=experiment["max_requests"],
                )
                run_id = result["run_id"]
            elif agent == "burp":
                from goblin_core.public_burp_automation import PublicAutomatedBurpRunner

                result = PublicAutomatedBurpRunner(self.setup.root).run_once(
                    existing["candidate_id"], proxy=burp_proxy,
                )
                run_id = result["run_id"]
            elif agent in {"dalfox", "xssfinder", "ghauri"}:
                from goblin_core.public_proof_automation import PublicAutomatedProofRunner

                result = PublicAutomatedProofRunner(self.setup.root).run_once(
                    existing["candidate_id"], tool=agent,
                    parameter=experiment["parameter"],
                    xssfinder_path=xssfinder_path,
                    timeout=min(experiment["budget_seconds"] - 10, 90),
                    request_cap=experiment["max_requests"],
                )
                run_id = result["run_id"]
            elif agent == "interactsh":
                from goblin_core.public_interactsh import PublicInteractshRunner

                result = PublicInteractshRunner(self.setup.root).run_once(
                    existing["candidate_id"], parameter=experiment["parameter"],
                    server_url=interactsh_server, confirmed_provider_query=True,
                    poll_seconds=min(30, experiment["budget_seconds"] - 30),
                )
                run_id = result["run_id"]
            elif agent == "nuclei":
                from goblin_core.public_nuclei import PublicNucleiRunner

                result = PublicNucleiRunner(self.setup.root).run_once(
                    existing["candidate_id"],
                )
                run_id = result["run_id"]
            elif agent == "vulnx":
                from goblin_core.public_vulnx import PublicVulnxRunner

                result = PublicVulnxRunner(self.setup.root).run_once(
                    existing["candidate_id"], experiment["cve_id"],
                )
                run_id = result["run_id"]
            else:
                from urllib.parse import urlsplit

                from goblin_core.public_discovery import (
                    DEFAULT_PORTS, DEFAULT_WORDS, PublicDiscoveryRunner,
                )

                target = experiment["targets"][0]
                if agent == "rustscan":
                    parsed = urlsplit(target)
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    ports = tuple(dict.fromkeys((port, *DEFAULT_PORTS)))[:experiment["max_requests"]]
                    result = PublicDiscoveryRunner(self.setup.root).run_selected(
                        target, tool="rustscan", ports=ports,
                    )
                else:
                    words = DEFAULT_WORDS[:experiment["max_requests"]]
                    result = PublicDiscoveryRunner(self.setup.root).run_selected(
                        target, tool="ffuf", words=words,
                    )
                run_id = result[0]["run_id"]
            run = self.candidates.get_tool_run(run_id)
            if run["started_unix"] < now:
                raise ValueError("Tool run began before the approved lease")
            self.record_result(experiment_id, run_id=run_id, attempt_id=attempt_id)
            if agent in {"gau", "waybackurls", "ffuf", "js", "katana"}:
                from goblin_core.public_tool_candidates import PublicToolCandidatePromoter

                try:
                    candidate_handoff = PublicToolCandidatePromoter(self.setup.root).promote(run_id)
                except (KeyError, OSError, ValueError) as exc:
                    handoff_error_type = type(exc).__name__[:64]
            status = "COMPLETED"
        except Exception as exc:
            error_type = type(exc).__name__[:64]
            raise
        finally:
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "UPDATE experiment_attempts SET status = ?, finished_unix = ?, "
                    "result_run_id = ?, error_type = ?, handoff_error_type = ? "
                    "WHERE attempt_id = ? AND status = 'RUNNING'",
                    (status, time.time(), run_id, error_type, handoff_error_type, attempt_id),
                )
        return {
            "experiment": self.get(experiment_id), "attempt_id": attempt_id,
            "run_id": run_id, "candidate_handoff": candidate_handoff,
            "handoff_error_type": handoff_error_type,
        }

    def record_result(
        self, experiment_id: str, *, run_id: str, attempt_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(run_id, str) or not run_id.startswith("tool-") or len(run_id) > 64:
            raise ValueError("Invalid tool run ID")
        with self.setup.action_lock():
            existing = self.get(experiment_id)
            if existing["status"] != "APPROVED":
                raise ValueError("Only an approved experiment can accept a result")
            current = self.setup.load()
            if current is None or current["fingerprint"] != existing["setup_fingerprint"]:
                raise ValueError("Saved target revision changed before result write-back")
            self.candidates.verify_candidate(existing["candidate_id"])
            run = self.candidates.get_tool_run(run_id)
            experiment = existing["plan"]["experiment"]
            if (
                run["setup_fingerprint"] != existing["setup_fingerprint"]
                or run["tool"] != experiment["agent"]
                or run["target_url"] not in experiment["targets"]
                or run["status"] not in {"COMPLETED", "FAILED"}
                or run["started_unix"] < existing["reviewed_unix"]
            ):
                raise ValueError("Tool run does not match the approved experiment")
            if (
                run["status"] == "COMPLETED"
                and run["finished_unix"] - run["started_unix"] > experiment["budget_seconds"]
            ):
                raise ValueError("Tool result exceeds the approved time budget")
            summary = run["summary"]
            request_count = {
                "rustscan": len(summary.get("ports_checked", [])),
                "ffuf": summary.get("routes_checked"),
                "baseline_control": summary.get("request_count"),
                "browser": summary.get("request_count"),
                "gau": 1,
                "waybackurls": 1,
                "subfinder": summary.get("query_count"),
                "dnsx": summary.get("query_count"),
                "httpx": summary.get("request_count"),
                "js": summary.get("request_count"),
                "nuclei": summary.get("request_count"),
                "katana": summary.get("request_count"),
                "burp": summary.get("request_count"),
                "dalfox": summary.get("request_count"),
                "xssfinder": summary.get("request_count"),
                "ghauri": summary.get("request_count"),
                "interactsh": summary.get("request_count"),
                "vulnx": summary.get("query_count"),
            }.get(experiment["agent"])
            if run["status"] == "COMPLETED" and (
                type(request_count) is not int
                or request_count < 1
                or request_count > experiment["max_requests"]
            ):
                raise ValueError("Tool result exceeds the approved request budget")
            source_refs: tuple[str, ...] = ()
            if experiment["agent"] == "baseline_control" and run["status"] == "COMPLETED":
                if (
                    summary.get("candidate_id") != existing["candidate_id"]
                    or summary.get("artifact_id") != "baseline-control"
                ):
                    raise ValueError("Baseline result does not reference this candidate")
                evidence = self.candidates.read_artifact(
                    existing["candidate_id"], "baseline-control",
                )
                if hashlib.sha256(evidence).hexdigest() != summary.get("evidence_sha256"):
                    raise ValueError("Baseline result digest does not match saved evidence")
                source_refs = ("baseline-control",)
            if experiment["agent"] == "browser" and run["status"] == "COMPLETED":
                if (summary.get("candidate_id") != existing["candidate_id"]
                        or summary.get("artifact_id") != "browser-context"):
                    raise ValueError("Browser result does not reference this candidate")
                evidence = self.candidates.read_artifact(existing["candidate_id"], "browser-context")
                if hashlib.sha256(evidence).hexdigest() != summary.get("evidence_sha256"):
                    raise ValueError("Browser result digest does not match saved evidence")
                source_refs = ("browser-context",)
            if experiment["agent"] in {"burp", "dalfox", "xssfinder", "ghauri", "interactsh"} and run["status"] == "COMPLETED":
                proof_id = experiment["agent"] + "-automated"
                cap = summary.get("request_cap")
                if (
                    summary.get("candidate_id") != existing["candidate_id"]
                    or summary.get("parameter") != experiment.get("parameter")
                    or summary.get("source_url") != experiment["targets"][0]
                    or summary.get("setup_fingerprint") != existing["setup_fingerprint"]
                    or type(cap) is not int or not 1 <= cap <= experiment["max_requests"]
                ):
                    raise ValueError("Proof result does not match the approved plan")
                evidence = self.candidates.read_artifact(existing["candidate_id"], proof_id)
                if hashlib.sha256(evidence).hexdigest() != summary.get("evidence_sha256"):
                    raise ValueError("Proof result digest does not match saved evidence")
                source_refs = (proof_id,)
            artifact_id = "exp-result-" + existing["fingerprint"][:48]
            content = _json({
                "schema_version": 1, "experiment_id": experiment_id,
                "candidate_id": existing["candidate_id"], "run_id": run_id,
                "agent": run["tool"], "target_url": run["target_url"],
                "setup_fingerprint": run["setup_fingerprint"],
                "status": run["status"], "summary": summary,
                "error_type": run["error_type"],
                "meaning": "tool_result_not_vulnerability_proof",
            }).encode("utf-8")
            digest = hashlib.sha256(content).hexdigest()
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT status, proposal_json, reviewed_unix FROM experiments "
                    "WHERE experiment_id = ?", (experiment_id,),
                ).fetchone()
                latest_attempt = connection.execute(
                    "SELECT attempt_id, status, started_unix, deadline_unix "
                    "FROM experiment_attempts WHERE experiment_id = ? "
                    "ORDER BY attempt_number DESC LIMIT 1",
                    (experiment_id,),
                ).fetchone()
                if attempt_id is not None:
                    if (
                        latest_attempt is None or latest_attempt["attempt_id"] != attempt_id
                        or latest_attempt["status"] != "RUNNING"
                        or time.time() > latest_attempt["deadline_unix"]
                        or run["started_unix"] < latest_attempt["started_unix"]
                    ):
                        raise ValueError("Experiment result has no active owning lease")
                elif latest_attempt is not None and latest_attempt["status"] == "RUNNING":
                    raise ValueError("Manual result linkage waits for the active lease")
                linked = connection.execute(
                    "SELECT 1 FROM experiments WHERE result_run_id = ?", (run_id,),
                ).fetchone()
                if (
                    row is None or row["status"] != "APPROVED"
                    or row["proposal_json"] != _json(existing["proposal"])
                    or row["reviewed_unix"] != existing["reviewed_unix"]
                ):
                    raise ValueError("Experiment changed before result linkage")
                if linked is not None:
                    raise ValueError("Tool run is already linked to another experiment")
                try:
                    self.candidates.attach_artifact(
                        existing["candidate_id"], artifact_id, kind="experiment_result",
                        content=content, source_refs=source_refs,
                    )
                except FileExistsError:
                    if hashlib.sha256(
                        self.candidates.read_artifact(existing["candidate_id"], artifact_id)
                    ).hexdigest() != digest:
                        raise ValueError("Experiment result artifact belongs to another run") from None
                connection.execute(
                    "UPDATE experiments SET status = 'RECORDED', result_run_id = ?, "
                    "result_artifact_id = ? WHERE experiment_id = ?",
                    (run_id, artifact_id, experiment_id),
                )
        return self.get(experiment_id)
