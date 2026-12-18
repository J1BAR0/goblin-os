"""One bounded, scope-revalidated availability watch cycle."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import math
import os
from pathlib import Path
import secrets
import time
from typing import Any, Callable, Iterator

from goblin_core.artifacts import write_private_json
from goblin_core.candidate_store import CandidateStore
from goblin_core.public_probe import build_probe_opener, check_http_observation
from goblin_core.public_setup import PublicSetupStore, url_allowed
from goblin_core.public_watch import PublicWatchIngest


class PublicWatchRunner:
    """Probe only configured URLs with HEAD; persist status changes for review."""

    def __init__(
        self, state: Path | str, *, probe: Callable[[Any, str], Any] = check_http_observation,
        pause: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.setup = PublicSetupStore(state)
        root = self.setup.root
        self.candidates = CandidateStore(root / "candidates")
        self.watch = PublicWatchIngest(
            root / "watch", setup=self.setup, candidates=self.candidates,
        )
        self.cycle_path = root / "watch-cycle.json"
        self.lock_path = root / "watch-cycle.lock"
        if self.cycle_path.is_symlink() or self.lock_path.is_symlink():
            raise ValueError("Watch cycle paths cannot be symlinks")
        self.opener = build_probe_opener()
        self.probe = probe
        self.pause = pause
        self.clock = clock

    @contextmanager
    def _cycle_lock(self) -> Iterator[None]:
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

    def _require_revision(self, fingerprint: str) -> dict[str, Any]:
        record = self.setup.load()
        if record is None or record["fingerprint"] != fingerprint:
            raise ValueError("Authorized setup changed during watch cycle")
        return record["configuration"]

    def _cycle_state(self) -> dict[str, Any] | None:
        if self.cycle_path.is_symlink():
            raise ValueError("Watch cycle state cannot be a symlink")
        try:
            prior = json.loads(self.cycle_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        if (
            not isinstance(prior, dict) or type(prior.get("schema_version")) is not int
            or prior["schema_version"] != 1
            or type(prior.get("next_allowed_unix")) not in {int, float}
            or not math.isfinite(prior["next_allowed_unix"])
            or prior["next_allowed_unix"] < 0
            or ("setup_fingerprint" in prior and (
                not isinstance(prior["setup_fingerprint"], str)
                or len(prior["setup_fingerprint"]) != 64
                or any(char not in "0123456789abcdef" for char in prior["setup_fingerprint"])
            ))
            or ("next_target_index" in prior and (
                type(prior["next_target_index"]) is not int
                or not 0 <= prior["next_target_index"] < 64
            ))
        ):
            raise ValueError("Watch cycle state is invalid")
        return prior

    def next_allowed_at(self) -> float | None:
        # Read the durable cadence deadline under the cross-process cycle lock.
        with self._cycle_lock():
            prior = self._cycle_state()
            return prior["next_allowed_unix"] if prior is not None else None

    def _reserve_cycle(
        self, interval: int, *, setup_fingerprint: str, next_target_index: int,
        owner_initiated: bool = False,
    ) -> float:
        prior = self._cycle_state()
        now = self.clock()
        if type(now) not in {int, float} or not math.isfinite(now) or now < 0:
            raise ValueError("Watch clock is invalid")
        if not owner_initiated and prior is not None and now < prior["next_allowed_unix"]:
            raise ValueError("Watch cadence has not elapsed")
        write_private_json(self.cycle_path, {
            "schema_version": 1, "started_unix": now, "next_allowed_unix": now + interval,
            "setup_fingerprint": setup_fingerprint, "next_target_index": next_target_index,
        })
        return now

    def run_once(self, *, owner_initiated: bool = False) -> dict[str, Any]:
        with self._cycle_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Authorized setup is required before watching")
            fingerprint = record["fingerprint"]
            targets = record["configuration"]["target_urls"]
            budget = record["configuration"]["max_requests_per_cycle"]
            if not 1 <= len(targets) <= 64 or not 1 <= budget <= 64:
                raise ValueError("Watch targets or request budget are invalid")
            prior = self._cycle_state()
            cursor = (
                prior.get("next_target_index", 0)
                if prior is not None and prior.get("setup_fingerprint") == fingerprint else 0
            )
            if cursor >= len(targets):
                raise ValueError("Watch target cursor is invalid")
            selected_count = min(budget, len(targets))
            selected = [
                targets[(cursor + offset) % len(targets)]
                for offset in range(selected_count)
            ]
            started = self._reserve_cycle(
                record["configuration"]["interval_seconds"],
                setup_fingerprint=fingerprint,
                next_target_index=(cursor + selected_count) % len(targets),
                owner_initiated=owner_initiated,
            )
            summary: dict[str, Any] = {
                "target_count": len(targets), "targets_selected": len(selected),
                "requests": 0, "excluded": 0, "baselines": 0, "unchanged": 0,
                "unknown_status": 0, "candidates": [], "validated": [],
                "metadata_pending": 0, "content_pending": 0,
            }
            if owner_initiated:
                summary["trigger"] = "owner_button"
            cycle_id = "cycle-" + secrets.token_hex(16)
            self.candidates.begin_watch_cycle(
                cycle_id, setup_fingerprint=fingerprint, started_unix=started,
            )
            try:
                for endpoint in selected:
                    config = self._require_revision(fingerprint)
                    if not url_allowed(config, endpoint):
                        summary["excluded"] += 1
                        continue
                    if summary["requests"]:
                        self.pause(1.0)
                    with self.setup.action_lock():
                        config = self._require_revision(fingerprint)
                        if not url_allowed(config, endpoint):
                            raise ValueError("Watch target is outside current authorized scope")
                        capture_content = config.get("watch_content", False)
                        observed = (
                            self.probe(self.opener, endpoint, capture_content=True)
                            if capture_content else self.probe(self.opener, endpoint)
                        )
                    if isinstance(observed, dict):
                        status = observed.get("http_status")
                        validator_fingerprint = observed.get("validator_fingerprint")
                        content_fingerprint = observed.get("content_fingerprint")
                        content_structure = observed.get("content_structure")
                    else:
                        status = observed
                        validator_fingerprint = None
                        content_fingerprint = None
                        content_structure = None
                    summary["requests"] += 1
                    if status is None:
                        summary["unknown_status"] += 1
                    self._require_revision(fingerprint)
                    result = self.watch.ingest(
                        {"endpoint": endpoint, "http_status": status},
                        expected_setup_fingerprint=fingerprint, collected_by_watch=True,
                        validator_fingerprint=validator_fingerprint,
                        content_fingerprint=content_fingerprint,
                        content_structure=content_structure,
                    )
                    if result["result"] == "candidate":
                        summary["candidates"].append(result["candidate_id"])
                    elif result["result"] == "validated":
                        summary["validated"].append(result["candidate_id"])
                    elif result["result"] == "metadata_pending":
                        summary["metadata_pending"] += 1
                    elif result["result"] == "content_pending":
                        summary["content_pending"] += 1
                    elif result["result"] == "baseline":
                        summary["baselines"] += 1
                    else:
                        summary["unchanged"] += 1
            except Exception as exc:
                self.candidates.finish_watch_cycle(
                    cycle_id, status="FAILED", finished_unix=self.clock(), summary=summary,
                    error_type=type(exc).__name__, error_message=str(exc)[:512],
                )
                raise
            self.candidates.finish_watch_cycle(
                cycle_id, status="COMPLETED", finished_unix=self.clock(), summary=summary,
            )
            return summary

    def run_scheduled(
        self, *, cycles: int | None = None,
        emit: Callable[[dict[str, Any]], None] | None = None,
    ) -> int:
        # Every cycle rechecks the current confirmed setup at action boundaries.
        if cycles is not None and (type(cycles) is not int or cycles < 1):
            raise ValueError("Scheduled cycle count must be a positive integer")
        completed = 0
        while cycles is None or completed < cycles:
            if self.setup.load() is None:
                raise ValueError("Authorized setup is required before watching")
            next_allowed = self.next_allowed_at()
            now = self.clock()
            if type(now) not in {int, float} or not math.isfinite(now) or now < 0:
                raise ValueError("Watch clock is invalid")
            if next_allowed is not None and now < next_allowed:
                self.pause(min(60.0, next_allowed - now))
                continue
            try:
                summary = self.run_once()
            except ValueError as exc:
                # Another process may have reserved the cycle after our read.
                if str(exc) == "Watch cadence has not elapsed":
                    continue
                raise
            if emit is not None:
                emit(summary)
            completed += 1
        return completed
