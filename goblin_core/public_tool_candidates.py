"""Promote bounded saved route signals into replayable public candidates.

Promotion reads an existing tool run and current owner scope. It makes no
network request and never treats a discovered route as vulnerability proof.
"""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from goblin_core.candidate_store import CandidateStore
from goblin_core.public_setup import PublicSetupStore, url_allowed
from goblin_core.scope import canonical_endpoint

_MAX_PROMOTIONS = 8
_MAX_RESULTS = 64


def _json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _same_origin(source: str, target: str) -> bool:
    first, second = urlsplit(source), urlsplit(target)
    return (
        first.scheme == second.scheme
        and first.hostname == second.hostname
        and (first.port or (443 if first.scheme == "https" else 80))
        == (second.port or (443 if second.scheme == "https" else 80))
    )


class PublicToolCandidatePromoter:
    """Materialize a small review queue from completed, scoped tool output."""

    def __init__(self, state: Path | str) -> None:
        self.setup = PublicSetupStore(state)
        self.candidates = CandidateStore(self.setup.root / "candidates")
        self.lock_path = self.setup.root / "route-promotion.lock"
        if self.lock_path.is_symlink():
            raise ValueError("Route promotion lock cannot be a symlink")

    @contextmanager
    def _promotion_lock(self) -> Iterator[None]:
        if self.lock_path.is_symlink():
            raise ValueError("Route promotion lock cannot be a symlink")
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

    @staticmethod
    def _routes(run: dict[str, Any]) -> list[tuple[str, int | None]]:
        summary = run["summary"]
        if run["tool"] == "ffuf":
            matches = summary.get("matches")
            count = summary.get("routes_checked")
            if (
                not isinstance(matches, list) or not 0 <= len(matches) <= 32
                or type(count) is not int or not 1 <= count <= 32
                or len(matches) > count
            ):
                raise ValueError("Saved ffuf route summary is invalid")
            routes = []
            for item in matches:
                if (
                    not isinstance(item, dict) or set(item) != {"url", "status"}
                    or not isinstance(item["url"], str)
                    or type(item["status"]) is not int
                    or not 100 <= item["status"] <= 599
                ):
                    raise ValueError("Saved ffuf route summary is invalid")
                routes.append((item["url"], item["status"]))
            return routes
        if run["tool"] in {"gau", "waybackurls", "js", "katana"}:
            routes = summary.get("routes")
            count = summary.get("route_count")
            if (
                not isinstance(routes, list) or not 0 <= len(routes) <= _MAX_RESULTS
                or type(count) is not int or count != len(routes)
                or any(not isinstance(route, str) for route in routes)
            ):
                raise ValueError("Saved route summary is invalid")
            return [(route, None) for route in routes]
        raise ValueError("Only ffuf, archive, JS, and Katana route runs can create candidates")

    def promote(self, run_id: str, *, offset: int = 0) -> dict[str, Any]:
        if type(offset) is not int or not 0 <= offset <= _MAX_RESULTS:
            raise ValueError("Route promotion offset must be between 0 and 64")
        with self._promotion_lock(), self.setup.action_lock():
            current = self.setup.load()
            if current is None:
                raise ValueError("Saved target setup is required for promotion")
            config = current["configuration"]
            run = self.candidates.get_tool_run(run_id)
            if (
                run["status"] != "COMPLETED"
                or run["setup_fingerprint"] != current["fingerprint"]
                or run["target_url"] not in config["target_urls"]
                or not url_allowed(config, run["target_url"])
            ):
                raise ValueError("Tool run is incomplete or outside the current saved target revision")
            canonical_endpoint(run["target_url"])
            routes = self._routes(run)
            if len({route for route, _ in routes}) != len(routes):
                raise ValueError("Saved route summary contains duplicates")
            for route, _ in routes:
                canonical_endpoint(route)
                if not _same_origin(run["target_url"], route) or not url_allowed(config, route):
                    raise ValueError("Saved route is outside the current target boundary")
            if run["tool"] == "ffuf" and run["summary"]["routes_checked"] > config["max_requests_per_cycle"]:
                raise ValueError("Saved route run exceeds the current request budget")
            if run["tool"] in {"js", "katana"} and (
                type(run["summary"].get("request_count")) is not int
                or not 1 <= run["summary"]["request_count"] <= config["max_requests_per_cycle"]
            ):
                raise ValueError("Saved route run exceeds the current request budget")
            promoted = []
            for route, status in sorted(routes, key=lambda item: item[0])[offset:offset + _MAX_PROMOTIONS]:
                candidate_id = "toolroute-" + hashlib.sha256(
                    f"{current['fingerprint']}:{route}".encode("utf-8")
                ).hexdigest()[:32]
                artifact_id = "route-" + hashlib.sha256(
                    f"{run_id}:{route}".encode("utf-8")
                ).hexdigest()[:32]
                evidence = _json({
                    "schema_version": 1, "run_id": run_id, "tool": run["tool"],
                    "target_url": route, "http_status": status,
                    "meaning": "route_signal_not_vulnerability_proof",
                })
                try:
                    self.candidates.create_candidate(
                        candidate_id, title=f"Route observed: {urlsplit(route).path[:180]}",
                        source_trigger={
                            "source": "tool_route", "tool": run["tool"], "run_id": run_id,
                            "setup_fingerprint": current["fingerprint"],
                        },
                        signals=["route_discovered"], url=route, max_rounds=6,
                    )
                    created = True
                except FileExistsError:
                    created = False
                self.candidates.verify_candidate(candidate_id)
                candidate = self.candidates.get_candidate(candidate_id)
                if (
                    candidate["source_url"] != route
                    or candidate["source_trigger"].get("setup_fingerprint") != current["fingerprint"]
                    or candidate["source_trigger"].get("source") != "tool_route"
                ):
                    raise ValueError("Existing route candidate does not match saved scope")
                try:
                    self.candidates.attach_artifact(
                        candidate_id, artifact_id, kind="tool_route", content=evidence,
                    )
                except FileExistsError:
                    if self.candidates.read_artifact(candidate_id, artifact_id) != evidence:
                        raise ValueError("Existing route artifact differs from saved run") from None
                candidate = self.candidates.get_candidate(candidate_id)
                if not candidate["validation_rounds"]:
                    self.candidates.record_validation_round(
                        candidate_id, state="INCONCLUSIVE", artifact_ids=(artifact_id,),
                        next_action="Review the route and capture a bounded baseline/control.",
                    )
                promoted.append({
                    "candidate_id": candidate_id, "artifact_id": artifact_id,
                    "created": created,
                })
            return {
                "run_id": run_id, "tool": run["tool"],
                "candidate_count": len(promoted), "route_offset": offset,
                "total_route_count": len(routes),
                "deferred_route_count": max(0, len(routes) - offset - len(promoted)),
                "candidates": promoted,
                "target_requests": 0,
            }
