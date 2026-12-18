"""Offline Katana route hints from one owner-saved, pinned HTML response."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import tempfile
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

from goblin_core.public_discovery import (
    PublicDiscoveryRunner, _execute, _read_bounded, _tool_environment,
)
from goblin_core.public_katana_worker import LOCAL_PORT
from goblin_core.public_script import _fetch_bounded
from goblin_core.public_setup import _prefix_matches, url_allowed
from goblin_core.scope import canonical_endpoint


class PublicKatanaRunner(PublicDiscoveryRunner):
    """Run Katana over a disposable local snapshot with no tool egress."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = shutil.which,
        execute: Callable[[list[str], Path, int, dict[str, str]], None] = _execute,
        fetch: Callable[[str], tuple[int, str, bytes]] = _fetch_bounded,
    ) -> None:
        super().__init__(state, resolve_binary=resolve_binary)
        self.execute_katana = execute
        self.fetch = fetch

    def run_once(self, target_url: str) -> dict:
        canonical_endpoint(target_url)
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before Katana review")
            config = record["configuration"]
            if target_url not in config["target_urls"] or not url_allowed(config, target_url):
                raise ValueError("Katana needs one active exact saved URL")
            if config["max_requests_per_cycle"] < 1:
                raise ValueError("Katana snapshot exceeds the saved request budget")
            binaries = {
                name: self.resolve_binary(name)
                for name in ("katana", "unshare", "python3", "ip")
            }
            if any(not path for path in binaries.values()):
                raise ValueError("Katana, unshare, Python 3, and ip are required")
            worker = Path(__file__).with_name("public_katana_worker.py")
            if worker.is_symlink() or not worker.is_file():
                raise ValueError("Bundled Katana worker is missing")
            self._reserve(record["fingerprint"])
            with tempfile.TemporaryDirectory(prefix="katana-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                snapshot = private / "snapshot.html"
                output = private / "katana.out"
                worker_output = private / "worker.out"

                def task() -> dict:
                    status, content_type, body = self.fetch(target_url)
                    if status != 200 or content_type not in {
                        "text/html", "application/xhtml+xml",
                    } or not isinstance(body, bytes) or len(body) > 64 * 1024:
                        raise ValueError("Katana needs one bounded 200 HTML snapshot")
                    snapshot.write_bytes(body)
                    snapshot.chmod(0o600)
                    argv = [
                        str(binaries["unshare"]), "-Urn", "--",
                        str(binaries["python3"]), str(worker),
                        str(snapshot), str(output), str(binaries["katana"]),
                        urlsplit(target_url).path or "/", str(binaries["ip"]),
                    ]
                    self.execute_katana(
                        argv, worker_output, 30, _tool_environment(private),
                    )
                    raw = _read_bounded(output).decode("utf-8")
                    lines = [line.strip() for line in raw.splitlines() if line.strip()]
                    if len(lines) > 64:
                        raise ValueError("Katana returned too many local route hints")
                    seed = urlsplit(target_url)
                    routes: set[str] = set()
                    for line in lines:
                        try:
                            parsed = urlsplit(line)
                            if (
                                parsed.scheme != "http"
                                or parsed.hostname != "127.0.0.1"
                                or parsed.port != LOCAL_PORT
                                or parsed.username is not None
                                or parsed.password is not None
                                or parsed.query or parsed.fragment
                            ):
                                continue
                            original = urlunsplit((
                                seed.scheme, seed.netloc, parsed.path or "/", "", "",
                            ))
                            canonical_endpoint(original)
                        except (TypeError, ValueError):
                            continue
                        if (
                            original != target_url
                            and _prefix_matches(target_url, original)
                            and url_allowed(config, original)
                        ):
                            routes.add(original)
                    ordered = sorted(routes)
                    selected = ordered[:32]
                    return {
                        "routes": selected, "route_count": len(selected),
                        "observed_route_count": len(ordered),
                        "truncated": len(ordered) > len(selected),
                        "filtered_url_count": len(lines) - len(ordered),
                        "request_count": 1, "page_status": status,
                        "snapshot_sha256": hashlib.sha256(body).hexdigest(),
                        "mode": "offline_first_page_crawl",
                        "meaning": "route_hints_not_live_validation",
                    }

                return self._run_recorded(
                    "katana", target_url, record["fingerprint"], task,
                )
