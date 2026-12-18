"""Explicit archive lookups adapted from the private GAU/Waybackurls collectors.

Results are filtered to a saved exact origin and path before they reach the
portable tool ledger. Archive providers see the queried hostname.
"""

from __future__ import annotations

from ipaddress import ip_address
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

from goblin_core.public_discovery import PublicDiscoveryRunner, _read_bounded, _tool_environment
from goblin_core.public_setup import url_allowed

_HISTORY_TOOLS = ("gau", "waybackurls")
_MAX_ROUTES = 64


def _execute_archive(
    argv: list[str], output: Path, timeout: int, env: dict[str, str], stdin: str | None,
) -> None:
    input_args = ({"input": stdin.encode("ascii")} if stdin is not None
                  else {"stdin": subprocess.DEVNULL})
    with output.open("wb") as stream:
        completed = subprocess.run(  # noqa: S603 - fixed binary and validated hostname
            argv, stdout=stream, stderr=subprocess.DEVNULL,
            timeout=timeout, check=False, env=env, **input_args,
        )
    if completed.returncode != 0:
        raise RuntimeError("Archive tool exited unsuccessfully")


class PublicHistoryRunner(PublicDiscoveryRunner):
    """Run one reviewed passive history query on an exact saved root domain."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = shutil.which,
        execute: Callable[[list[str], Path, int, dict[str, str], str | None], None] = _execute_archive,
    ) -> None:
        super().__init__(state, resolve_binary=resolve_binary)
        self.execute_archive = execute

    def run_once(
        self, target_url: str, *, sources: tuple[str, ...] = _HISTORY_TOOLS,
    ) -> list[dict]:
        if not sources or len(sources) > len(_HISTORY_TOOLS) or len(set(sources)) != len(sources):
            raise ValueError("Choose one or two distinct archive tools")
        if any(tool not in _HISTORY_TOOLS for tool in sources):
            raise ValueError("Unsupported archive tool")
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before archive lookup")
            config = record["configuration"]
            if target_url not in config["target_urls"] or not url_allowed(config, target_url):
                raise ValueError("Archive target must be an active saved root")
            parsed = urlsplit(target_url)
            if parsed.path not in {"", "/"}:
                raise ValueError("Archive lookup requires a saved root domain")
            host = parsed.hostname or ""
            try:
                ip_address(host)
            except ValueError:
                pass
            else:
                raise ValueError("Archive lookup requires a domain, not an IP")
            if not re.fullmatch(r"[a-z0-9.-]{1,253}", host):
                raise ValueError("Archive hostname is invalid")
            if len(sources) > config["max_requests_per_cycle"]:
                raise ValueError("Archive queries exceed the saved per-cycle request budget")
            binaries = {tool: self.resolve_binary(tool) for tool in sources}
            if any(not binary for binary in binaries.values()):
                raise ValueError("Selected archive tools must be installed on this host")
            self._reserve(record["fingerprint"])
            results = []
            with tempfile.TemporaryDirectory(prefix="history-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                clean_env = _tool_environment(private)
                for tool in sources:
                    output = private / f"{tool}.out"
                    argv = [str(binaries[tool]), host] if tool == "gau" else [str(binaries[tool])]
                    stdin = None if tool == "gau" else host + "\n"

                    def task(tool=tool, argv=argv, output=output, stdin=stdin) -> dict:
                        self.execute_archive(argv, output, 30, clean_env, stdin)
                        raw = _read_bounded(output)
                        found: set[str] = set()
                        for line in raw.decode("utf-8").splitlines():
                            if not line or len(line) > 2048 or any(char.isspace() for char in line):
                                continue
                            try:
                                result = urlsplit(line)
                                if (
                                    result.username is not None or result.password is not None
                                    or result.fragment or result.scheme not in {"http", "https"}
                                ):
                                    continue
                                candidate = urlunsplit((
                                    parsed.scheme, parsed.netloc, result.path or "/", "", "",
                                ))
                            except ValueError:
                                continue
                            try:
                                result_port = result.port or (443 if result.scheme == "https" else 80)
                            except ValueError:
                                continue
                            target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
                            if (
                                result.scheme == parsed.scheme and result.hostname == parsed.hostname
                                and result_port == target_port and url_allowed(config, candidate)
                            ):
                                found.add(candidate)
                                if len(found) > _MAX_ROUTES:
                                    raise ValueError("Archive route count exceeds its bound")
                        return {"routes": sorted(found), "route_count": len(found)}

                    results.append(self._run_recorded(
                        tool, target_url, record["fingerprint"], task,
                    ))
            return results
