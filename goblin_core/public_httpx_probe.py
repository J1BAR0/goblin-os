"""One pinned, non-following HTTPx HEAD probe for an owner-saved URL."""

from __future__ import annotations

from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

from goblin_core.public_discovery import (
    PublicDiscoveryRunner, _execute, _read_bounded, _tool_environment,
)
from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import url_allowed
from goblin_core.scope import canonical_endpoint

_TECH = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+:/-]{0,63}\Z")


def _resolve_projectdiscovery_binary(name: str) -> str | None:
    """Skip the unrelated Python HTTPX CLI when both executables share PATH."""
    if name != "httpx":
        return None
    seen: set[Path] = set()
    for folder in os.get_exec_path():
        candidate = Path(folder) / name
        if (not candidate.is_absolute() or candidate in seen or not candidate.is_file()
                or not os.access(candidate, os.X_OK)):
            continue
        seen.add(candidate)
        try:
            probe = subprocess.run(  # noqa: S603 - local executable identity check
                [str(candidate), "-h"], stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=3, check=False,
                env={"PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent",
                     "XDG_CONFIG_HOME": "/nonexistent"},
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if (
            probe.returncode == 0
            and probe.stdout.startswith(b"httpx is a fast and multi-purpose HTTP toolkit")
        ):
            return str(candidate)
    return None


class PublicHttpxRunner(PublicDiscoveryRunner):
    """Probe exactly one configured URL without scheme fallback or redirects."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = _resolve_projectdiscovery_binary,
        execute: Callable[[list[str], Path, int, dict[str, str]], None] = _execute,
    ) -> None:
        super().__init__(state, resolve_binary=resolve_binary)
        self.execute_httpx = execute

    def run_once(self, target_url: str) -> dict:
        canonical_endpoint(target_url)
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before HTTPx probing")
            config = record["configuration"]
            if target_url not in config["target_urls"] or not url_allowed(config, target_url):
                raise ValueError("HTTPx target must be one active saved URL")
            if config["max_requests_per_cycle"] < 1:
                raise ValueError("HTTPx probe exceeds the saved per-cycle budget")
            binary = self.resolve_binary("httpx")
            if not binary:
                raise ValueError("ProjectDiscovery HTTPx must be installed on this host")
            parsed = urlsplit(target_url)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            address = _pinned_address(host, port)
            numeric = f"[{address}]" if ip_address(address).version == 6 else address
            numeric_url = urlunsplit((
                parsed.scheme,
                numeric + (f":{parsed.port}" if parsed.port is not None else ""),
                parsed.path or "/", "", "",
            ))
            host_header = host if parsed.port is None else f"{host}:{parsed.port}"
            if ":" in host and ip_address(address).version == 6:
                host_header = f"[{host}]" + (f":{parsed.port}" if parsed.port else "")
            self._reserve(record["fingerprint"])
            with tempfile.TemporaryDirectory(prefix="httpx-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                output = private / "httpx.out"
                argv = [
                    str(binary), "-u", numeric_url, "-silent", "-j", "-sc", "-ip", "-td",
                    "-x", "HEAD", "-nfs", "-duc", "-nc", "-t", "1", "-rl", "1",
                    "-retries", "0", "-timeout", "5", "-rstr", "1024",
                    "-allow", address, "-H", "Host: " + host_header,
                ]
                if parsed.scheme == "https" and host != address:
                    argv += ["-sni", host]

                def task() -> dict:
                    self.execute_httpx(argv, output, 15, _tool_environment(private))
                    lines = [line for line in _read_bounded(output).decode("utf-8").splitlines() if line]
                    if len(lines) > 1:
                        raise ValueError("HTTPx returned more than one probe result")
                    if not lines:
                        return {
                            "url": target_url, "resolved_address": address,
                            "reachable": False, "status_code": None,
                            "request_count": 1, "method": "HEAD", "technologies": [],
                        }
                    item = json.loads(lines[0])
                    if not isinstance(item, dict):
                        raise ValueError("HTTPx output is not a JSON object")
                    reported = urlsplit(str(item.get("url", "")))
                    expected = urlsplit(numeric_url)
                    if (
                        reported.scheme != expected.scheme
                        or reported.hostname != expected.hostname
                        or reported.port != expected.port
                        or (reported.path or "/") != (expected.path or "/")
                        or reported.query or reported.fragment
                        or reported.username is not None or reported.password is not None
                    ):
                        raise ValueError("HTTPx returned a URL outside the pinned target")
                    status = item.get("status_code")
                    if type(status) is not int or not 100 <= status <= 599:
                        raise ValueError("HTTPx returned an invalid status")
                    reported_ip = item.get("host")
                    if reported_ip is not None and reported_ip != address:
                        raise ValueError("HTTPx returned an unexpected address")
                    raw_tech = item.get("tech") or []
                    if not isinstance(raw_tech, list) or any(
                        not isinstance(value, str) for value in raw_tech
                    ):
                        raise ValueError("HTTPx returned invalid technologies")
                    technologies = sorted({
                        value for value in raw_tech if _TECH.fullmatch(value)
                    })[:8]
                    return {
                        "url": target_url, "resolved_address": address,
                        "reachable": True, "status_code": status,
                        "request_count": 1, "method": "HEAD",
                        "technologies": technologies,
                    }

                return self._run_recorded(
                    "httpx", target_url, record["fingerprint"], task,
                )
