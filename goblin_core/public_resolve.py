"""One exact owner-saved DNSx A lookup, without automatic target admission."""

from __future__ import annotations

from ipaddress import ip_address
import json
from pathlib import Path
import re
import shutil
import tempfile
from typing import Callable
from urllib.parse import urlsplit

from goblin_core.public_discovery import (
    PublicDiscoveryRunner, _execute, _read_bounded, _tool_environment,
)
from goblin_core.public_setup import url_allowed

_HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
)
_MAX_ADDRESSES = 16


class PublicDnsxRunner(PublicDiscoveryRunner):
    """Record bounded A records for one configured domain; do not probe results."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = shutil.which,
        execute: Callable[[list[str], Path, int, dict[str, str]], None] = _execute,
    ) -> None:
        super().__init__(state, resolve_binary=resolve_binary)
        self.execute_dnsx = execute

    def run_once(self, target_url: str) -> dict:
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before DNS lookup")
            config = record["configuration"]
            if target_url not in config["target_urls"] or not url_allowed(config, target_url):
                raise ValueError("DNS target must be an active saved root")
            parsed = urlsplit(target_url)
            if parsed.path not in {"", "/"}:
                raise ValueError("DNS lookup needs an exact saved root domain")
            host = parsed.hostname or ""
            try:
                ip_address(host)
            except ValueError:
                pass
            else:
                raise ValueError("DNS lookup requires a domain, not an IP")
            if not 1 <= len(host) <= 253 or not _HOST.fullmatch(host):
                raise ValueError("DNS hostname is invalid")
            if config["max_requests_per_cycle"] < 1:
                raise ValueError("DNS query exceeds the saved per-cycle budget")
            binary = self.resolve_binary("dnsx")
            if not binary:
                raise ValueError("DNSx must be installed on this host")
            self._reserve(record["fingerprint"])
            with tempfile.TemporaryDirectory(prefix="dnsx-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                input_path, output = private / "input.txt", private / "dnsx.out"
                input_path.write_text(host + "\n", encoding="ascii")
                input_path.chmod(0o600)
                argv = [
                    str(binary), "-l", str(input_path), "-silent", "-a", "-j",
                    "-omit-raw", "-retry", "1", "-t", "1", "-rl", "1",
                    "-timeout", "2", "-duc",
                ]

                def task() -> dict:
                    self.execute_dnsx(argv, output, 15, _tool_environment(private))
                    observed: set[str] = set()
                    ignored_hosts = 0
                    for line in _read_bounded(output).decode("utf-8").splitlines():
                        if not line:
                            continue
                        item = json.loads(line)
                        if not isinstance(item, dict):
                            raise ValueError("DNSx output is not a JSON object")
                        result_host = str(item.get("host") or item.get("input") or "").rstrip(".").lower()
                        if result_host != host:
                            ignored_hosts += 1
                            continue
                        raw = item.get("a", [])
                        if not isinstance(raw, list):
                            raise ValueError("DNSx A records have an unexpected format")
                        for value in raw:
                            if not isinstance(value, str):
                                raise ValueError("DNSx address is not a string")
                            try:
                                address = ip_address(value)
                            except ValueError as exc:
                                raise ValueError("DNSx returned an invalid address") from exc
                            if address.version != 4:
                                raise ValueError("DNSx A record is not IPv4")
                            if address.is_global and not address.is_multicast:
                                observed.add(str(address))
                    addresses = sorted(observed, key=lambda value: int(ip_address(value)))
                    selected = addresses[:_MAX_ADDRESSES]
                    return {
                        "hostname": host, "addresses": selected,
                        "observed_address_count": len(addresses),
                        "ignored_host_count": ignored_hosts,
                        "truncated": len(addresses) > len(selected),
                        "query_count": 1, "target_requests": 0,
                        "meaning": "dns_observation_not_automatic_scope",
                    }

                return self._run_recorded(
                    "dnsx", target_url, record["fingerprint"], task,
                )
