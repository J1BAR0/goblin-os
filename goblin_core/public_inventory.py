"""Passive subdomain inventory for an exact owner-saved root domain.

A provider result never expands the configured target list or triggers a
target request. CLI and owner dispatch require a separate provider acknowledgment.
"""

from __future__ import annotations

from ipaddress import ip_address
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

_MAX_SAVED_HOSTS = 32
_HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
)


class PublicInventoryRunner(PublicDiscoveryRunner):
    """Run one fixed passive provider query with no automatic scope growth."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = shutil.which,
        execute: Callable[[list[str], Path, int, dict[str, str]], None] = _execute,
    ) -> None:
        super().__init__(state, resolve_binary=resolve_binary)
        self.execute_inventory = execute

    def run_once(self, target_url: str) -> dict:
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before passive inventory")
            config = record["configuration"]
            if target_url not in config["target_urls"] or not url_allowed(config, target_url):
                raise ValueError("Inventory target must be an active saved root")
            parsed = urlsplit(target_url)
            if parsed.path not in {"", "/"}:
                raise ValueError("Inventory needs an exact saved root domain")
            host = parsed.hostname or ""
            try:
                ip_address(host)
            except ValueError:
                pass
            else:
                raise ValueError("Passive subdomain inventory requires a domain, not an IP")
            if not 1 <= len(host) <= 253 or not _HOST.fullmatch(host):
                raise ValueError("Inventory hostname is invalid")
            if config["max_requests_per_cycle"] < 1:
                raise ValueError("Inventory query exceeds the saved per-cycle budget")
            binary = self.resolve_binary("subfinder")
            if not binary:
                raise ValueError("Subfinder must be installed on this host")
            self._reserve(record["fingerprint"])
            configured = {
                urlsplit(url).hostname for url in config["target_urls"]
                if isinstance(url, str)
            }
            with tempfile.TemporaryDirectory(prefix="inventory-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                output = private / "subfinder.out"
                config_file = private / "config.yaml"
                provider_file = private / "provider-config.yaml"
                config_file.write_text("{}\n", encoding="ascii")
                provider_file.write_text("{}\n", encoding="ascii")
                config_file.chmod(0o600)
                provider_file.chmod(0o600)
                argv = [
                    str(binary), "-silent", "-no-color", "-duc", "-d", host,
                    "-s", "crtsh", "-rl", "1", "-timeout", "20", "-max-time", "1",
                    "-config", str(config_file), "-pc", str(provider_file),
                ]

                def task() -> dict:
                    self.execute_inventory(argv, output, 35, _tool_environment(private))
                    raw = _read_bounded(output).decode("ascii", errors="replace")
                    found = set()
                    for line in raw.splitlines():
                        name = line.strip().rstrip(".").lower()
                        if (
                            len(name) <= 253 and _HOST.fullmatch(name)
                            and name.endswith("." + host)
                        ):
                            found.add(name)
                    ordered = sorted(found, key=lambda name: (name not in configured, name))
                    selected = ordered[:_MAX_SAVED_HOSTS]
                    return {
                        "provider": "crtsh", "query_count": 1, "target_requests": 0,
                        "observed_host_count": len(found), "hostnames": selected,
                        "configured_hosts": [name for name in selected if name in configured],
                        "truncated": len(found) > len(selected),
                        "meaning": "passive_names_not_automatic_scope",
                    }

                return self._run_recorded(
                    "subfinder", target_url, record["fingerprint"], task,
                )
