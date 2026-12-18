"""One network-isolated passive Nuclei analysis of a scoped candidate HEAD.

The target request is made by Goblin's pinned transport. Nuclei receives only
a temporary, bounded response-header snapshot and runs in a network namespace.
Matches are informational review signals, never vulnerability proof.
"""

from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import shutil
import socket
import ssl
import tempfile
from typing import Callable
from urllib.parse import urlsplit

from goblin_core.public_discovery import (
    PublicDiscoveryRunner, _execute, _read_bounded, _tool_environment,
)
from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import url_allowed
from goblin_core.scope import canonical_endpoint

_TEMPLATES = {
    "goblin-passive-server-banner": """id: goblin-passive-server-banner
info:
  name: Server banner present
  author: goblin
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: regex
        part: header
        regex:
          - "(?mi)^server: .+"
""",
    "goblin-passive-powered-by": """id: goblin-passive-powered-by
info:
  name: X-Powered-By header present
  author: goblin
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: regex
        part: header
        regex:
          - "(?mi)^x-powered-by: .+"
""",
}


def _capture_head(target_url: str) -> tuple[int, bytes]:
    """One exact DNS-pinned HEAD; only two bounded non-secret headers reach Nuclei."""
    parsed = urlsplit(target_url)
    host = parsed.hostname
    if not host:
        raise ValueError("Candidate target needs a host")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    address = _pinned_address(host, port)
    if parsed.scheme == "https":
        connection = http.client.HTTPSConnection(
            host, port, timeout=5, context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=5)

    def connect_pinned(
        original: tuple[str, int], connect_timeout: float,
        source_address: tuple[str, int] | None,
    ) -> socket.socket:
        if original != (host, port):
            raise ValueError("Unexpected connection authority")
        return socket.create_connection((address, port), connect_timeout, source_address)

    connection._create_connection = connect_pinned
    try:
        connection.request(
            "HEAD", parsed.path or "/",
            headers={"User-Agent": "Goblin-Passive-Review/1", "Accept-Encoding": "identity"},
        )
        response = connection.getresponse()
        try:
            lines = [f"HTTP/1.1 {response.status} Observed"]
            for name in ("Server", "X-Powered-By"):
                value = response.getheader(name)
                if value is not None and 1 <= len(value) <= 256 and all(
                    32 <= ord(char) <= 126 for char in value
                ):
                    lines.append(f"{name}: {value}")
            raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
            return response.status, raw
        finally:
            response.close()
    finally:
        connection.close()


class PublicNucleiRunner(PublicDiscoveryRunner):
    """Run a fixed pair of passive header templates with no tool network access."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = shutil.which,
        execute: Callable[[list[str], Path, int, dict[str, str]], None] = _execute,
        capture: Callable[[str], tuple[int, bytes]] = _capture_head,
    ) -> None:
        super().__init__(state, resolve_binary=resolve_binary)
        self.execute_nuclei = execute
        self.capture = capture

    def run_once(self, candidate_id: str) -> dict:
        if not isinstance(candidate_id, str) or not candidate_id:
            raise ValueError("Choose a saved candidate")
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before Nuclei review")
            self.store.verify_candidate(candidate_id)
            candidate = self.store.get_candidate(candidate_id)
            target_url = candidate.get("source_url")
            if not isinstance(target_url, str):
                raise ValueError("Candidate needs a saved HTTP source URL")
            canonical_endpoint(target_url)
            if (
                candidate["source_trigger"].get("setup_fingerprint") != record["fingerprint"]
                or not url_allowed(record["configuration"], target_url)
            ):
                raise ValueError("Candidate is outside the current saved target revision")
            if candidate["candidate_state"]["state"] in {"NO_SIGNAL", "DISPROVEN"}:
                raise ValueError("Terminal candidate cannot be passively reviewed")
            if (candidate.get("review_outcomes") or [{}])[-1].get("decision") == "DEAD":
                raise ValueError("Owner marked this candidate dead")
            if record["configuration"]["max_requests_per_cycle"] < 1:
                raise ValueError("Nuclei HEAD exceeds the saved per-cycle budget")
            nuclei = self.resolve_binary("nuclei")
            unshare = self.resolve_binary("unshare")
            if not nuclei or not unshare:
                raise ValueError("Nuclei and unshare are required for passive review")
            self._reserve(record["fingerprint"])
            with tempfile.TemporaryDirectory(prefix="nuclei-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                response_file = private / "response.txt"
                output = private / "nuclei.jsonl"
                templates = []
                for name, content in _TEMPLATES.items():
                    template = private / (name + ".yaml")
                    template.write_text(content, encoding="ascii")
                    template.chmod(0o600)
                    templates.append(template)

                def task() -> dict:
                    status, raw = self.capture(target_url)
                    if type(status) is not int or not 100 <= status <= 599 or len(raw) > 4096:
                        raise ValueError("Passive response snapshot exceeds its bound")
                    response_file.write_bytes(raw)
                    response_file.chmod(0o600)
                    argv = [
                        str(unshare), "-Urn", "--", str(nuclei), "-passive",
                        "-u", str(response_file), "-t", ",".join(map(str, templates)),
                        "-pt", "http", "-ni", "-duc", "-no-stdin", "-no-httpx",
                        "-c", "1", "-rl", "1", "-retries", "0", "-timeout", "3",
                        "-j", "-or", "-ot", "-silent",
                    ]
                    self.execute_nuclei(argv, output, 25, _tool_environment(private))
                    matches = set()
                    for line in _read_bounded(output).decode("utf-8").splitlines():
                        item = json.loads(line)
                        if (
                            not isinstance(item, dict)
                            or item.get("template-id") not in _TEMPLATES
                            or item.get("matched-at") != str(response_file)
                            or item.get("matcher-status") is not True
                        ):
                            raise ValueError("Nuclei returned an unrecognized passive match")
                        matches.add(item["template-id"])
                    return {
                        "candidate_id": candidate_id, "url": target_url,
                        "http_status": status, "request_count": 1,
                        "mode": "offline_passive_headers",
                        "response_sha256": hashlib.sha256(raw).hexdigest(),
                        "template_ids": sorted(matches),
                        "meaning": "informational_review_signals_not_vulnerability_proof",
                    }

                return self._run_recorded(
                    "nuclei", target_url, record["fingerprint"], task,
                )
