"""Bounded first-party JavaScript route observations for one saved URL."""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
import http.client
from pathlib import Path
import re
import socket
import ssl
import time
from typing import Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

from goblin_core.public_discovery import PublicDiscoveryRunner
from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import url_allowed
from goblin_core.scope import canonical_endpoint

_MAX_BODY = 64 * 1024
_ROUTE = re.compile(r"""(?P<quote>["'])(?P<path>/(?!/)[A-Za-z0-9._~/-]{1,200})(?P=quote)""")
_STATIC_SUFFIXES = (".css", ".gif", ".ico", ".jpg", ".jpeg", ".js", ".mjs", ".png", ".svg", ".woff", ".woff2")


class _ScriptSources(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.sources: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script" or len(self.sources) >= 32:
            return
        for name, value in attrs:
            if name.lower() == "src" and isinstance(value, str) and value:
                self.sources.append(value)
                return


def _same_origin(left: str, right: str) -> bool:
    first, second = urlsplit(left), urlsplit(right)
    return (
        first.scheme == second.scheme and first.hostname == second.hostname
        and (first.port or (443 if first.scheme == "https" else 80))
        == (second.port or (443 if second.scheme == "https" else 80))
    )


def _fetch_bounded(url: str) -> tuple[int, str, bytes]:
    """Verified TLS and pinned DNS; no redirect, proxy, or compressed body."""
    parsed = urlsplit(canonical_endpoint(url))
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    address = _pinned_address(host, port)
    if parsed.scheme == "https":
        connection = http.client.HTTPSConnection(
            host, port, timeout=5, context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=5)

    def connect_pinned(original, timeout, source_address):
        if original != (host, port):
            raise ValueError("Unexpected JavaScript fetch authority")
        return socket.create_connection((address, port), timeout, source_address)

    connection._create_connection = connect_pinned
    try:
        connection.request("GET", parsed.path or "/", headers={
            "User-Agent": "Goblin-Asset-Monitor/1", "Accept-Encoding": "identity",
        })
        response = connection.getresponse()
        try:
            status = response.status
            content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            if status != 200:
                return status, content_type, b""
            encoding = (response.getheader("Content-Encoding") or "identity").lower()
            if encoding != "identity":
                raise ValueError("Compressed JavaScript response is not accepted")
            length = response.getheader("Content-Length")
            if length is not None:
                try:
                    if not 0 <= int(length) <= _MAX_BODY:
                        raise ValueError("JavaScript response exceeds the body limit")
                except ValueError as exc:
                    raise ValueError("JavaScript response length is invalid or excessive") from exc
            body = response.read(_MAX_BODY + 1)
            if length is not None and len(body) != int(length):
                raise ValueError("JavaScript response body is incomplete")
            if len(body) > _MAX_BODY:
                raise ValueError("JavaScript response exceeds the body limit")
            return status, content_type, body
        finally:
            response.close()
    finally:
        connection.close()


class PublicScriptRunner(PublicDiscoveryRunner):
    """Fetch one saved page and at most two in-scope first-party scripts."""

    def __init__(
        self, state: Path | str, *,
        fetch: Callable[[str], tuple[int, str, bytes]] = _fetch_bounded,
        pause: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(state)
        self.fetch = fetch
        self.pause = pause

    def run_once(self, target_url: str, *, max_requests: int = 3) -> dict:
        canonical_endpoint(target_url)
        if type(max_requests) is not int or not 1 <= max_requests <= 3:
            raise ValueError("JavaScript probe accepts one to three requests")
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before JavaScript probing")
            config = record["configuration"]
            if target_url not in config["target_urls"] or not url_allowed(config, target_url):
                raise ValueError("JavaScript probe requires an active exact saved URL")
            if max_requests > config["max_requests_per_cycle"]:
                raise ValueError("JavaScript requests exceed the saved per-cycle budget")
            self._reserve(record["fingerprint"])

            def task() -> dict:
                requests = 0
                scripts: list[str] = []
                digests: list[str] = []
                routes: set[str] = set()
                status, kind, body = self.fetch(target_url)
                requests += 1
                direct_script = urlsplit(target_url).path.lower().endswith((".js", ".mjs"))
                if direct_script:
                    scripts = [target_url]
                    script_responses = [(target_url, status, kind, body)]
                else:
                    script_responses = []
                    if (max_requests > 1 and status == 200
                            and kind in {"text/html", "application/xhtml+xml"}):
                        parser = _ScriptSources()
                        parser.feed(body.decode("utf-8", errors="replace"))
                        for source in parser.sources:
                            try:
                                resolved = urlsplit(urljoin(target_url, source))
                            except ValueError:
                                continue
                            candidate = urlunsplit((
                                resolved.scheme, resolved.netloc, resolved.path or "/", "", "",
                            ))
                            try:
                                canonical_endpoint(candidate)
                            except ValueError:
                                continue
                            if (
                                resolved.username is None and resolved.password is None
                                and _same_origin(target_url, candidate)
                                and url_allowed(config, candidate)
                                and candidate.lower().endswith((".js", ".mjs"))
                                and candidate not in scripts
                            ):
                                scripts.append(candidate)
                            if len(scripts) >= max_requests - 1:
                                break
                    for script in scripts:
                        self.pause(1.0)
                        if self.setup.load()["fingerprint"] != record["fingerprint"]:
                            raise ValueError("Saved target revision changed during JavaScript probe")
                        script_status, script_kind, script_body = self.fetch(script)
                        requests += 1
                        script_responses.append((script, script_status, script_kind, script_body))
                for script, script_status, script_kind, script_body in script_responses:
                    if (
                        script_status != 200
                        or ("javascript" not in script_kind and not script.lower().endswith((".js", ".mjs")))
                    ):
                        continue
                    digests.append(hashlib.sha256(script_body).hexdigest())
                    for match in _ROUTE.finditer(script_body.decode("utf-8", errors="replace")):
                        path = match.group("path")
                        if path.lower().endswith(_STATIC_SUFFIXES):
                            continue
                        candidate = urlunsplit((
                            urlsplit(target_url).scheme, urlsplit(target_url).netloc,
                            path, "", "",
                        ))
                        try:
                            canonical_endpoint(candidate)
                        except ValueError:
                            continue
                        if url_allowed(config, candidate):
                            routes.add(candidate)
                ordered = sorted(routes)
                selected = ordered[:32]
                return {
                    "routes": selected, "route_count": len(selected),
                    "observed_route_count": len(ordered), "truncated": len(ordered) > len(selected),
                    "request_count": requests, "script_count": len(digests),
                    "script_sha256": digests, "page_status": status,
                    "meaning": "static_js_route_hints_not_vulnerability_proof",
                }

            return self._run_recorded("js", target_url, record["fingerprint"], task)
