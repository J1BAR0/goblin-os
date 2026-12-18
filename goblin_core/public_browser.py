"""Pinned, bounded Playwright context for one reviewed public candidate."""

from __future__ import annotations

import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import tempfile
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from goblin_core.public_discovery import PublicDiscoveryRunner, _tool_environment
from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import _prefix_matches, url_allowed
from goblin_core.scope import canonical_endpoint

_MAX_BODY = 64 * 1024
_MAX_REQUESTS = 4
_MAX_COOKIE_FILE = 16 * 1024
_COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}\Z")


def _fetch_resource(
    url: str, cookie_header: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One verified, DNS-pinned GET. Redirects remain browser decisions."""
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
            raise ValueError("Unexpected browser fetch authority")
        return socket.create_connection((address, port), timeout, source_address)

    connection._create_connection = connect_pinned
    try:
        headers = {
            "User-Agent": "Goblin-Browser-Evidence/1",
            "Accept-Encoding": "identity",
        }
        if cookie_header:
            if (len(cookie_header) > 4096 or not cookie_header.isascii()
                    or any(ord(char) < 32 or ord(char) > 126 for char in cookie_header)):
                raise ValueError("Owned browser cookie header is invalid or too large")
            headers["Cookie"] = cookie_header
        connection.request("GET", parsed.path or "/", headers=headers)
        response = connection.getresponse()
        try:
            status = response.status
            if (response.getheader("Content-Encoding") or "identity").lower() != "identity":
                raise ValueError("Compressed browser response is not accepted")
            length = response.getheader("Content-Length")
            if length is not None:
                try:
                    size = int(length)
                except ValueError as exc:
                    raise ValueError("Invalid browser response length") from exc
                if not 0 <= size <= _MAX_BODY:
                    raise ValueError("Browser response exceeds the body limit")
            body = response.read(_MAX_BODY + 1)
            if len(body) > _MAX_BODY or (length is not None and len(body) != size):
                raise ValueError("Browser response is incomplete or exceeds its bound")
            headers: dict[str, str] = {}
            for name in ("Content-Type",):
                value = response.getheader(name)
                if value is not None and len(value) <= 2048:
                    headers[name.lower()] = value
            return status, headers, body
        finally:
            response.close()
    finally:
        connection.close()


def _safe_url(config: dict[str, Any], url: str) -> bool:
    if "?" in url or "#" in url:
        return False
    try:
        canonical_endpoint(url)
    except ValueError:
        return False
    return url_allowed(config, url)


def _candidate_url(config: dict[str, Any], source_url: str, url: str) -> bool:
    """Keep browser evidence within one candidate even when setup has other targets."""
    return _safe_url(config, url) and _prefix_matches(source_url, url)


def _owned_cookies(path: Path | str, target_url: str) -> list[dict[str, Any]]:
    """Load only owner-readable, exact-host cookies from a local Playwright state file."""
    source = Path(path).expanduser()
    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or not 1 <= info.st_size <= _MAX_COOKIE_FILE):
            raise ValueError("Owned browser cookie state must be an owner-only regular file")
        raw = os.read(descriptor, _MAX_COOKIE_FILE + 1)
        if len(raw) > _MAX_COOKIE_FILE:
            raise ValueError("Owned browser cookie state exceeds its size limit")
    finally:
        os.close(descriptor)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Owned browser cookie state is not valid JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("cookies"), list):
        raise ValueError("Owned browser cookie state needs a cookies list")
    if len(payload["cookies"]) > 32:
        raise ValueError("Owned browser cookie state exceeds 32 cookies")
    parsed = urlsplit(canonical_endpoint(target_url))
    host, target_path = parsed.hostname or "", parsed.path or "/"
    selected: list[dict[str, Any]] = []
    for item in payload["cookies"]:
        if not isinstance(item, dict):
            raise ValueError("Owned browser cookie state has an invalid cookie")
        domain = item.get("domain")
        if not isinstance(domain, str):
            raise ValueError("Owned browser cookie state has an invalid domain")
        if domain.lstrip(".").lower() != host or domain.startswith(".."):
            continue
        name, value, path_value = item.get("name"), item.get("value"), item.get("path")
        if (not isinstance(name, str) or not _COOKIE_NAME.fullmatch(name)
                or not isinstance(value, str) or len(value) > 1024
                or not value.isascii() or any(ord(char) < 33 or ord(char) > 126
                                              or char in ";,\\" for char in value)
                or not isinstance(path_value, str) or not path_value.startswith("/")
                or len(path_value) > 512 or any(char in "\r\n" for char in path_value)):
            raise ValueError("Owned browser cookie state has an invalid name, value, or path")
        if not (path_value == "/" or target_path == path_value
                or target_path.startswith(path_value.rstrip("/") + "/")):
            continue
        secure, http_only, same_site = (
            item.get("secure", False), item.get("httpOnly", False), item.get("sameSite", "Lax"),
        )
        if (type(secure) is not bool or type(http_only) is not bool
                or same_site not in {"Strict", "Lax", "None"}):
            raise ValueError("Owned browser cookie state has invalid flags")
        if secure and parsed.scheme != "https":
            continue
        expires = item.get("expires", -1)
        if (type(expires) not in {int, float} or not math.isfinite(expires)):
            raise ValueError("Owned browser cookie state has an invalid expiry")
        if expires > 0 and expires <= time.time():
            continue
        cookie = {
            "name": name, "value": value, "domain": host, "path": path_value,
            "secure": secure, "httpOnly": http_only, "sameSite": same_site,
        }
        if expires > 0:
            cookie["expires"] = expires
        selected.append(cookie)
    if not selected or len(selected) > 16:
        raise ValueError("Owned browser cookie state needs 1 to 16 current cookies for this URL")
    return selected


def _capture_browser(
    target_url: str, config: dict[str, Any], max_requests: int,
    fetch: Callable[..., tuple[int, dict[str, str], bytes]],
    cookies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Route every browser HTTP request through the pinned fetcher."""
    try:
        from playwright.sync_api import Error as PlaywrightError, sync_playwright
    except ImportError as exc:
        raise RuntimeError("Install the public browser extra and Chromium to capture browser evidence") from exc

    observed: list[dict[str, Any]] = []
    blocked = 0
    failed = 0
    failures: list[dict[str, str]] = []
    attempts = 0
    redirects_blocked = 0
    owned_cookie_sent = False
    executable = shutil.which("chromium") or shutil.which("chromium-browser")
    try:
        with (
            tempfile.TemporaryDirectory(prefix="goblin-browser-home-") as browser_home,
            sync_playwright() as engine,
        ):
            browser = engine.chromium.launch(
                headless=True,
                **({"executable_path": executable} if executable else {}),
                args=[
                    "--disable-background-networking", "--disable-extensions",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                ],
                proxy={"server": "http://127.0.0.1:9"},
                env={
                    **_tool_environment(Path(browser_home)),
                    "XDG_CACHE_HOME": browser_home,
                },
            )
            try:
                context = browser.new_context(
                    service_workers="block", accept_downloads=False,
                    java_script_enabled=True,
                )
                try:
                    # The HTTP route cannot account for browser-native sockets.
                    # Remove those APIs before any page or frame script runs.
                    context.add_init_script("""
                        for (const name of [
                            "RTCPeerConnection", "webkitRTCPeerConnection",
                            "WebTransport", "WebSocket"
                        ]) {
                            Object.defineProperty(globalThis, name, {
                                value: undefined, writable: false, configurable: false
                            });
                        }
                    """)
                    if cookies:
                        context.add_cookies(cookies)
                    page = context.new_page()
                    context.on("page", lambda popup: popup.close() if popup != page else None)

                    def handle(route):
                        nonlocal blocked, failed, attempts, redirects_blocked, owned_cookie_sent
                        request = route.request
                        url = request.url
                        if (request.method != "GET" or not _candidate_url(config, target_url, url)
                                or attempts >= max_requests):
                            blocked += 1
                            route.abort()
                            return
                        attempts += 1
                        try:
                            if cookies:
                                cookie_header = request.all_headers().get("cookie")
                                status, headers, body = fetch(url, cookie_header)
                                owned_cookie_sent |= bool(cookie_header)
                            else:
                                status, headers, body = fetch(url)
                        except (OSError, ValueError, TimeoutError, http.client.HTTPException) as exc:
                            failed += 1
                            failures.append({"url": url, "error_type": type(exc).__name__[:64]})
                            route.abort()
                            return
                        observed.append({
                            "url": url, "method": "GET", "status": status,
                            "resource_type": request.resource_type[:32],
                            "body_sha256": hashlib.sha256(body).hexdigest(),
                        })
                        if 300 <= status < 400:
                            # Playwright may not re-route a fulfilled redirect hop.
                            # Keep the browser proxy fail-closed and refuse the hop here.
                            redirects_blocked += 1
                            route.fulfill(status=204, body=b"")
                        else:
                            route.fulfill(status=status, headers=headers, body=body)

                    context.route("**/*", handle)
                    try:
                        page.goto(target_url, wait_until="domcontentloaded", timeout=12000)
                        page.wait_for_timeout(250)
                    except PlaywrightError:
                        pass
                    final_url = page.url.split("#", 1)[0]
                    return {
                        "source_url": target_url,
                        "final_url": final_url if _candidate_url(config, target_url, final_url) else None,
                        "requests": observed,
                        "request_count": attempts,
                        "blocked_requests": blocked,
                        "failed_requests": failed,
                        "failures": failures,
                        "redirects_blocked": redirects_blocked,
                        "redirected": final_url != target_url,
                        "authenticated": bool(cookies and owned_cookie_sent),
                        "meaning": "browser_context_not_vulnerability_proof",
                    }
                finally:
                    context.close()
            finally:
                browser.close()
    except PlaywrightError as exc:
        raise RuntimeError("Chromium browser evidence could not start") from exc


class PublicBrowserRunner(PublicDiscoveryRunner):
    """Capture lean browser context after a candidate's baseline round."""

    def __init__(
        self, state: Path | str, *,
        capture: Callable[..., dict[str, Any]] = _capture_browser,
        fetch: Callable[..., tuple[int, dict[str, str], bytes]] = _fetch_resource,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(state, clock=clock)
        self.capture = capture
        self.fetch = fetch

    def run_once(
        self, candidate_id: str, *, max_requests: int = _MAX_REQUESTS,
        cookie_state: Path | str | None = None, confirmed_owned_account: bool = False,
    ) -> dict[str, Any]:
        if type(max_requests) is not int or not 1 <= max_requests <= _MAX_REQUESTS:
            raise ValueError("Browser evidence accepts one to four requests")
        if (cookie_state is None and confirmed_owned_account) or (
            cookie_state is not None and confirmed_owned_account is not True
        ):
            raise ValueError("Confirm an owned account when supplying browser cookie state")
        with self._run_lock(), self.setup.action_lock():
            setup_record = self.setup.load()
            if setup_record is None:
                raise ValueError("Save a target list before browser evidence")
            fingerprint = setup_record["fingerprint"]
            config = setup_record["configuration"]
            if max_requests > config["max_requests_per_cycle"]:
                raise ValueError("Browser evidence exceeds the saved per-cycle budget")
            self.store.verify_candidate(candidate_id)
            candidate = self.store.get_candidate(candidate_id)
            target = candidate.get("source_url")
            if not isinstance(target, str) or not _safe_url(config, target):
                raise ValueError("Browser evidence requires a scoped candidate URL")
            if candidate["source_trigger"].get("setup_fingerprint") != fingerprint:
                raise ValueError("Candidate is outside the current target revision")
            if not any(
                "baseline-control" in item["artifact_ids"]
                for item in candidate["validation_rounds"]
            ):
                raise ValueError("Run baseline/control before browser evidence")
            if candidate["candidate_state"]["state"] in {"NO_SIGNAL", "DISPROVEN"}:
                raise ValueError("Terminal candidate cannot capture browser evidence")
            if (candidate.get("review_outcomes") or [{}])[-1].get("decision") == "DEAD":
                raise ValueError("Owner marked this candidate dead; record a new outcome before browser evidence")
            if candidate["candidate_state"]["current_round"] >= candidate["candidate_state"]["max_rounds"]:
                raise ValueError("Candidate validation budget exhausted")
            if any(item["artifact_id"] == "browser-context" for item in candidate["artifact_lineage"]):
                raise ValueError("Browser evidence already recorded for this candidate")
            cookies = _owned_cookies(cookie_state, target) if cookie_state is not None else None
            self._reserve(fingerprint)

            def task() -> dict[str, Any]:
                evidence = (
                    self.capture(target, config, max_requests, self.fetch, cookies)
                    if cookies else self.capture(target, config, max_requests, self.fetch)
                )
                if not isinstance(evidence, dict):
                    raise ValueError("Browser capture returned invalid evidence")
                requests = evidence.get("requests")
                if (
                    not isinstance(requests, list) or len(requests) > max_requests
                    or type(evidence.get("request_count")) is not int
                    or not len(requests) <= evidence["request_count"] <= max_requests
                    or type(evidence.get("failed_requests")) is not int
                    or not 0 <= evidence["failed_requests"] <= evidence["request_count"]
                    or evidence["request_count"] != len(requests) + evidence["failed_requests"]
                    or not isinstance(evidence.get("failures", []), list)
                    or len(evidence.get("failures", [])) != evidence["failed_requests"]
                    or any(
                        not isinstance(item, dict) or not isinstance(item.get("url"), str)
                        or not _candidate_url(config, target, item["url"])
                        or not isinstance(item.get("error_type"), str)
                        or len(item["error_type"]) > 64
                        for item in evidence.get("failures", [])
                    )
                    or type(evidence.get("authenticated")) is not bool
                    or (not cookies and evidence["authenticated"])
                    or type(evidence.get("blocked_requests")) is not int
                    or evidence["blocked_requests"] < 0
                    or type(evidence.get("redirects_blocked")) is not int
                    or evidence["redirects_blocked"] < 0
                    or (evidence.get("final_url") is not None
                        and (not isinstance(evidence["final_url"], str)
                             or not _candidate_url(config, target, evidence["final_url"])))
                    or any(
                        not isinstance(item, dict) or item.get("method") != "GET"
                        or not isinstance(item.get("url"), str)
                        or not _candidate_url(config, target, item["url"])
                        for item in requests
                    )
                ):
                    raise ValueError("Browser capture exceeded its request scope")
                if self.setup.load()["fingerprint"] != fingerprint:
                    raise ValueError("Saved target revision changed during browser evidence")
                evidence["candidate_id"] = candidate_id
                evidence["setup_fingerprint"] = fingerprint
                content = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("utf-8")
                if len(content) > 32 * 1024:
                    raise ValueError("Browser evidence exceeds its artifact limit")
                self.store.attach_artifact(
                    candidate_id, "browser-context", kind="browser_context",
                    content=content, source_refs=("baseline-control",),
                )
                state = (
                    "CONTINUE"
                    if requests and evidence.get("final_url")
                    and evidence.get("redirects_blocked") == 0
                    and evidence.get("failed_requests") == 0
                    and requests[0].get("status") == 200
                    else "INCONCLUSIVE"
                )
                self.store.record_validation_round(
                    candidate_id, state=state, artifact_ids=("browser-context",),
                    next_action=(
                        "Review the bounded browser request summary before any narrowed replay."
                        if state == "CONTINUE" else
                        "Review the blocked or missing browser context before further proof."
                    ),
                )
                return {
                    "candidate_id": candidate_id, "artifact_id": "browser-context",
                    "request_count": evidence["request_count"], "state": state,
                    "evidence_sha256": hashlib.sha256(content).hexdigest(),
                }

            return self._run_recorded("browser", target, fingerprint, task)
