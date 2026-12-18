"""Bounded, pinned browser check for one client-side XSS hypothesis."""

from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import tempfile
import time
from typing import Any, Callable
from urllib.parse import urlencode, urlsplit

from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_discovery import PublicDiscoveryRunner, _tool_environment
from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import url_allowed

_ROUTE = re.compile(r"/[A-Za-z0-9/_-]{1,80}\Z")
_PARAMETER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_MAX_REQUESTS = 48
_MAX_RESOURCE = 2 * 1024 * 1024
_MAX_TOTAL = 8 * 1024 * 1024
_PAYLOAD_PREFIX = '<iframe src="javascript:alert('
_PAYLOAD_SUFFIX = ')">'


def _fetch(url: str, host: str, port: int, address: str) -> tuple[int, dict[str, str], bytes]:
    parsed = urlsplit(url)
    if parsed.scheme == "https":
        connection = http.client.HTTPSConnection(
            host, port, timeout=5, context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=5)

    def connect_pinned(original, timeout, source_address):
        if original != (host, port):
            raise ValueError("Browser resource authority changed")
        return socket.create_connection((address, port), timeout, source_address)

    connection._create_connection = connect_pinned
    try:
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection.request("GET", path, headers={
            "User-Agent": "Goblin-DOM-Validation/1",
            "Accept-Encoding": "identity",
        })
        response = connection.getresponse()
        try:
            if (response.getheader("Content-Encoding") or "identity").lower() != "identity":
                raise ValueError("Compressed browser resource is not accepted")
            length = response.getheader("Content-Length")
            if length is not None and (not length.isdecimal() or int(length) > _MAX_RESOURCE):
                raise ValueError("Browser resource exceeds the size limit")
            body = response.read(_MAX_RESOURCE + 1)
            if len(body) > _MAX_RESOURCE or (length is not None and len(body) != int(length)):
                raise ValueError("Browser resource is incomplete or too large")
            content_type = response.getheader("Content-Type")
            headers = {"Content-Type": content_type[:256]} if content_type else {}
            return response.status, headers, body
        finally:
            response.close()
    finally:
        connection.close()


def _capture(
    source: str, probe_url: str, config: dict[str, Any],
    marker: str, request_cap: int,
) -> dict[str, Any]:
    try:
        from playwright.sync_api import Error as PlaywrightError, sync_playwright
    except ImportError as exc:
        raise RuntimeError("Install the public browser extra and Chromium for DOM validation") from exc
    parsed_source = urlsplit(source)
    host = parsed_source.hostname or ""
    port = parsed_source.port or (443 if parsed_source.scheme == "https" else 80)
    address = _pinned_address(host, port)
    attempts = 0
    blocked = 0
    failed = 0
    total_bytes = 0
    redirects_blocked = 0
    dialog_count = 0
    marker_seen = False
    initial_status: int | None = None
    initial_sha256: str | None = None
    executable = shutil.which("chromium") or shutil.which("chromium-browser")
    try:
        with (
            tempfile.TemporaryDirectory(prefix="goblin-dom-home-") as browser_home,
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
                env={**_tool_environment(Path(browser_home)), "XDG_CACHE_HOME": browser_home},
            )
            try:
                context = browser.new_context(
                    service_workers="block", accept_downloads=False,
                    java_script_enabled=True,
                )
                try:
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
                    page = context.new_page()
                    context.on("page", lambda popup: popup.close() if popup != page else None)

                    def on_dialog(dialog):
                        nonlocal dialog_count, marker_seen
                        dialog_count += 1
                        marker_seen |= dialog.message == marker
                        dialog.dismiss()

                    page.on("dialog", on_dialog)

                    def handle(route):
                        nonlocal attempts, blocked, failed, total_bytes
                        nonlocal redirects_blocked, initial_status, initial_sha256
                        request = route.request
                        url = request.url
                        try:
                            parsed = urlsplit(url)
                            allowed = (
                                request.method == "GET" and len(url) <= 2048
                                and not parsed.fragment and parsed.username is None
                                and parsed.password is None
                                and parsed.scheme == parsed_source.scheme
                                and parsed.hostname == host
                                and (parsed.port or (443 if parsed.scheme == "https" else 80)) == port
                                and not parsed.path.startswith("/socket.io/")
                                and len(parsed.query) <= 512
                                and url_allowed(config, url)
                                and attempts < request_cap
                            )
                        except ValueError:
                            allowed = False
                        if not allowed:
                            blocked += 1
                            route.abort()
                            return
                        attempts += 1
                        try:
                            status, headers, body = _fetch(url, host, port, address)
                            if total_bytes + len(body) > _MAX_TOTAL:
                                raise ValueError("Browser response total exceeds the size limit")
                        except (OSError, ValueError, TimeoutError, http.client.HTTPException):
                            failed += 1
                            route.abort()
                            return
                        total_bytes += len(body)
                        if url == source:
                            initial_status = status
                            initial_sha256 = hashlib.sha256(body).hexdigest()
                        if 300 <= status < 400:
                            redirects_blocked += 1
                            route.fulfill(status=204, body=b"")
                        else:
                            route.fulfill(status=status, headers=headers, body=body)

                    context.route("**/*", handle)
                    try:
                        page.goto(probe_url, wait_until="domcontentloaded", timeout=15000)
                        page.wait_for_timeout(3500)
                    except PlaywrightError:
                        pass
                finally:
                    context.close()
            finally:
                browser.close()
    except PlaywrightError as exc:
        raise RuntimeError("Chromium DOM validation could not start") from exc
    return {
        "request_count": attempts, "request_cap": request_cap,
        "blocked_requests": blocked, "failed_requests": failed,
        "redirects_blocked": redirects_blocked, "total_response_bytes": total_bytes,
        "dialog_count": dialog_count, "marker_seen": marker_seen,
        "initial_status": initial_status, "initial_body_sha256": initial_sha256,
        "pinned_address": address,
    }


class PublicDomXssRunner(PublicDiscoveryRunner):
    """Check a single benign alert canary in one scoped browser route."""

    def __init__(
        self, state: Path | str, *,
        capture: Callable[[str, str, dict[str, Any], str, int], dict[str, Any]] = _capture,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(state, clock=clock)
        self.capture = capture

    def run_once(
        self, candidate_id: str, *, client_route: str, parameter: str,
    ) -> dict[str, Any]:
        if (not isinstance(client_route, str) or not _ROUTE.fullmatch(client_route)
                or "//" in client_route):
            raise ValueError("Choose one simple client-side route")
        if not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter):
            raise ValueError("Choose one simple client-side parameter")
        with self._run_lock(), self.setup.action_lock():
            context = PublicBurpHandoff(self.setup.root)
            setup, candidate, source, _ = context._context(
                candidate_id, result_artifact_id="dom-xss-validation",
            )
            if any(item["artifact_id"] == "dom-xss-validation"
                   for item in candidate["artifact_lineage"]):
                raise ValueError("DOM validation is already recorded")
            config = setup["configuration"]
            request_cap = min(config["max_requests_per_cycle"], _MAX_REQUESTS)
            if request_cap < 8:
                raise ValueError("DOM validation needs a saved budget of at least eight requests")
            marker = "goblin_dom_" + secrets.token_hex(8)
            payload = _PAYLOAD_PREFIX + repr(marker) + _PAYLOAD_SUFFIX
            probe_url = source + "#" + client_route + "?" + urlencode({parameter: payload})

            def task() -> dict[str, Any]:
                result = self.capture(source, probe_url, config, marker, request_cap)
                if (
                    not isinstance(result, dict)
                    or type(result.get("request_count")) is not int
                    or not 1 <= result["request_count"] <= request_cap
                    or type(result.get("blocked_requests")) is not int
                    or result["blocked_requests"] < 0
                    or type(result.get("failed_requests")) is not int
                    or not 0 <= result["failed_requests"] <= result["request_count"]
                    or type(result.get("redirects_blocked")) is not int
                    or result["redirects_blocked"] < 0
                    or type(result.get("total_response_bytes")) is not int
                    or not 0 <= result["total_response_bytes"] <= _MAX_TOTAL
                    or type(result.get("dialog_count")) is not int
                    or not 0 <= result["dialog_count"] <= 20
                    or type(result.get("marker_seen")) is not bool
                    or type(result.get("initial_status")) is not int
                    or not 100 <= result["initial_status"] <= 599
                    or not isinstance(result.get("initial_body_sha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", result["initial_body_sha256"])
                    or not isinstance(result.get("pinned_address"), str)
                ):
                    raise ValueError("DOM capture returned invalid bounded evidence")
                signal = (
                    result["marker_seen"] and result["initial_status"] == 200
                    and result["redirects_blocked"] == 0
                )
                summary = {
                    "candidate_id": candidate_id, "source_url": source,
                    "setup_fingerprint": setup["fingerprint"],
                    "client_route": client_route, "parameter": parameter,
                    "probe_url": probe_url,
                    "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
                    "dialog_marker": marker,
                    **result,
                    "observation": "dom_xss_dialog_signal" if signal else "inconclusive",
                    "meaning": "browser_canary_execution_requires_owner_review",
                }
                content = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode()
                self.store.attach_artifact(
                    candidate_id, "dom-xss-validation",
                    kind="automated_proof_observation", content=content,
                    source_refs=("baseline-control", "browser-context"),
                )
                self.store.record_validation_round(
                    candidate_id, state="CONTINUE" if signal else "INCONCLUSIVE",
                    artifact_ids=("dom-xss-validation",),
                    next_action="Review the browser canary signal and classify this candidate.",
                )
                summary["evidence_sha256"] = hashlib.sha256(content).hexdigest()
                return summary

            return self._run_recorded(
                "dom_xss_validation", source, setup["fingerprint"], task,
            )
