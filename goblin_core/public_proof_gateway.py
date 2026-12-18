"""Exact-URL, DNS-pinned GET gateway for network-isolated proof tools.

A scanner sees a loopback HTTP endpoint in its own network namespace. Its only
route to the target is a Unix socket into this gateway. The gateway enforces
method, path, selected query parameter, target revision, and request count
before making a TLS-verified request. It never follows redirects.
"""

from __future__ import annotations

import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import socketserver
import ssl
import threading
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import url_allowed
from goblin_core.scope import canonical_endpoint

_MAX_BODY = 64 * 1024
_MAX_QUERY = 768


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, gateway: "ScopedProofGateway") -> None:
        self.gateway = gateway
        super().__init__(path, _Handler)


class _TCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, gateway: "ScopedProofGateway") -> None:
        self.gateway = gateway
        super().__init__(("127.0.0.1", 0), _Handler)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.server.gateway.handle(self)  # type: ignore[attr-defined]

    def do_HEAD(self) -> None:
        self.server.gateway.handle(self)  # type: ignore[attr-defined]

    def do_POST(self) -> None:
        self.server.gateway.reject(self)  # type: ignore[attr-defined]

    def log_message(self, _format: str, *_args: Any) -> None:
        pass


class ScopedProofGateway:
    """Forward only a fixed candidate GET or its selected query variant."""

    def __init__(
        self, config: dict[str, Any], source: str, *,
        parameter: str | None, request_cap: int, control: str | None = None,
    ) -> None:
        canonical_endpoint(source)
        if not url_allowed(config, source):
            raise ValueError("Candidate is outside the saved target revision")
        if type(request_cap) is not int or not 1 <= request_cap <= 24:
            raise ValueError("Proof request cap must be between 1 and 24")
        if parameter is None and control is None:
            raise ValueError("Choose a query parameter or exact control request")
        if parameter is not None and (
            not parameter.isascii() or not parameter or len(parameter) > 64
            or not parameter[0].isalpha()
            or any(not (char.isalnum() or char in "_.-") for char in parameter)
        ):
            raise ValueError("Select one simple query parameter")
        if control is not None and (
            parameter is not None or not url_allowed(config, control)
            or urlsplit(control).netloc != urlsplit(source).netloc
        ):
            raise ValueError("Control is outside the saved target")
        self.source = source
        self.config = config
        self.parameter = parameter
        self.control = control
        self.request_cap = request_cap
        parsed = urlsplit(source)
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.address = _pinned_address(self.host, self.port)
        self._lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.blocked = 0

    def _permitted(self, handler: _Handler) -> str | None:
        raw = handler.path
        if (not raw.startswith("/") or raw.startswith("//") or len(raw) > 2048
                or handler.headers.get("Transfer-Encoding")
                or handler.headers.get("Content-Length", "0") != "0"):
            return None
        parsed = urlsplit(raw)
        source = urlsplit(self.source)
        if parsed.fragment or parsed.path != (source.path or "/"):
            if not self.control or raw != (urlsplit(self.control).path or "/"):
                return None
        if self.parameter is None:
            if parsed.query or raw not in {
                source.path or "/", urlsplit(self.control or "").path or "/",
            }:
                return None
        else:
            if not parsed.query or len(parsed.query) > _MAX_QUERY:
                return None
            try:
                pairs = parse_qsl(
                    parsed.query, keep_blank_values=True, strict_parsing=True,
                    max_num_fields=2,
                )
            except ValueError:
                return None
            if (len(pairs) != 1 or pairs[0][0] != self.parameter
                    or not 1 <= len(pairs[0][1]) <= 512):
                return None
        endpoint = urlunsplit((
            source.scheme, source.netloc, parsed.path, parsed.query, "",
        ))
        return endpoint if url_allowed(self.config, endpoint) else None

    @staticmethod
    def _reply(handler: _Handler, status: int, body: bytes, content_type: str) -> None:
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-Goblin-Gateway", "scoped-v1")
        handler.end_headers()
        if body:
            handler.wfile.write(body)

    def reject(self, handler: _Handler) -> None:
        with self._lock:
            self.blocked += 1
        self._reply(handler, 403, b"Blocked by Goblin scope gateway", "text/plain")

    def _fetch(self, endpoint: str, method: str) -> tuple[int, str, bytes]:
        parsed = urlsplit(endpoint)
        if parsed.scheme == "https":
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                self.host, self.port, timeout=5, context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(self.host, self.port, timeout=5)

        def connect_pinned(original: tuple[str, int], timeout: float,
                           source_address: tuple[str, int] | None) -> socket.socket:
            if original != (self.host, self.port):
                raise ValueError("Unexpected proof connection authority")
            return socket.create_connection(
                (self.address, self.port), timeout, source_address,
            )

        connection._create_connection = connect_pinned
        try:
            route = parsed.path or "/"
            if parsed.query:
                route += "?" + parsed.query
            connection.request(method, route, headers={
                "User-Agent": "Goblin-Scoped-Proof/1",
                "Accept": "*/*",
                "Accept-Encoding": "identity",
            })
            response = connection.getresponse()
            try:
                if (response.getheader("Content-Encoding") or "identity").lower() != "identity":
                    raise ValueError("Compressed proof response is not accepted")
                body = response.read(_MAX_BODY + 1)
                if len(body) > _MAX_BODY:
                    raise ValueError("Proof response exceeds 64 KiB")
                content_type = response.getheader("Content-Type") or "application/octet-stream"
                if (len(content_type) > 160 or not content_type.isascii()
                        or any(ord(c) < 32 for c in content_type)):
                    content_type = "application/octet-stream"
                return response.status, content_type, body
            finally:
                response.close()
        finally:
            connection.close()

    def handle(self, handler: _Handler) -> None:
        endpoint = self._permitted(handler)
        if handler.command not in {"GET", "HEAD"} or endpoint is None:
            self.reject(handler)
            return
        with self._lock:
            if len(self.requests) >= self.request_cap:
                self.blocked += 1
                self._reply(handler, 403, b"Proof request budget exhausted", "text/plain")
                return
            slot = len(self.requests)
            self.requests.append({"status": None, "body_sha256": None})
        try:
            status, content_type, body = self._fetch(endpoint, handler.command)
        except (OSError, ValueError, TimeoutError):
            self._reply(handler, 502, b"Scoped proof fetch failed", "text/plain")
            return
        with self._lock:
            self.requests[slot] = {
                "method": handler.command,
                "status": status,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "query_sha256": hashlib.sha256(
                    urlsplit(endpoint).query.encode("utf-8"),
                ).hexdigest(),
            }
        self._reply(handler, status, body, content_type)

    def serve(self, socket_path: Path) -> _UnixServer:
        if socket_path.exists() or socket_path.is_symlink():
            raise ValueError("Proof gateway socket path already exists")
        server = _UnixServer(str(socket_path), self)
        socket_path.chmod(0o600)
        return server

    def serve_tcp(self) -> _TCPServer:
        """Expose one loopback-only target for an owner's local Burp proxy."""
        return _TCPServer(self)
