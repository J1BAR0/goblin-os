"""Conservative HEAD transport shared by portable watch lanes."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import ssl
import time
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler

from goblin_core.scope import canonical_endpoint


class NoRedirect(HTTPRedirectHandler):
    """Retained for private fixed-source downloads using urllib."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        del req, fp, code, msg, headers, newurl
        return None


def _pinned_address(host: str, port: int) -> str:
    """Resolve once and reject implicit access to non-public addresses."""
    try:
        literal = ip_address(host)
    except ValueError:
        answers = socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
        )
        addresses = list(dict.fromkeys(ip_address(answer[4][0]) for answer in answers))
        if not addresses:
            raise OSError("Hostname returned no usable addresses")
        if any(not address.is_global or address.is_multicast for address in addresses):
            raise ValueError(
                "Hostname resolves outside public address space; "
                "configure an explicitly authorized IP target"
            )
        return str(addresses[0])
    if (literal.is_multicast or literal.is_unspecified or literal.is_link_local
            or (literal.is_reserved and not literal.is_loopback)):
        raise ValueError("Target IP is not a permitted unicast address")
    return str(literal)


_MAX_CONTENT_BYTES = 64 * 1024
_MAX_STRUCTURE_FIELDS = 128
_JSON_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")


def _json_structure(body: bytes, content_type: str | None) -> list[str] | None:
    """Return bounded JSON paths and types; never retain scalar values."""
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    if media_type != "application/json" and not media_type.endswith("+json"):
        return None
    try:
        value = json.loads(body.decode("utf-8"))
        fields: set[str] = set()

        def visit(item: Any, path: str, depth: int) -> None:
            if depth > 6 or len(fields) >= _MAX_STRUCTURE_FIELDS or len(path) > 192:
                raise ValueError("JSON structure exceeds review budget")
            if isinstance(item, dict):
                fields.add(f"{path}:object")
                if len(item) > _MAX_STRUCTURE_FIELDS:
                    raise ValueError("JSON object exceeds review budget")
                for key in sorted(item):
                    if not isinstance(key, str) or not _JSON_KEY.fullmatch(key):
                        raise ValueError("JSON key is unsuitable for a structural summary")
                    visit(item[key], f"{path}.{key}", depth + 1)
            elif isinstance(item, list):
                fields.add(f"{path}:array")
                if len(item) > _MAX_STRUCTURE_FIELDS:
                    raise ValueError("JSON array exceeds review budget")
                for child in item:
                    visit(child, f"{path}[]", depth + 1)
            else:
                kind = (
                    "null" if item is None else "boolean" if isinstance(item, bool)
                    else "number" if isinstance(item, (int, float)) else "string"
                )
                fields.add(f"{path}:{kind}")

        visit(value, "$", 0)
        return sorted(fields)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        return None


def _bounded_content_fingerprint(
    response: http.client.HTTPResponse, timeout: float,
) -> tuple[str | None, list[str] | None]:
    """Hash one complete small body and summarize only safe JSON structure."""
    if response.status != 200:
        return None, None
    encoding = response.getheader("Content-Encoding")
    if encoding is not None and encoding.strip().lower() != "identity":
        return None, None
    length = response.getheader("Content-Length")
    declared_length = None
    if length is not None:
        try:
            declared_length = int(length)
            if declared_length < 0 or declared_length > _MAX_CONTENT_BYTES:
                return None, None
        except ValueError:
            return None, None
    deadline = time.monotonic() + timeout
    body = bytearray()
    while len(body) <= _MAX_CONTENT_BYTES:
        if response.fp is None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Bounded content read exceeded deadline")
        body_socket = getattr(getattr(response.fp, "raw", None), "_sock", None)
        if body_socket is None:
            return None, None
        body_socket.settimeout(remaining)
        block = response.read1(min(8192, _MAX_CONTENT_BYTES + 1 - len(body)))
        if not block:
            break
        body.extend(block)
    if len(body) > _MAX_CONTENT_BYTES or (
        declared_length is not None and len(body) != declared_length
    ):
        return None, None
    return (
        hashlib.sha256(body).hexdigest(),
        _json_structure(body, response.getheader("Content-Type")),
    )


class PinnedProbeOpener:
    """Connect to a checked numeric address while retaining Host and TLS SNI."""

    def status(self, endpoint: str, *, timeout: float = 5.0) -> int:
        return self.observe(endpoint, timeout=timeout)["http_status"]

    def observe(
        self, endpoint: str, *, timeout: float = 5.0, capture_content: bool = False,
    ) -> dict[str, Any]:
        """Return status plus one bounded digest, never raw response values or body."""
        parsed = urlsplit(endpoint)
        host = parsed.hostname
        if host is None:
            raise ValueError("Target host is required")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        address = _pinned_address(host, port)
        if parsed.scheme == "https":
            connection = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(host, port, timeout=timeout)

        def connect_pinned(
            original: tuple[str, int], connect_timeout: float,
            source_address: tuple[str, int] | None,
        ) -> socket.socket:
            if original != (host, port):
                raise ValueError("Unexpected connection authority")
            return socket.create_connection(
                (address, port), connect_timeout, source_address,
            )

        connection._create_connection = connect_pinned
        try:
            headers = {"User-Agent": "Goblin-Asset-Monitor/1"}
            if capture_content:
                headers["Accept-Encoding"] = "identity"
            connection.request(
                "GET" if capture_content else "HEAD", parsed.path or "/",
                headers=headers,
            )
            response = connection.getresponse()
            try:
                if capture_content:
                    digest, structure = _bounded_content_fingerprint(response, timeout)
                    observation = {
                        "http_status": response.status,
                        "content_fingerprint": digest,
                    }
                    if structure is not None:
                        observation["content_structure"] = structure
                    return observation
                validators = {
                    name: value for name in ("ETag", "Last-Modified")
                    if (value := response.getheader(name)) is not None
                }
                digest = (
                    hashlib.sha256(json.dumps(
                        validators, sort_keys=True, separators=(",", ":"),
                    ).encode("utf-8")).hexdigest()
                    if validators and all(len(value) <= 4096 for value in validators.values())
                    else None
                )
                return {"http_status": response.status, "validator_fingerprint": digest}
            finally:
                response.close()
        finally:
            connection.close()


def build_probe_opener() -> PinnedProbeOpener:
    """Use a pinned, TLS-verified transport without proxies or redirects."""
    return PinnedProbeOpener()


def check_http_status(opener: Any, endpoint: str) -> int | None:
    """Return only the response status; a transport failure is unknown."""
    endpoint = canonical_endpoint(endpoint)
    try:
        return opener.status(endpoint, timeout=5)
    except (http.client.HTTPException, OSError, TimeoutError):
        return None


def check_http_observation(
    opener: Any, endpoint: str, *, capture_content: bool = False,
) -> dict[str, Any]:
    """Collect only a bounded digest; an unsafe address still fails closed."""
    endpoint = canonical_endpoint(endpoint)
    try:
        return opener.observe(endpoint, timeout=5, capture_content=capture_content)
    except (http.client.HTTPException, OSError, TimeoutError):
        return {
            "http_status": None,
            "content_fingerprint" if capture_content else "validator_fingerprint": None,
        }
