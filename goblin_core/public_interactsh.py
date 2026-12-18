"""Bounded Interactsh callback proof for one reviewed candidate parameter."""

from __future__ import annotations

import hashlib
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode, urlsplit

import httpx

from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_discovery import PublicDiscoveryRunner
from goblin_core.public_probe import _pinned_address
from goblin_core.public_proof_gateway import ScopedProofGateway
from goblin_core.public_setup import url_allowed

_PARAMETER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9.-]{1,251}[a-z0-9])?\Z")


def _provider(value: str) -> tuple[str, str, str]:
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("Choose one Interactsh HTTPS server")
    parsed = urlsplit(value)
    host = (parsed.hostname or "").lower()
    if (parsed.scheme != "https" or not _DOMAIN.fullmatch(host)
            or parsed.port not in {None, 443} or parsed.username or parsed.password
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("Interactsh server must be one HTTPS domain")
    try:
        ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Interactsh provider must be a public domain")
    address = _pinned_address(host, 443)
    with socket.create_connection((address, 443), timeout=5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host):
            pass
    return f"https://{host}", host, address


class _ProviderSocket(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: Path, host: str, address: str) -> None:
        self.host = host
        self.address = address
        self._lock = threading.Lock()
        self.tunnels = 0
        self.blocked = 0
        super().__init__(str(path), _ProviderHandler)


class _ProviderHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: _ProviderSocket = self.server  # type: ignore[assignment]
        client = self.request
        client.settimeout(5)
        raw = bytearray()
        try:
            while b"\r\n\r\n" not in raw and len(raw) <= 4096:
                part = client.recv(1024)
                if not part:
                    return
                raw.extend(part)
        except OSError:
            return
        first = bytes(raw).split(b"\r\n", 1)[0]
        expected = f"CONNECT {server.host}:443 HTTP/1.1".encode("ascii")
        if first != expected or len(raw) > 4096:
            with server._lock:
                server.blocked += 1
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        with server._lock:
            if server.tunnels >= 24:
                server.blocked += 1
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            server.tunnels += 1
        try:
            upstream = socket.create_connection((server.address, 443), timeout=5)
        except OSError:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        with upstream:
            try:
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            except OSError:
                return
            client.setblocking(False)
            upstream.setblocking(False)
            transferred = 0
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                readable, _, _ = select.select([client, upstream], [], [], 1)
                for current in readable:
                    try:
                        data = current.recv(8192)
                    except OSError:
                        return
                    if not data:
                        return
                    transferred += len(data)
                    if transferred > 1024 * 1024:
                        return
                    other = upstream if current is client else client
                    try:
                        other.sendall(data)
                    except OSError:
                        return


def _callback_host(path: Path, server_host: str) -> str | None:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 4096:
        return None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        host = line.strip().lower().removeprefix("https://").removeprefix("http://")
        if host.endswith("." + server_host) and _DOMAIN.fullmatch(host):
            return host
    return None


def _interactions(path: Path, callback_host: str) -> list[str]:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 64 * 1024:
        return []
    protocols = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines()[:24]:
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        protocol = str(item.get("protocol") or "").lower()
        full_id = str(item.get("full-id") or "").lower()
        if protocol in {"dns", "http", "https", "smtp", "ldap"} and (
            full_id == callback_host or full_id == callback_host.split(".", 1)[0]
            or callback_host.startswith(full_id + ".")
        ):
            protocols.append(protocol)
    return protocols


class PublicInteractshRunner(PublicDiscoveryRunner):
    """Register one OOB payload, inject one scoped GET, and poll briefly."""

    def run_once(
        self, candidate_id: str, *, parameter: str, server_url: str,
        confirmed_provider_query: bool, poll_seconds: int = 10,
    ) -> dict:
        if confirmed_provider_query is not True:
            raise ValueError("Confirm disclosure to the chosen Interactsh server")
        if not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter):
            raise ValueError("Select one reviewed query parameter")
        if type(poll_seconds) is not int or not 5 <= poll_seconds <= 30:
            raise ValueError("Interactsh poll must be 5 to 30 seconds")
        if not all(shutil.which(item) for item in ("bwrap", "socat", "prlimit")):
            raise ValueError("bwrap, socat, and prlimit are required for Interactsh isolation")
        binary = self.resolve_binary("interactsh-client")
        if not binary:
            raise ValueError("Install interactsh-client before automated callback proof")
        provider_url, provider_host, provider_address = _provider(server_url)
        with self._run_lock(), self.setup.action_lock():
            context = PublicBurpHandoff(self.setup.root)
            setup, candidate, source, _ = context._context(
                candidate_id, result_artifact_id="interactsh-automated",
            )
            if any(item["artifact_id"] == "interactsh-automated"
                   for item in candidate["artifact_lineage"]):
                raise ValueError("Interactsh proof is already recorded")
            config = setup["configuration"]
            probe_url = source + "?" + urlencode({parameter: "https://" + provider_host + "/"})
            if not url_allowed(config, probe_url):
                raise ValueError("Callback parameter is outside saved scope")

            def task() -> dict:
                with tempfile.TemporaryDirectory(prefix="goblin-oob-") as scratch:
                    private = Path(scratch)
                    private.chmod(0o700)
                    executable = Path(binary).resolve(strict=True)
                    if (not executable.is_file()
                            or not 0 < executable.stat().st_size <= 64 * 1024 * 1024):
                        raise ValueError("Interactsh binary is not a regular executable")
                    copied = private / "client"
                    shutil.copyfile(executable, copied)
                    copied.chmod(0o500)
                    payload = private / "payload.txt"
                    interactions = private / "interactions.jsonl"
                    provider_socket = private / "s"
                    provider = _ProviderSocket(
                        provider_socket, provider_host, provider_address,
                    )
                    provider_socket.chmod(0o600)
                    provider_thread = threading.Thread(
                        target=provider.serve_forever, daemon=True,
                    )
                    provider_thread.start()
                    target_gateway = ScopedProofGateway(
                        config, source, parameter=parameter, request_cap=1,
                    )
                    target_server = target_gateway.serve_tcp()
                    target_thread = threading.Thread(
                        target=target_server.serve_forever, daemon=True,
                    )
                    target_thread.start()
                    bridge = (
                        "socat TCP-LISTEN:18765,bind=127.0.0.1,reuseaddr,fork "
                        "UNIX-CONNECT:/work/s & "
                        "for attempt in 1 2 3 4 5 6 7 8 9 10; do "
                        "socat -u /dev/null TCP:127.0.0.1:18765,connect-timeout=1 "
                        "2>/dev/null && exec \"$@\"; sleep .1; done; exit 71"
                    )
                    argv = [
                        "prlimit", "--fsize=65536", "--",
                        "bwrap", "--die-with-parent", "--unshare-net",
                        "--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin",
                        "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
                        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
                        "--bind", str(private), "/work", "--chdir", "/work",
                        "--", "/bin/sh", "-c", bridge, "goblin-oob",
                        "/work/client", "-s", provider_url, "-n", "1",
                        "-ps", "-psf", "/work/payload.txt",
                        "-sf", "/work/session.yaml", "-o", "/work/interactions.jsonl",
                        "-json", "-pi", "1", "-nf", "-duc",
                        "-auth=false", "-config", "/work/config.yaml",
                    ]
                    environment = {
                        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/work",
                        "TMPDIR": "/tmp", "LANG": "C.UTF-8",
                        "HTTP_PROXY": "http://127.0.0.1:18765",
                        "HTTPS_PROXY": "http://127.0.0.1:18765", "NO_PROXY": "",
                    }
                    output = private / "client.out"
                    try:
                        with output.open("wb") as stream:
                            process = subprocess.Popen(  # noqa: S603 - reviewed binary in no-network namespace
                                argv, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=stream, env=environment, cwd=private,
                                start_new_session=True,
                            )
                        deadline = time.monotonic() + 12
                        callback = None
                        while time.monotonic() < deadline:
                            callback = _callback_host(payload, provider_host)
                            if callback or process.poll() is not None:
                                break
                            time.sleep(.2)
                        if callback is None:
                            raise RuntimeError("Interactsh did not register one callback payload")
                        parsed = urlsplit(source)
                        local_url = (
                            f"http://127.0.0.1:{target_server.server_address[1]}"
                            + (parsed.path or "/") + "?"
                            + urlencode({parameter: "https://" + callback + "/"})
                        )
                        with httpx.Client(
                            trust_env=False, follow_redirects=False, timeout=6,
                        ) as client:
                            response = client.get(local_url)
                            if response.headers.get("X-Goblin-Gateway") != "scoped-v1":
                                raise ValueError("Callback injection missed the scoped gateway")
                        deadline = time.monotonic() + poll_seconds
                        protocols = []
                        while time.monotonic() < deadline:
                            protocols = _interactions(interactions, callback)
                            if protocols:
                                break
                            time.sleep(.5)
                        if len(target_gateway.requests) != 1 or target_gateway.blocked:
                            raise ValueError("Callback probe did not send one scoped request")
                        summary = {
                            "candidate_id": candidate_id, "tool": "interactsh",
                            "source_url": source, "parameter": parameter,
                            "setup_fingerprint": setup["fingerprint"],
                            "provider_host": provider_host,
                            "provider_tunnels": provider.tunnels,
                            "provider_blocked": provider.blocked,
                            "callback_sha256": hashlib.sha256(callback.encode()).hexdigest(),
                            "request_count": 1, "request_cap": 1,
                            "request": target_gateway.requests[0],
                            "callback_protocols": sorted(set(protocols)),
                            "observation": "signal" if protocols else "inconclusive",
                            "meaning": "oob_callback_requires_owner_review",
                        }
                        content = json.dumps(
                            summary, sort_keys=True, separators=(",", ":"),
                        ).encode()
                        self.store.attach_artifact(
                            candidate_id, "interactsh-automated",
                            kind="automated_oob_observation", content=content,
                            source_refs=("baseline-control", "browser-context"),
                        )
                        self.store.record_validation_round(
                            candidate_id,
                            state="CONTINUE" if protocols else "INCONCLUSIVE",
                            artifact_ids=("interactsh-automated",),
                            next_action="Review Interactsh callback context and classify the candidate.",
                        )
                        summary["evidence_sha256"] = hashlib.sha256(content).hexdigest()
                        return summary
                    finally:
                        if "process" in locals():
                            try:
                                os.killpg(process.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            process.wait()
                        provider.shutdown()
                        provider.server_close()
                        target_server.shutdown()
                        target_server.server_close()
                        provider_thread.join(timeout=2)
                        target_thread.join(timeout=2)

            return self._run_recorded(
                "interactsh", source, setup["fingerprint"], task,
            )
