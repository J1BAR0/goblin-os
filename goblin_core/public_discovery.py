"""Explicit, bounded RustScan and ffuf steps for owner-supplied public targets."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
from ipaddress import ip_address
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import shutil
import subprocess
import tempfile
from typing import Iterator
import time
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

from goblin_core.artifacts import write_private_json
from goblin_core.candidate_store import CandidateStore
from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import PublicSetupStore, url_allowed
from goblin_core.scope import canonical_endpoint

DEFAULT_PORTS = (80, 443, 8080, 8443)
DEFAULT_WORDS = ("robots.txt", "sitemap.xml", "api", "health", "login", "admin")
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,31}){0,2}\Z")
_MAX_RESULT_BYTES = 64 * 1024


def _tool_environment(private: Path) -> dict[str, str]:
    """Pass no ambient credentials or proxy settings into external binaries."""
    allowed = ("PATH", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR")
    return {
        **{key: os.environ[key] for key in allowed if key in os.environ},
        "HOME": str(private), "XDG_CONFIG_HOME": str(private),
    }


def _read_bounded(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_RESULT_BYTES:
        raise ValueError("Tool output is missing or exceeds its bound")
    return path.read_bytes()


def _execute(argv: list[str], output: Path, timeout: int, env: dict[str, str]) -> None:
    """Run a fixed command without a shell, raw stderr, or ambient proxy settings."""
    with output.open("wb") as stream:
        process = subprocess.Popen(  # noqa: S603 - fixed binaries and validated argument lists
            argv, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.DEVNULL,
            env=env, cwd=output.parent, start_new_session=True,
        )
        try:
            returncode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
    if returncode != 0:
        raise RuntimeError("Tool exited unsuccessfully")


class PublicDiscoveryRunner:
    """Run two optional tools once, only for an exact configured root target."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = shutil.which,
        execute: Callable[[list[str], Path, int, dict[str, str]], None] = _execute,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.setup = PublicSetupStore(state)
        self.store = CandidateStore(self.setup.root / "candidates")
        self.resolve_binary = resolve_binary
        self.execute = execute
        self.clock = clock
        self.lock_path = self.setup.root / "discovery.lock"
        self.cycle_path = self.setup.root / "discovery-cycle.json"
        if self.lock_path.is_symlink() or self.cycle_path.is_symlink():
            raise ValueError("Discovery state paths cannot be symlinks")

    @contextmanager
    def _run_lock(self) -> Iterator[None]:
        if self.lock_path.is_symlink():
            raise ValueError("Discovery lock cannot be a symlink")
        descriptor = os.open(
            self.lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600,
        )
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def _reserve(self, fingerprint: str) -> None:
        if self.cycle_path.is_symlink():
            raise ValueError("Discovery cycle state cannot be a symlink")
        try:
            prior = json.loads(self.cycle_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            prior = None
        if prior is not None and (
            not isinstance(prior, dict) or type(prior.get("schema_version")) is not int
            or prior["schema_version"] != 1
            or type(prior.get("next_allowed_unix")) not in {int, float}
            or not math.isfinite(prior["next_allowed_unix"])
            or prior["next_allowed_unix"] < 0
            or not isinstance(prior.get("setup_fingerprint"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", prior["setup_fingerprint"])
        ):
            raise ValueError("Discovery cycle state is invalid")
        now = self.clock()
        if type(now) not in {int, float} or not math.isfinite(now) or now < 0:
            raise ValueError("Discovery clock is invalid")
        if prior is not None and now < prior["next_allowed_unix"]:
            raise ValueError("Discovery cadence has not elapsed")
        write_private_json(self.cycle_path, {
            "schema_version": 1, "setup_fingerprint": fingerprint,
            "started_unix": now, "next_allowed_unix": now + 60,
        })

    @staticmethod
    def _ports(ports: tuple[int, ...] | list[int] | None, target_port: int) -> tuple[int, ...]:
        selected = list(ports if ports is not None else (*DEFAULT_PORTS, target_port))
        if not 1 <= len(selected) <= 16 or any(
            type(port) is not int or not 1 <= port <= 65535 for port in selected
        ):
            raise ValueError("Supply 1 to 16 explicit TCP ports")
        return tuple(dict.fromkeys(selected))

    @staticmethod
    def _words(words: tuple[str, ...] | list[str] | None) -> tuple[str, ...]:
        selected = list(DEFAULT_WORDS if words is None else words)
        if not 1 <= len(selected) <= 32 or any(
            not isinstance(word, str) or not _WORD.fullmatch(word)
            for word in selected
        ):
            raise ValueError("Supply 1 to 32 simple route words")
        return tuple(dict.fromkeys(selected))

    def _run_recorded(
        self, tool: str, target_url: str, fingerprint: str,
        task: Callable[[], dict],
    ) -> dict:
        run_id = "tool-" + secrets.token_hex(16)
        self.store.begin_tool_run(
            run_id, setup_fingerprint=fingerprint, tool=tool,
            target_url=target_url, started_unix=self.clock(),
        )
        try:
            summary = task()
        except Exception as exc:
            self.store.finish_tool_run(
                run_id, status="FAILED", finished_unix=self.clock(),
                summary={}, error_type=type(exc).__name__[:64],
            )
            raise
        self.store.finish_tool_run(
            run_id, status="COMPLETED", finished_unix=self.clock(), summary=summary,
        )
        return {"run_id": run_id, "tool": tool, "status": "COMPLETED", "summary": summary}

    def run_once(
        self, target_url: str, *,
        ports: tuple[int, ...] | list[int] | None = None,
        words: tuple[str, ...] | list[str] | None = None,
    ) -> list[dict]:
        with self._run_lock():
            return self._run_unlocked(target_url, ports=ports, words=words)

    def run_selected(
        self, target_url: str, *, tool: str,
        ports: tuple[int, ...] | list[int] | None = None,
        words: tuple[str, ...] | list[str] | None = None,
    ) -> list[dict]:
        """Run one explicitly selected discovery adapter under the shared lock."""
        if tool not in {"rustscan", "ffuf"}:
            raise ValueError("Choose RustScan or ffuf")
        if tool == "rustscan" and words is not None:
            raise ValueError("RustScan does not accept route words")
        if tool == "ffuf" and ports is not None:
            raise ValueError("ffuf does not accept TCP ports")
        with self._run_lock():
            return self._run_unlocked(
                target_url, ports=ports, words=words, selected_tools=(tool,),
            )

    def _run_unlocked(
        self, target_url: str, *,
        ports: tuple[int, ...] | list[int] | None = None,
        words: tuple[str, ...] | list[str] | None = None,
        selected_tools: tuple[str, ...] = ("rustscan", "ffuf"),
    ) -> list[dict]:
        if not isinstance(target_url, str):
            raise ValueError("Choose one saved target URL")
        canonical_endpoint(target_url)
        with self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before discovery")
            config = record["configuration"]
            if target_url not in config["target_urls"] or not url_allowed(config, target_url):
                raise ValueError("Discovery target must be an active saved root")
            parsed = urlsplit(target_url)
            if parsed.path not in {"", "/"}:
                raise ValueError("RustScan requires a root host target; add the bare domain or IP")
            target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            selected_ports = self._ports(ports, target_port) if "rustscan" in selected_tools else ()
            selected_words = self._words(words) if "ffuf" in selected_tools else ()
            routes = tuple(
                urlunsplit((parsed.scheme, parsed.netloc, "/" + word, "", ""))
                for word in selected_words
            )
            routes = tuple(route for route in routes if url_allowed(config, route))
            if "ffuf" in selected_tools and not routes:
                raise ValueError("All discovery routes are excluded")
            if len(selected_ports) + len(routes) > config["max_requests_per_cycle"]:
                raise ValueError("Discovery work exceeds the saved per-cycle request budget")
            binaries = {tool: self.resolve_binary(tool) for tool in selected_tools}
            if any(not binary for binary in binaries.values()):
                raise ValueError("Selected discovery tools must be installed on this host")
            address = _pinned_address(parsed.hostname or "", target_port)
            self._reserve(record["fingerprint"])
            literal = ip_address(address)
            numeric_host = f"[{address}]" if literal.version == 6 else address
            numeric_root = urlunsplit((
                parsed.scheme,
                numeric_host + (f":{parsed.port}" if parsed.port is not None else ""),
                "/", "", "",
            ))
            numeric_routes = tuple(
                numeric_root.rstrip("/") + urlsplit(route).path for route in routes
            )
            results: list[dict] = []
            with tempfile.TemporaryDirectory(prefix="discovery-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                clean_env = _tool_environment(private)
                if "rustscan" in selected_tools:
                    rust_output = private / "rustscan.out"
                    rust_argv = [
                        str(binaries["rustscan"]), "--no-config", "--greppable",
                        "--scripts", "none", "--batch-size", "1", "--timeout", "1000",
                        "--tries", "1", "--ports", ",".join(map(str, selected_ports)),
                        "--addresses", address,
                    ]

                    def rust_task() -> dict:
                        self.execute(rust_argv, rust_output, 30, clean_env)
                        raw = _read_bounded(rust_output).decode("ascii").strip()
                        if " -> " in raw:
                            reported_host, _, reported_ports = raw.partition(" -> ")
                            if reported_host != address or not (
                                reported_ports.startswith("[") and reported_ports.endswith("]")
                            ):
                                raise ValueError("RustScan returned an unexpected host")
                            raw = reported_ports[1:-1]
                        if raw and not re.fullmatch(r"[0-9]{1,5}(?:,\s*[0-9]{1,5})*", raw):
                            raise ValueError("RustScan output format is unsupported")
                        found = sorted({int(part.strip()) for part in raw.split(",") if part.strip()})
                        if any(port not in selected_ports for port in found):
                            raise ValueError("RustScan returned a port outside the request")
                        return {"ports_checked": list(selected_ports), "open_ports": found}

                    results.append(self._run_recorded(
                        "rustscan", target_url, record["fingerprint"], rust_task,
                    ))
                if "ffuf" in selected_tools:
                    wordlist = private / "words.txt"
                    wordlist.write_text(
                        "\n".join(urlsplit(route).path.lstrip("/") for route in routes) + "\n",
                        encoding="ascii",
                    )
                    wordlist.chmod(0o600)
                    ffuf_output = private / "ffuf.out"
                    ffuf_json = private / "ffuf.json"
                    ffuf_argv = [
                        str(binaries["ffuf"]), "-w", str(wordlist),
                        "-u", numeric_root + "FUZZ", "-X", "GET",
                        "-t", "1", "-rate", "2", "-timeout", "5", "-maxtime", "30",
                        "-noninteractive", "-s", "-ignore-body",
                        "-o", str(ffuf_json), "-of", "json",
                    ]
                    if parsed.hostname != address:
                        ffuf_argv.extend(["-H", f"Host: {parsed.netloc}"])
                        if parsed.scheme == "https":
                            ffuf_argv.extend(["-sni", parsed.hostname or ""])

                    def ffuf_task() -> dict:
                        self.execute(ffuf_argv, ffuf_output, 35, clean_env)
                        payload = json.loads(_read_bounded(ffuf_json))
                        matches = payload.get("results") if isinstance(payload, dict) else None
                        if not isinstance(matches, list) or len(matches) > len(routes):
                            raise ValueError("ffuf result shape is invalid")
                        found: list[dict] = []
                        for item in matches:
                            if not isinstance(item, dict):
                                raise ValueError("ffuf result shape is invalid")
                            url = item.get("url")
                            status = item.get("status")
                            if url not in numeric_routes or type(status) is not int or not 100 <= status <= 599:
                                raise ValueError("ffuf returned an out-of-scope result")
                            original = routes[numeric_routes.index(url)]
                            found.append({"url": original, "status": status})
                        return {"routes_checked": len(routes), "matches": found}

                    results.append(self._run_recorded(
                        "ffuf", target_url, record["fingerprint"], ffuf_task,
                    ))
            return results
