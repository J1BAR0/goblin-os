"""Owner-triggered, candidate-bound proof scanners behind a no-network sandbox."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import threading
from urllib.parse import urlencode, urlsplit

from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_discovery import PublicDiscoveryRunner, _read_bounded
from goblin_core.public_proof_gateway import ScopedProofGateway
from goblin_core.public_setup import url_allowed

_PARAMETER = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_CAPS = {"dalfox": 8, "xssfinder": 4, "ghauri": 12}
_TOOLS = frozenset(_CAPS)
_XSSFINDER_SCANNER_SHA256 = "e49e284ef99bc4ede1f18b34e1ed135fd824b34b2c3780923064ce0d103ac96c"
_XSSFINDER_PAYLOAD_SHA256 = "0d402b5dc1348cfc7bd7da182a11161eeeb8e5081a31b33262ed3862e5be1a70"
_BRIDGE = (
    "socat TCP-LISTEN:18765,bind=127.0.0.1,reuseaddr,fork "
    "UNIX-CONNECT:/work/s & "
    "for attempt in 1 2 3 4 5 6 7 8 9 10; do "
    "socat -u /dev/null TCP:127.0.0.1:18765,connect-timeout=1 "
    "2>/dev/null && exec \"$@\"; sleep .1; done; exit 71"
)
_XSSFINDER_RUNNER = """import json
import sys
import requests
sys.path.insert(0, "/tool/src")
from scanner import Scanner

url, parameter = sys.argv[1:3]
scanner = Scanner(url, category="basic")
scanner.payloads = scanner.payloads[:4]

def get_only(payload, param="q"):
    if param != parameter:
        raise ValueError("Unexpected query parameter")
    response = requests.get(url, params={parameter: payload}, timeout=5, allow_redirects=False)
    reflected = payload in response.text or payload.replace(" ", "") in response.text.replace(" ", "")
    return reflected, response.status_code, None

def selected_parameter(payload):
    reflected, status, _ = get_only(payload, parameter)
    return ([{"parameter": parameter, "method": "GET", "status_code": status,
              "vulnerable": True}] if reflected else [])

scanner.test_payload = get_only
scanner.check_reflection = selected_parameter
results = scanner.run_scan(verbose=False)
print(json.dumps({"tool": "xssfinder", "reflections": len(results)}))
"""


def _sha256_file(path: Path) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 256 * 1024:
        raise ValueError("XSSFinder source must be a regular reviewed file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _xssfinder_source(path: Path | str | None) -> Path:
    if path is None:
        raise ValueError("Supply the installed XSSFinder checkout path")
    root = Path(path).expanduser().resolve(strict=True)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("XSSFinder checkout must be a directory")
    src = root / "src"
    if (_sha256_file(src / "scanner.py") != _XSSFINDER_SCANNER_SHA256
            or _sha256_file(src / "payloads" / "xss_payloads.py")
            != _XSSFINDER_PAYLOAD_SHA256):
        raise ValueError("XSSFinder source changed; this adapter needs a reviewed version")
    return root


def _sandbox_command(
    tool: str, binary: str | None, source: Path | None, venv: Path | None,
    private: Path, url: str, parameter: str, timeout: int,
) -> list[str]:
    base = [
        "bwrap", "--die-with-parent", "--unshare-net",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--dev", "/dev", "--proc", "/proc",
        "--tmpfs", "/tmp", "--bind", str(private), "/work",
    ]
    if source is not None:
        base += ["--ro-bind", str(source), "/tool"]
    if venv is not None:
        base += ["--ro-bind", str(venv), "/toolenv"]
    base += ["--chdir", "/work", "--", "/bin/sh", "-c", _BRIDGE, "goblin-proof"]
    if tool == "dalfox":
        base += [
            str(binary), "scan", url, "--input-type", "url",
            "--param", parameter + ":query", "--method", "GET",
            "--workers", "1", "--max-concurrent-targets", "1",
            "--rate-limit", "2", "--timeout", "5",
            "--scan-timeout", str(timeout), "--max-payloads-per-param", "2",
            "--skip-discovery", "--skip-mining", "--skip-reflection-header",
            "--skip-reflection-cookie", "--skip-reflection-path",
            "--skip-ast-analysis", "--skip-waf-probe", "--waf-bypass", "off",
            "--only-custom-payload", "--custom-payload", "/work/dalfox-payloads.txt",
            "--format", "json", "--no-color",
        ]
    elif tool == "ghauri":
        base += [
            *(["/toolenv/bin/python", "/toolenv/bin/ghauri"] if venv is not None
              else [str(binary)]),
            "-u", url, "-p", parameter, "--batch",
            "--technique", "T", "--level", "1", "--threads", "1",
            "--time-sec", "2", "--timeout", "5", "--retries", "1",
            "--delay", "1",
        ]
    else:
        base += ["/usr/bin/python3", "/work/xssfinder_bounded.py", url, parameter]
    return ["prlimit", "--fsize=65536", "--", *base]


def _execute(
    tool: str, binary: str | None, source: Path | None,
    url: str, parameter: str, gateway: ScopedProofGateway, timeout: int,
) -> tuple[int, bytes]:
    with tempfile.TemporaryDirectory(prefix="goblin-proof-") as scratch:
        private = Path(scratch)
        private.chmod(0o700)
        if tool == "xssfinder":
            wrapper = private / "xssfinder_bounded.py"
            wrapper.write_text(_XSSFINDER_RUNNER, encoding="utf-8")
            wrapper.chmod(0o600)
        else:
            venv = None
            if tool == "ghauri" and binary is not None:
                path = Path(binary).resolve(strict=True)
                possible = path.parent.parent
                if path.parent.name == "bin" and (possible / "pyvenv.cfg").is_file():
                    venv = possible
            if tool == "dalfox":
                payloads = private / "dalfox-payloads.txt"
                payloads.write_text("<svg/onload=alert(1)>\n\"><svg/onload=alert(1)>\n", encoding="ascii")
                payloads.chmod(0o600)
            if venv is None:
                executable = Path(str(binary)).resolve(strict=True)
                if (not executable.is_file()
                        or not 0 < executable.stat().st_size <= 64 * 1024 * 1024):
                    raise ValueError("Proof binary is not a regular executable under 64 MiB")
                copied = private / "tool-bin"
                shutil.copyfile(executable, copied)
                copied.chmod(0o500)
                binary = "/work/tool-bin"
        if tool == "xssfinder":
            venv = None
        output = private / "tool.out"
        socket_path = private / "s"
        server = gateway.serve(socket_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            argv = _sandbox_command(
                tool, binary, source, venv, private, url, parameter, timeout,
            )
            environment = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": "/work", "TMPDIR": "/tmp", "LANG": "C.UTF-8",
            }
            with output.open("wb") as stream:
                process = subprocess.Popen(  # noqa: S603 - reviewed command and bwrap net namespace
                    argv, stdin=subprocess.DEVNULL, stdout=stream,
                    stderr=stream, cwd=private, env=environment,
                    start_new_session=True,
                )
                try:
                    exit_code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    exit_code = 124
                finally:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
            raw = _read_bounded(output)
            return exit_code, raw
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class PublicAutomatedProofRunner(PublicDiscoveryRunner):
    """Run one optional scanner only after saved baseline and browser context."""

    def run_once(
        self, candidate_id: str, *, tool: str, parameter: str,
        xssfinder_path: Path | str | None = None, timeout: int = 90,
        request_cap: int | None = None,
    ) -> dict:
        if tool not in _TOOLS:
            raise ValueError("Choose Dalfox, XSSFinder, or Ghauri")
        if not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter):
            raise ValueError("Select one reviewed query parameter")
        if type(timeout) is not int or not 15 <= timeout <= 120:
            raise ValueError("Proof time budget must be 15 to 120 seconds")
        if request_cap is not None and (type(request_cap) is not int or request_cap < 1):
            raise ValueError("Proof request cap must be positive")
        if not all(shutil.which(item) for item in ("bwrap", "socat", "prlimit")):
            raise ValueError("bwrap, socat, and prlimit are required for safe proof execution")
        binary = None if tool == "xssfinder" else self.resolve_binary(tool)
        source = _xssfinder_source(xssfinder_path) if tool == "xssfinder" else None
        if tool != "xssfinder" and not binary:
            raise ValueError(f"{tool} must be installed before automated proof")
        with self._run_lock(), self.setup.action_lock():
            context = PublicBurpHandoff(self.setup.root)
            artifact_id = f"{tool}-automated"
            setup, candidate, source_url, _ = context._context(
                candidate_id, result_artifact_id=artifact_id,
            )
            config = setup["configuration"]
            if any(item["artifact_id"] == artifact_id for item in candidate["artifact_lineage"]):
                raise ValueError("Automated proof is already recorded for this candidate")
            cap = min(_CAPS[tool], config["max_requests_per_cycle"],
                      request_cap if request_cap is not None else _CAPS[tool])
            variant = source_url + "?" + urlencode({parameter: "goblin"})
            if not url_allowed(config, variant):
                raise ValueError("Selected proof parameter is outside saved scope")
            gateway = ScopedProofGateway(
                config, source_url, parameter=parameter, request_cap=cap,
            )
            parsed = urlsplit(source_url)
            local_url = "http://127.0.0.1:18765" + (parsed.path or "/")
            if tool != "xssfinder":
                local_url += "?" + urlencode({parameter: "goblin"})

            def task() -> dict:
                exit_code, raw = _execute(
                    tool, binary, source, local_url, parameter, gateway, timeout,
                )
                output_digest = hashlib.sha256(raw).hexdigest()
                text = raw.decode("utf-8", errors="replace").lower()
                complete = (exit_code in {0, 1} and bool(gateway.requests)
                            and all(item["status"] is not None for item in gateway.requests)
                            and not gateway.blocked)
                signal = False
                if tool == "dalfox":
                    try:
                        report = json.loads(raw)
                    except json.JSONDecodeError:
                        report = None
                    metadata = report.get("meta") if isinstance(report, dict) else None
                    findings = report.get("findings") if isinstance(report, dict) else None
                    complete = (
                        complete and isinstance(metadata, dict)
                        and metadata.get("incomplete") is False
                        and metadata.get("failed_requests") == 0
                        and isinstance(findings, list)
                    )
                    if complete:
                        signal = any(
                            isinstance(item, dict)
                            and item.get("param") == parameter
                            and item.get("method") == "GET"
                            and item.get("location") == "Query"
                            and item.get("type") == "V"
                            for item in findings
                        )
                elif tool == "xssfinder":
                    report = None
                    for line in reversed(raw.splitlines()):
                        try:
                            possible = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(possible, dict) and possible.get("tool") == "xssfinder":
                            report = possible
                            break
                    complete = (
                        complete and exit_code == 0 and isinstance(report, dict)
                        and type(report.get("reflections")) is int
                    )
                    signal = complete and report["reflections"] > 0
                else:
                    complete = (
                        complete and exit_code == 0
                        and "connection errors" not in text
                        and "unable to connect" not in text
                        and "critical" not in text
                    )
                    signal = complete and "is vulnerable" in text
                outcome = (
                    "signal" if signal and complete
                    else "no_signal" if complete else "inconclusive"
                )
                summary = {
                    "candidate_id": candidate_id, "tool": tool,
                    "source_url": source_url, "parameter": parameter,
                    "setup_fingerprint": setup["fingerprint"],
                    "request_count": len(gateway.requests),
                    "request_cap": cap, "blocked_requests": gateway.blocked,
                    "requests": gateway.requests,
                    "exit_code": exit_code, "stdout_sha256": output_digest,
                    "observation": outcome,
                    "meaning": "bounded_scanner_signal_requires_owner_review",
                }
                content = json.dumps(
                    summary, sort_keys=True, separators=(",", ":"),
                ).encode("utf-8")
                self.store.attach_artifact(
                    candidate_id, artifact_id, kind="automated_proof_observation",
                    content=content, source_refs=("baseline-control", "browser-context"),
                )
                self.store.record_validation_round(
                    candidate_id, state="CONTINUE" if outcome == "signal" else "INCONCLUSIVE",
                    artifact_ids=(artifact_id,),
                    next_action=f"Review bounded {tool} observations and classify the candidate.",
                )
                summary["evidence_sha256"] = hashlib.sha256(content).hexdigest()
                return summary

            return self._run_recorded(
                tool, source_url, setup["fingerprint"], task,
            )
