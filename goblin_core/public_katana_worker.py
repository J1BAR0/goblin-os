"""No-network Katana worker over one local, temporary HTML snapshot.

This script is launched only by PublicKatanaRunner inside a fresh Linux
network namespace. Its HTTP server never forwards a request to a target.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
from threading import Thread

LOCAL_PORT = 18768
_MAX_BODY = 64 * 1024


def main() -> int:
    if len(sys.argv) != 6:
        raise ValueError("Katana worker needs fixed snapshot, output, binary, path, and ip")
    snapshot_path, output_path, katana, seed_path, ip_binary = sys.argv[1:]
    if not seed_path.startswith("/") or "?" in seed_path or "#" in seed_path:
        raise ValueError("Katana worker seed path is invalid")
    snapshot = Path(snapshot_path).read_bytes()
    if len(snapshot) > _MAX_BODY:
        raise ValueError("Katana snapshot exceeds its body cap")
    subprocess.run(
        [ip_binary, "link", "set", "lo", "up"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=True, timeout=3,
    )

    class SnapshotHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            found = self.path == seed_path
            body = snapshot if found else b""
            self.send_response(200 if found else 404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            del args

    server = ThreadingHTTPServer(("127.0.0.1", LOCAL_PORT), SnapshotHandler)
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    local_url = f"http://127.0.0.1:{LOCAL_PORT}{seed_path}"
    try:
        argv = [
            katana, "-u", local_url, "-d", "1", "-c", "1", "-p", "1",
            "-rl", "1", "-retry", "0", "-timeout", "3", "-ct", "8s",
            "-mrs", str(_MAX_BODY), "-dr", "-fs", "fqdn",
            "-cs", f"^http://127[.]0[.]0[.]1:{LOCAL_PORT}/",
            "-duc", "-silent", "-nc", "-o", output_path,
        ]
        result = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("Katana exited unsuccessfully")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
