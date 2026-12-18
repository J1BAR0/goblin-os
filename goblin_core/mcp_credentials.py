"""Owner-only, revocable high-entropy key for manual public MCP connections."""

from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
from typing import Any

from goblin_core.artifacts import write_private_json, write_private_text

_TOKEN = re.compile(r"gbn_[A-Za-z0-9_-]{43}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _digest(token: str) -> str:
    return hashlib.sha256(b"goblin-public-mcp-v1\0" + token.encode("utf-8")).hexdigest()


class McpCredentialStore:
    """Keep the manual client key separate from private Goblin and model-provider keys."""

    def __init__(self, root: Path | str) -> None:
        path = Path(root).expanduser()
        if path.is_symlink():
            raise ValueError("MCP credential root cannot be a symlink")
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.chmod(0o700)
        self.root = path.resolve()
        self.hash_path = self.root / "mcp-credential.json"
        self.token_path = self.root / "mcp-access-key"
        self._check_paths()
        for item in (self.hash_path, self.token_path):
            if item.exists():
                if not item.is_file():
                    raise ValueError("MCP credential path must be a regular file")
                item.chmod(0o600)

    def _check_paths(self) -> None:
        if self.hash_path.is_symlink() or self.token_path.is_symlink():
            raise ValueError("MCP credential files cannot be symlinks")

    def _state(self) -> dict[str, Any] | None:
        if self.hash_path.is_symlink():
            return None
        try:
            data = json.loads(self.hash_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _active_digest(self) -> str | None:
        state = self._state()
        if not state or state.get("version") != 1 or state.get("revoked") is not False:
            return None
        digest = state.get("sha256")
        return digest if isinstance(digest, str) and _DIGEST.fullmatch(digest) else None

    def is_configured(self) -> bool:
        return self._active_digest() is not None

    def verify(self, token: str) -> bool:
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            return False
        expected = self._active_digest()
        return bool(expected and hmac.compare_digest(_digest(token), expected))

    def rotate(self) -> str:
        """Issue one new key; the previous key stops working on the next request."""
        self._check_paths()
        token = "gbn_" + secrets.token_urlsafe(32)
        write_private_json(self.hash_path, {
            "version": 1, "sha256": _digest(token), "revoked": False,
            "rotated_at": datetime.now(UTC).isoformat(),
        })
        write_private_text(self.token_path, token + "\n")
        return token

    def revoke(self) -> None:
        self._check_paths()
        write_private_json(self.hash_path, {
            "version": 1, "sha256": None, "revoked": True,
            "revoked_at": datetime.now(UTC).isoformat(),
        })
        self.token_path.unlink(missing_ok=True)
