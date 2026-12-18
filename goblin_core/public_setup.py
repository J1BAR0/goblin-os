"""Validated owner-supplied setup state for the portable Goblin edition.

This is a configuration record, not permission to execute target requests.
Every future execution adapter must independently enforce its active scope.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime
import fcntl
from ipaddress import ip_address
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Iterator
from urllib.parse import urlsplit

from goblin_core.artifacts import write_private_json
from goblin_core.scope import canonical_endpoint, canonical_target_urls

_ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{1,63}\Z")
_ALLOWED_FIELDS = {
    "schema_version", "targets", "exclusions", "authorization_reference",
    "interval_seconds", "max_requests_per_cycle", "model", "watch_content",
}


def _prefix_matches(prefix: str, url: str) -> bool:
    try:
        allowed = urlsplit(prefix)
        candidate = urlsplit(url)
        same_origin = (
            allowed.scheme == candidate.scheme
            and allowed.hostname == candidate.hostname
            and allowed.port == candidate.port
        )
    except (TypeError, ValueError):
        return False
    if not same_origin:
        return False
    path = candidate.path or "/"
    base = allowed.path or "/"
    return base == "/" or path == base or path.startswith(base.rstrip("/") + "/")


def _safe_scope_path(path: str) -> bool:
    return (
        "%" not in path and "\\" not in path and "//" not in path
        and all(segment not in {".", ".."} for segment in path.split("/"))
    )


def url_allowed(config: dict[str, Any], url: str) -> bool:
    """Exact origin and path-prefix decision; no DNS, redirect, or policy inference."""
    if not isinstance(config, dict) or not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment or any(char.isspace() for char in url)
            or not _safe_scope_path(parsed.path or "/")
        ):
            return False
        parsed.port
    except (TypeError, ValueError):
        return False
    targets = config.get("target_urls")
    exclusions = config.get("excluded_urls")
    if (
        not isinstance(targets, list) or not isinstance(exclusions, list)
        or any(not isinstance(item, str) for item in [*targets, *exclusions])
    ):
        return False
    return any(_prefix_matches(prefix, url) for prefix in targets) and not any(
        _prefix_matches(prefix, url) for prefix in exclusions
    )


def _model_config(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError("model must be an object")
    provider = value.get("provider", "external_mcp")
    if not isinstance(provider, str):
        raise ValueError("Model provider must be a string")
    if provider == "external_mcp":
        if set(value) != {"provider"}:
            raise ValueError("external_mcp model accepts only provider")
        return {"provider": provider}
    if provider not in {"ollama_native", "openai_compat"}:
        raise ValueError("Unsupported model provider")
    required = {"provider", "base_url", "model_name"}
    if provider == "openai_compat":
        required.add("api_key_env")
    if set(value) != required:
        raise ValueError("Model configuration fields do not match provider")
    base_url = value["base_url"]
    model_name = value["model_name"]
    if not isinstance(base_url, str) or not isinstance(model_name, str):
        raise ValueError("Model URL and name must be strings")
    base_url = canonical_endpoint(base_url)
    if provider == "openai_compat" and urlsplit(base_url).scheme != "https":
        raise ValueError("Hosted model endpoint must use HTTPS")
    if not 1 <= len(model_name.strip()) <= 128:
        raise ValueError("Model name must be between 1 and 128 characters")
    result = {"provider": provider, "base_url": base_url.rstrip("/"),
              "model_name": model_name.strip()}
    if provider == "openai_compat":
        env_name = value["api_key_env"]
        if not isinstance(env_name, str) or not _ENV_NAME.fullmatch(env_name):
            raise ValueError("api_key_env must name an environment variable")
        result["api_key_env"] = env_name
    return result


def validate_setup(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - _ALLOWED_FIELDS:
        raise ValueError("Setup must be an object with supported fields")
    if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise ValueError("Unsupported setup schema version")
    targets = value.get("targets")
    exclusions = value.get("exclusions", [])
    if not isinstance(targets, list) or not 1 <= len(targets) <= 64:
        raise ValueError("Provide 1 to 64 explicit authorized targets")
    if not isinstance(exclusions, list) or len(exclusions) > 64:
        raise ValueError("Provide at most 64 exclusions")
    target_urls = list(dict.fromkeys(url for target in targets for url in canonical_target_urls(target)))
    excluded_urls = list(dict.fromkeys(url for target in exclusions for url in canonical_target_urls(target)))
    if len(excluded_urls) > 64:
        raise ValueError("Expanded exclusions exceed the 64-entry limit")
    if any(not _safe_scope_path(urlsplit(url).path or "/") for url in [*target_urls, *excluded_urls]):
        raise ValueError("Scope paths cannot contain ambiguous encoding or traversal")
    watch_content = value.get("watch_content", False)
    if type(watch_content) is not bool:
        raise ValueError("watch_content must be a boolean")
    interval = value.get("interval_seconds", 3600)
    budget = value.get("max_requests_per_cycle", 64)
    if isinstance(interval, bool) or not isinstance(interval, int) or not 60 <= interval <= 86400:
        raise ValueError("interval_seconds must be an integer from 60 to 86400")
    if isinstance(budget, bool) or not isinstance(budget, int) or not 1 <= budget <= 64:
        raise ValueError("max_requests_per_cycle must be an integer from 1 to 64")
    if not target_urls or len(target_urls) > 64:
        raise ValueError("Expanded targets exceed the 64-target watch limit")
    for excluded in excluded_urls:
        if not any(_prefix_matches(target, excluded) for target in target_urls):
            raise ValueError("Exclusion must be inside an authorized target")
    reference = value.get("authorization_reference")
    if "authorization_reference" in value and (
        not isinstance(reference, str) or not 1 <= len(reference.strip()) <= 500
    ):
        raise ValueError("Optional authorization note must be 1 to 500 characters")
    return {
        **({"watch_content": True} if watch_content else {}),
        **({"authorization_reference": reference.strip()} if reference is not None else {}),
        "schema_version": 1, "source_targets": targets, "source_exclusions": exclusions,
        "target_urls": target_urls, "excluded_urls": excluded_urls,
        "interval_seconds": interval, "max_requests_per_cycle": budget,
        "model": _model_config(value.get("model", {"provider": "external_mcp"})),
    }


def _external_transport_allowlist(origin: str | None, *, label: str = "MCP") -> tuple[list[str], list[str]]:
    """Allow one exact HTTPS authority behind a loopback TLS reverse proxy."""
    if origin is None:
        return [], []
    if not isinstance(origin, str) or not origin or origin != origin.strip() or not origin.isascii():
        raise ValueError(f"External {label} origin must be one HTTPS origin")
    try:
        parsed = urlsplit(origin)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"External {label} origin is invalid") from exc
    if (
        parsed.scheme != "https" or not host or parsed.username is not None
        or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
    ):
        raise ValueError(f"External {label} origin must be HTTPS with no path, query, or credentials")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"External {label} origin port is invalid")
    try:
        address = ip_address(host)
    except ValueError:
        labels = host.lower().split(".")
        if (
            len(host) > 253 or not labels or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels
            )
        ):
            raise ValueError(f"External {label} origin hostname is invalid")
        authority_host = host.lower()
    else:
        if address.is_multicast or address.is_unspecified:
            raise ValueError(f"External {label} origin IP must be unicast")
        authority_host = f"[{address}]" if address.version == 6 else str(address)
    if port is None or port == 443:
        return (
            [authority_host, f"{authority_host}:443"],
            [f"https://{authority_host}", f"https://{authority_host}:443"],
        )
    authority = f"{authority_host}:{port}"
    return [authority], [f"https://{authority}"]


class PublicSetupStore:
    """Persist reviewed setup revisions with owner-only permissions."""

    def __init__(self, root: Path | str) -> None:
        path = Path(root).expanduser()
        if path.is_symlink():
            raise ValueError("Setup root cannot be a symlink")
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.chmod(0o700)
        self.root = path.resolve()
        self.current = self.root / "setup.json"
        self.revisions = self.root / "setup-revisions"
        self.lock_path = self.root / "setup-action.lock"
        if any(item.is_symlink() for item in (self.current, self.revisions, self.lock_path)):
            raise ValueError("Setup paths cannot be symlinks")
        if self.current.exists():
            if not self.current.is_file():
                raise ValueError("Setup record must be a regular file")
            self.current.chmod(0o600)
        if self.revisions.exists():
            if not self.revisions.is_dir():
                raise ValueError("Setup revisions must be a directory")
            self.revisions.chmod(0o700)

    @contextmanager
    def _scope_lock(self, *, shared: bool) -> Iterator[None]:
        if self.lock_path.is_symlink():
            raise ValueError("Setup action lock cannot be a symlink")
        descriptor = os.open(
            self.lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600,
        )
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    @contextmanager
    def action_lock(self) -> Iterator[None]:
        """Hold one scope revision stable during a bounded target request."""
        with self._scope_lock(shared=True):
            yield

    def save(self, config: Any, *, confirmed_authorized: bool) -> dict[str, Any]:
        if confirmed_authorized is not True:
            raise ValueError("Explicit authorized-scope confirmation is required")
        normalized = validate_setup(config)
        fingerprint = hashlib.sha256(json.dumps(
            normalized, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")).hexdigest()
        record = {
            "schema_version": 1, "configured_at": datetime.now(UTC).isoformat(),
            "confirmed_authorized_scope": True,
            "fingerprint": fingerprint, "configuration": normalized,
        }
        with self._scope_lock(shared=False):
            if self.current.is_symlink() or self.revisions.is_symlink():
                raise ValueError("Setup paths cannot be symlinks")
            self.revisions.mkdir(exist_ok=True, mode=0o700)
            self.revisions.chmod(0o700)
            revision = self.revisions / f"{fingerprint}.json"
            if revision.is_symlink():
                raise ValueError("Setup revision cannot be a symlink")
            if revision.exists():
                if not revision.is_file():
                    raise ValueError("Setup revision must be a regular file")
                previous = json.loads(revision.read_text(encoding="utf-8"))
                if not isinstance(previous, dict) or previous.get("configuration") != normalized:
                    raise ValueError("Existing setup revision does not match its fingerprint")
                revision.chmod(0o600)
            else:
                write_private_json(revision, record)
            write_private_json(self.current, record)
        return record

    def load(self) -> dict[str, Any] | None:
        if self.current.is_symlink():
            raise ValueError("Setup path cannot be a symlink")
        try:
            record = json.loads(self.current.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        if not isinstance(record, dict) or record.get("confirmed_authorized_scope") is not True:
            raise ValueError("Setup record is invalid")
        config = record.get("configuration")
        if not isinstance(config, dict):
            raise ValueError("Setup configuration is missing")
        source = {
            "schema_version": config.get("schema_version"),
            "targets": config.get("source_targets"),
            "exclusions": config.get("source_exclusions"),
            "interval_seconds": config.get("interval_seconds"),
            "max_requests_per_cycle": config.get("max_requests_per_cycle"),
            "watch_content": config.get("watch_content", False),
            "model": config.get("model"),
        }
        if "authorization_reference" in config:
            source["authorization_reference"] = config["authorization_reference"]
        normalized = validate_setup(source)
        if normalized != config:
            raise ValueError("Setup canonical configuration mismatch")
        fingerprint = hashlib.sha256(json.dumps(
            normalized, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")).hexdigest()
        if record.get("fingerprint") != fingerprint:
            raise ValueError("Setup fingerprint mismatch")
        revision = self.revisions / f"{fingerprint}.json"
        if self.revisions.is_symlink() or revision.is_symlink():
            raise ValueError("Setup revision cannot be a symlink")
        try:
            saved = json.loads(revision.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ValueError("Setup revision is missing") from exc
        if not isinstance(saved, dict) or saved.get("configuration") != normalized:
            raise ValueError("Setup revision does not match current configuration")
        return record

    def is_configured(self) -> bool:
        try:
            return self.load() is not None
        except (OSError, ValueError):
            return False
