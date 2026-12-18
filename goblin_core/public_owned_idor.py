"""Four read-only, owned-account checks for one object access hypothesis."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_discovery import PublicDiscoveryRunner
from goblin_core.public_probe import _pinned_address
from goblin_core.public_setup import url_allowed
from goblin_core.scope import canonical_endpoint

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_.-]{16,4096}\Z")
_MAX_BODY = 64 * 1024


def _owned_token(path: Path | str) -> str:
    source = Path(path).expanduser()
    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or not 1 <= info.st_size <= 4097):
            raise ValueError("Owned token must be an owner-only regular file")
        raw = os.read(descriptor, 4098)
    finally:
        os.close(descriptor)
    try:
        value = raw.decode("ascii").strip()
    except UnicodeError as exc:
        raise ValueError("Owned token must be ASCII") from exc
    if not _TOKEN.fullmatch(value):
        raise ValueError("Owned bearer token has an invalid shape")
    return value


def _fetch(
    url: str, host: str, port: int, address: str, token: str | None,
) -> dict[str, Any]:
    parsed = urlsplit(url)
    if parsed.scheme == "https":
        connection = http.client.HTTPSConnection(
            host, port, timeout=6, context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=6)

    def connect_pinned(original, timeout, source_address):
        if original != (host, port):
            raise ValueError("Owned account request authority changed")
        return socket.create_connection((address, port), timeout, source_address)

    connection._create_connection = connect_pinned
    try:
        headers = {
            "User-Agent": "Goblin-Owned-Object-Validation/1",
            "Accept-Encoding": "identity",
        }
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        connection.request("GET", parsed.path or "/", headers=headers)
        response = connection.getresponse()
        try:
            if (response.getheader("Content-Encoding") or "identity").lower() != "identity":
                raise ValueError("Compressed object response is not accepted")
            length = response.getheader("Content-Length")
            if length is not None and (not length.isdecimal() or int(length) > _MAX_BODY):
                raise ValueError("Object response exceeds size limit")
            body = response.read(_MAX_BODY + 1)
            if len(body) > _MAX_BODY or (length is not None and len(body) != int(length)):
                raise ValueError("Object response is incomplete or too large")
            try:
                payload = json.loads(body)
            except (UnicodeError, json.JSONDecodeError):
                payload = None
            data = payload.get("data") if isinstance(payload, dict) else None
            resource_id = data.get("id") if isinstance(data, dict) else None
            owner_id = data.get("UserId") if isinstance(data, dict) else None
            return {
                "status": response.status,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "resource_id": resource_id if type(resource_id) is int else None,
                "owner_id": owner_id if type(owner_id) is int else None,
            }
        finally:
            response.close()
    finally:
        connection.close()


class PublicOwnedIdorRunner(PublicDiscoveryRunner):
    """Compare anonymous, own, and cross-account reads of two owned objects."""

    def __init__(
        self, state: Path | str, *,
        fetch: Callable[[str, str, int, str, str | None], dict[str, Any]] = _fetch,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(state, clock=clock)
        self.fetch = fetch

    def run_once(
        self, candidate_id: str, *, owned_url: str,
        account_a_token_file: Path | str, account_b_token_file: Path | str,
        confirmed_owned_accounts: bool,
    ) -> dict[str, Any]:
        if confirmed_owned_accounts is not True:
            raise ValueError("Confirm that both account tokens belong to the operator")
        canonical_endpoint(owned_url)
        with self._run_lock(), self.setup.action_lock():
            context = PublicBurpHandoff(self.setup.root)
            setup, candidate, source, _ = context._context(
                candidate_id, result_artifact_id="owned-idor-validation",
            )
            if any(item["artifact_id"] == "owned-idor-validation"
                   for item in candidate["artifact_lineage"]):
                raise ValueError("Owned object validation is already recorded")
            config = setup["configuration"]
            if config["max_requests_per_cycle"] < 4:
                raise ValueError("Owned object validation needs a four-request budget")
            a = urlsplit(owned_url)
            b = urlsplit(source)
            a_id = a.path.rsplit("/", 1)[-1]
            b_id = b.path.rsplit("/", 1)[-1]
            if (
                not url_allowed(config, owned_url)
                or (a.scheme, a.hostname, a.port) != (b.scheme, b.hostname, b.port)
                or a.path.rsplit("/", 1)[0] != b.path.rsplit("/", 1)[0]
                or not a_id.isdecimal() or not b_id.isdecimal()
                or not 1 <= int(a_id) <= 100000000
                or not 1 <= int(b_id) <= 100000000
                or a_id == b_id
            ):
                raise ValueError("Choose two distinct numeric object URLs in saved scope")
            token_a = _owned_token(account_a_token_file)
            token_b = _owned_token(account_b_token_file)
            if token_a == token_b:
                raise ValueError("Owned accounts need distinct bearer tokens")
            host = b.hostname or ""
            port = b.port or (443 if b.scheme == "https" else 80)
            address = _pinned_address(host, port)

            def task() -> dict[str, Any]:
                rows = []
                for role, url, token in (
                    ("anonymous_other", source, None),
                    ("account_a_own", owned_url, token_a),
                    ("account_b_own", source, token_b),
                    ("account_a_other", source, token_a),
                ):
                    observed = self.fetch(url, host, port, address, token)
                    if (
                        not isinstance(observed, dict)
                        or type(observed.get("status")) is not int
                        or not 100 <= observed["status"] <= 599
                        or not isinstance(observed.get("body_sha256"), str)
                        or not _DIGEST.fullmatch(observed["body_sha256"])
                        or (observed.get("resource_id") is not None
                            and type(observed["resource_id"]) is not int)
                        or (observed.get("owner_id") is not None
                            and type(observed["owner_id"]) is not int)
                    ):
                        raise ValueError("Owned object capture returned invalid evidence")
                    rows.append({"role": role, **observed})
                anon, own_a, own_b, other_a = rows
                signal = (
                    anon["status"] in {401, 403}
                    and own_a["status"] == own_b["status"] == other_a["status"] == 200
                    and own_a["resource_id"] == int(a_id)
                    and own_b["resource_id"] == other_a["resource_id"] == int(b_id)
                    and own_a["owner_id"] is not None
                    and own_b["owner_id"] is not None
                    and own_a["owner_id"] != own_b["owner_id"]
                    and other_a["owner_id"] == own_b["owner_id"]
                    and own_a["body_sha256"] != own_b["body_sha256"]
                    and other_a["body_sha256"] == own_b["body_sha256"]
                )
                summary = {
                    "candidate_id": candidate_id, "source_url": source,
                    "owned_url": owned_url, "setup_fingerprint": setup["fingerprint"],
                    "request_count": 4, "request_cap": 4, "blocked_requests": 0,
                    "observations": rows,
                    "observation": "cross_account_read_signal" if signal else "inconclusive",
                    "meaning": "owned_account_read_differential_requires_owner_review",
                }
                content = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode()
                self.store.attach_artifact(
                    candidate_id, "owned-idor-validation",
                    kind="automated_proof_observation", content=content,
                    source_refs=("baseline-control", "browser-context"),
                )
                self.store.record_validation_round(
                    candidate_id, state="CONTINUE" if signal else "INCONCLUSIVE",
                    artifact_ids=("owned-idor-validation",),
                    next_action="Review the owned-account object reads and classify this candidate.",
                )
                summary["evidence_sha256"] = hashlib.sha256(content).hexdigest()
                return summary

            return self._run_recorded(
                "owned_idor_validation", source, setup["fingerprint"], task,
            )
