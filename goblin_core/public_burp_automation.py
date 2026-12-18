"""Automated, narrowed Burp Proxy replay through the scoped GET gateway."""

from __future__ import annotations

import hashlib
import json
import threading
from urllib.parse import urlsplit

import httpx

from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_discovery import PublicDiscoveryRunner
from goblin_core.public_proof_gateway import ScopedProofGateway


def _proxy_url(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Supply a local Burp Proxy URL")
    parsed = urlsplit(value)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
            or not parsed.port or parsed.username or parsed.password
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("Burp Proxy must be one loopback HTTP listener")
    return value


class PublicAutomatedBurpRunner(PublicDiscoveryRunner):
    """Replay the candidate and its invalid child through local Burp Proxy."""

    def run_once(self, candidate_id: str, *, proxy: str) -> dict:
        proxy = _proxy_url(proxy)
        with self._run_lock(), self.setup.action_lock():
            context = PublicBurpHandoff(self.setup.root)
            setup, candidate, source, control = context._context(
                candidate_id, result_artifact_id="burp-automated",
            )
            if any(item["artifact_id"] == "burp-automated"
                   for item in candidate["artifact_lineage"]):
                raise ValueError("Automated Burp proof is already recorded")
            gateway = ScopedProofGateway(
                setup["configuration"], source, parameter=None,
                request_cap=2, control=control,
            )
            server = gateway.serve_tcp()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def task() -> dict:
                with httpx.Client(
                    proxy=proxy, trust_env=False, follow_redirects=False,
                    timeout=6,
                ) as client:
                    for url in (source, control):
                        parsed = urlsplit(url)
                        local_url = (
                            f"http://127.0.0.1:{server.server_address[1]}"
                            + (parsed.path or "/")
                        )
                        response = client.get(
                            local_url, headers={
                                "X-Goblin-Target-URL": url,
                                "Accept-Encoding": "identity",
                            },
                        )
                        if response.headers.get("X-Goblin-Gateway") != "scoped-v1":
                            raise ValueError("Burp did not return the scoped gateway response")
                if len(gateway.requests) != 2 or gateway.blocked:
                    raise ValueError("Burp replay did not complete two scoped requests")
                first, second = gateway.requests
                if any(item["status"] is None for item in gateway.requests):
                    raise ValueError("Burp replay could not observe both responses")
                different = (
                    first["status"] != second["status"]
                    or first["body_sha256"] != second["body_sha256"]
                )
                summary = {
                    "candidate_id": candidate_id, "tool": "burp",
                    "source_url": source, "control_url": control,
                    "setup_fingerprint": setup["fingerprint"],
                    "request_count": 2, "request_cap": 2,
                    "requests": gateway.requests,
                    "observation": "differential" if different else "inconclusive",
                    "meaning": "burp_proxy_replay_requires_owner_review",
                }
                content = json.dumps(
                    summary, sort_keys=True, separators=(",", ":"),
                ).encode("utf-8")
                self.store.attach_artifact(
                    candidate_id, "burp-automated",
                    kind="automated_burp_observation", content=content,
                    source_refs=("baseline-control", "browser-context"),
                )
                self.store.record_validation_round(
                    candidate_id,
                    state="CONTINUE" if different else "INCONCLUSIVE",
                    artifact_ids=("burp-automated",),
                    next_action="Review Burp response differential and classify the candidate.",
                )
                summary["evidence_sha256"] = hashlib.sha256(content).hexdigest()
                return summary

            try:
                return self._run_recorded(
                    "burp", source, setup["fingerprint"], task,
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
