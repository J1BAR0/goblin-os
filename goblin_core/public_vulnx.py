"""One owner-invoked CVE context lookup with no target requests.

The CVE ID alone is disclosed to the external ProjectDiscovery provider.
Only bounded triage fields are retained; applicability to the candidate
remains an operator hypothesis rather than a confirmed finding.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import tempfile
from typing import Callable

from goblin_core.public_discovery import (
    PublicDiscoveryRunner, _execute, _read_bounded, _tool_environment,
)
from goblin_core.public_setup import url_allowed
from goblin_core.scope import canonical_endpoint

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,8}\Z")
_SEVERITIES = {"unknown", "info", "low", "medium", "high", "critical"}
_FLAGS = ("is_kev", "is_poc", "is_remote", "is_patch_available")


def _score(value: object, maximum: float) -> float | None:
    if value is None:
        return None
    if type(value) not in {int, float} or not math.isfinite(value) or not 0 <= value <= maximum:
        raise ValueError("VulnX returned an invalid score")
    return float(value)


def _parse_lookup(raw: bytes, cve_id: str) -> dict:
    payload = json.loads(raw)
    if isinstance(payload, list):
        if len(payload) != 1:
            raise ValueError("VulnX returned an unexpected record count")
        payload = payload[0]
    if not isinstance(payload, dict) or payload.get("cve_id") != cve_id:
        raise ValueError("VulnX returned a different CVE record")
    severity = payload.get("severity")
    if severity is not None and (
        not isinstance(severity, str) or severity.lower() not in _SEVERITIES
    ):
        raise ValueError("VulnX returned an invalid severity")
    flags = {}
    for name in _FLAGS:
        value = payload.get(name)
        if value is not None and type(value) is not bool:
            raise ValueError("VulnX returned an invalid triage flag")
        flags[name] = value
    return {
        "cve_id": cve_id,
        "severity": severity.lower() if severity is not None else None,
        "cvss_score": _score(payload.get("cvss_score"), 10),
        "epss_score": _score(payload.get("epss_score"), 1),
        **flags,
    }


class PublicVulnxRunner(PublicDiscoveryRunner):
    """Look up one exact CVE for a current saved candidate with owner approval."""

    def __init__(
        self, state: Path | str, *,
        resolve_binary: Callable[[str], str | None] = shutil.which,
        execute: Callable[[list[str], Path, int, dict[str, str]], None] = _execute,
    ) -> None:
        super().__init__(state, resolve_binary=resolve_binary)
        self.execute_vulnx = execute

    def run_once(self, candidate_id: str, cve_id: str) -> dict:
        if not isinstance(candidate_id, str) or not candidate_id:
            raise ValueError("Choose a saved candidate")
        if not isinstance(cve_id, str) or not _CVE.fullmatch(cve_id):
            raise ValueError("Supply one uppercase CVE ID")
        with self._run_lock(), self.setup.action_lock():
            record = self.setup.load()
            if record is None:
                raise ValueError("Save a target list before CVE context lookup")
            self.store.verify_candidate(candidate_id)
            candidate = self.store.get_candidate(candidate_id)
            target_url = candidate.get("source_url")
            if not isinstance(target_url, str):
                raise ValueError("Candidate needs a saved HTTP source URL")
            canonical_endpoint(target_url)
            if (
                candidate["source_trigger"].get("setup_fingerprint") != record["fingerprint"]
                or not url_allowed(record["configuration"], target_url)
            ):
                raise ValueError("Candidate is outside the current saved target revision")
            if candidate["candidate_state"]["state"] in {"NO_SIGNAL", "DISPROVEN"}:
                raise ValueError("Terminal candidate cannot accept CVE context")
            if (candidate.get("review_outcomes") or [{}])[-1].get("decision") == "DEAD":
                raise ValueError("Owner marked this candidate dead")
            if record["configuration"]["max_requests_per_cycle"] < 1:
                raise ValueError("CVE lookup exceeds the saved query budget")
            binary = self.resolve_binary("vulnx")
            if not binary:
                raise ValueError("VulnX must be installed on this host")
            self._reserve(record["fingerprint"])
            with tempfile.TemporaryDirectory(prefix="vulnx-", dir=self.setup.root) as scratch:
                private = Path(scratch)
                output = private / "vulnx.json"

                def task() -> dict:
                    argv = [
                        str(binary), "--json", "--silent", "--disable-update-check",
                        "--timeout", "15s", "id", cve_id,
                    ]
                    self.execute_vulnx(argv, output, 25, _tool_environment(private))
                    context = _parse_lookup(_read_bounded(output), cve_id)
                    summary = {
                        **context, "provider": "projectdiscovery",
                        "query_count": 1, "target_requests": 0,
                        "meaning": "external_cve_context_not_asset_applicability",
                    }
                    content = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    artifact_id = "vulnx-" + hashlib.sha256(content).hexdigest()[:24]
                    existing = {
                        item["artifact_id"]
                        for item in self.store.get_candidate(candidate_id)["artifact_lineage"]
                    }
                    if artifact_id not in existing:
                        self.store.attach_artifact(
                            candidate_id, artifact_id, kind="cve_context", content=content,
                        )
                    elif self.store.read_artifact(candidate_id, artifact_id) != content:
                        raise ValueError("Existing CVE context artifact does not match")
                    return {**summary, "artifact_id": artifact_id}

                return self._run_recorded(
                    "vulnx", target_url, record["fingerprint"], task,
                )
