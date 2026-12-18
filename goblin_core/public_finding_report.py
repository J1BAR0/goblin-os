"""Evidence-backed, owner-reviewed Markdown finding report for public candidates."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlencode

from goblin_core.candidate_store import CandidateStore
from goblin_core.public_experiments import PublicExperimentStore
from goblin_core.public_setup import PublicSetupStore
from goblin_core.scope import canonical_endpoint

_PROOF_KINDS = {
    "automated_burp_observation", "automated_proof_observation",
    "automated_oob_observation", "burp_observations", "proof_observations",
}
_TICK = chr(96)
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _line(value: Any, limit: int = 500) -> str:
    """Keep stored operator and tool strings on one safe Markdown line."""
    return (
        " ".join(str("" if value is None else value).split())[:limit]
        .replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
        .replace(_TICK, "'")
    )


def _status(value: Any) -> str:
    return str(value) if type(value) is int and 100 <= value <= 599 else "unobserved"


class PublicFindingReport:
    """Render only evidence present when the owner marked a candidate valid."""

    def __init__(self, state: Path | str) -> None:
        self.setup = PublicSetupStore(state)
        self.candidates = CandidateStore(self.setup.root / "candidates")
        self.experiments = PublicExperimentStore(self.setup.root)

    def _artifact_json(
        self, candidate_id: str, metadata: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        if metadata is None:
            return None
        try:
            value = json.loads(self.candidates.read_artifact(
                candidate_id, metadata["artifact_id"],
            ))
        except (KeyError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("Report evidence is missing or invalid") from exc
        if not isinstance(value, dict):
            raise ValueError("Report evidence must be an object")
        return value

    def render(self, candidate_id: str) -> str:
        self.candidates.verify_candidate(candidate_id)
        candidate = self.candidates.get_candidate(candidate_id)
        reviews = candidate.get("review_outcomes") or []
        if not reviews or reviews[-1].get("decision") != "VALID":
            raise ValueError("A current owner VALID review is required for a finding report")
        review = reviews[-1]
        source = candidate.get("source_url")
        if not isinstance(source, str):
            raise ValueError("Finding needs a saved source URL")
        canonical_endpoint(source)
        basis = set(review.get("basis_artifact_ids") or [])
        artifacts = [
            item for item in candidate.get("artifact_lineage") or []
            if item["artifact_id"] in basis
        ]
        if not artifacts or len(artifacts) != len(basis):
            raise ValueError("Owner review basis is missing saved artifacts")
        if not any(item["kind"] in _PROOF_KINDS for item in artifacts):
            raise ValueError("A saved proof observation is required for a finding report")
        by_id = {item["artifact_id"]: item for item in artifacts}
        baseline = self._artifact_json(candidate_id, by_id.get("baseline-control"))
        browser = self._artifact_json(candidate_id, by_id.get("browser-context"))
        burp = self._artifact_json(candidate_id, by_id.get("burp-automated"))
        query = self._artifact_json(candidate_id, by_id.get("query-validation"))
        dom = self._artifact_json(candidate_id, by_id.get("dom-xss-validation"))
        idor = self._artifact_json(candidate_id, by_id.get("owned-idor-validation"))
        content = self._artifact_json(candidate_id, by_id.get("owner-content-review"))
        if content is not None and (
            content.get("source_url") != source or content.get("status") != 200
            or content.get("authenticated") is not False
        ):
            raise ValueError("Owner content review does not match this candidate")
        if baseline is not None and (
            baseline.get("candidate_id") != candidate_id
            or (baseline.get("baseline") or {}).get("url") != source
        ):
            raise ValueError("Baseline report evidence does not match this candidate")
        if browser is not None and (
            browser.get("candidate_id") != candidate_id
            or browser.get("source_url") != source
        ):
            raise ValueError("Browser report evidence does not match this candidate")
        if burp is not None and (
            burp.get("candidate_id") != candidate_id
            or burp.get("source_url") != source
        ):
            raise ValueError("Burp report evidence does not match this candidate")
        query_observations = (query or {}).get("observations")
        if query is not None and (
            query.get("candidate_id") != candidate_id
            or query.get("source_url") != source
            or query.get("observation") != "sql_filter_bypass_signal"
            or query.get("request_count") != 3
            or query.get("blocked_requests") != 0
            or not isinstance(query.get("parameter"), str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", query["parameter"])
            or not isinstance(query_observations, list)
            or len(query_observations) != 3
            or [item.get("role") for item in query_observations
                if isinstance(item, dict)] != ["control", "syntax", "closure"]
            or any(
                not isinstance(item, dict)
                or not isinstance(item.get("value"), str)
                or not 1 <= len(item["value"]) <= 40
                or not isinstance(item.get("body_sha256"), str)
                or not _DIGEST.fullmatch(item["body_sha256"])
                for item in query_observations
            )
        ):
            raise ValueError("Query proof does not match this candidate")
        if query is not None:
            normal, malformed, closed = query_observations
            if (
                normal.get("status") != 200
                or type(normal.get("result_count")) is not int
                or not 0 <= normal["result_count"] <= 10000
                or type(malformed.get("status")) is not int
                or not 500 <= malformed["status"] <= 599
                or malformed.get("sql_error_marker") not in {
                    "SQLITE_ERROR", "SQL syntax", "syntax error",
                }
                or closed.get("status") != 200
                or type(closed.get("result_count")) is not int
                or not normal["result_count"] < closed["result_count"] <= 10000
            ):
                raise ValueError("Query proof lacks a validated SQL differential")

        if dom is not None:
            route = dom.get("client_route")
            parameter = dom.get("parameter")
            marker = dom.get("dialog_marker")
            if (
                dom.get("candidate_id") != candidate_id
                or dom.get("source_url") != source
                or not isinstance(route, str)
                or not re.fullmatch(r"/[A-Za-z0-9/_-]{1,80}", route)
                or "//" in route
                or not isinstance(parameter, str)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", parameter)
                or not isinstance(marker, str)
                or not re.fullmatch(r"goblin_dom_[0-9a-f]{16}", marker)
                or dom.get("observation") != "dom_xss_dialog_signal"
                or dom.get("marker_seen") is not True
                or dom.get("initial_status") != 200
                or dom.get("redirects_blocked") != 0
                or type(dom.get("request_count")) is not int
                or not 1 <= dom["request_count"] <= 48
                or type(dom.get("request_cap")) is not int
                or not dom["request_count"] <= dom["request_cap"] <= 48
                or type(dom.get("blocked_requests")) is not int
                or dom["blocked_requests"] < 0
                or type(dom.get("failed_requests")) is not int
                or not 0 <= dom["failed_requests"] <= dom["request_count"]
                or type(dom.get("total_response_bytes")) is not int
                or not 0 <= dom["total_response_bytes"] <= 8 * 1024 * 1024
                or not isinstance(dom.get("initial_body_sha256"), str)
                or not _DIGEST.fullmatch(dom["initial_body_sha256"])
            ):
                raise ValueError("DOM XSS proof does not match this candidate")
            payload = '<iframe src="javascript:alert(' + repr(marker) + ')">'
            expected_probe = source + "#" + route + "?" + urlencode({parameter: payload})
            if (
                dom.get("probe_url") != expected_probe
                or dom.get("payload_sha256") != hashlib.sha256(payload.encode()).hexdigest()
            ):
                raise ValueError("DOM XSS probe is not the bounded canary")
        if idor is not None:
            owned_url = idor.get("owned_url")
            rows = idor.get("observations")
            if (
                idor.get("candidate_id") != candidate_id
                or idor.get("source_url") != source
                or not isinstance(owned_url, str)
                or not isinstance(rows, list) or len(rows) != 4
                or [row.get("role") for row in rows if isinstance(row, dict)] != [
                    "anonymous_other", "account_a_own",
                    "account_b_own", "account_a_other",
                ]
                or any(
                    not isinstance(row, dict)
                    or type(row.get("status")) is not int
                    or not 100 <= row["status"] <= 599
                    or not isinstance(row.get("body_sha256"), str)
                    or not _DIGEST.fullmatch(row["body_sha256"])
                    or (row.get("resource_id") is not None
                        and type(row["resource_id"]) is not int)
                    or (row.get("owner_id") is not None
                        and type(row["owner_id"]) is not int)
                    for row in rows
                )
                or idor.get("observation") != "cross_account_read_signal"
                or idor.get("request_count") != 4
                or idor.get("request_cap") != 4
                or idor.get("blocked_requests") != 0
            ):
                raise ValueError("Owned IDOR proof does not match this candidate")
            try:
                canonical_endpoint(owned_url)
                from urllib.parse import urlsplit

                own, other = urlsplit(owned_url), urlsplit(source)
                own_id = int(own.path.rsplit("/", 1)[-1])
                other_id = int(other.path.rsplit("/", 1)[-1])
            except (ValueError, TypeError) as exc:
                raise ValueError("Owned IDOR object URLs are invalid") from exc
            if (
                (own.scheme, own.netloc) != (other.scheme, other.netloc)
                or own.path.rsplit("/", 1)[0] != other.path.rsplit("/", 1)[0]
                or own_id == other_id
            ):
                raise ValueError("Owned IDOR object URLs are mismatched")
            anon, own_a, own_b, other_a = rows
            if (
                anon["status"] not in {401, 403}
                or [own_a["status"], own_b["status"], other_a["status"]] != [200, 200, 200]
                or own_a["resource_id"] != own_id
                or own_b["resource_id"] != other_id
                or other_a["resource_id"] != other_id
                or own_a["owner_id"] is None or own_b["owner_id"] is None
                or own_a["owner_id"] == own_b["owner_id"]
                or other_a["owner_id"] != own_b["owner_id"]
                or own_a["body_sha256"] == own_b["body_sha256"]
                or other_a["body_sha256"] != own_b["body_sha256"]
            ):
                raise ValueError("Owned IDOR proof lacks a cross-account differential")
        if sum(item is not None for item in (query, dom, idor)) > 1:
            raise ValueError("Render separate finding reports for distinct proof classes")

        chain: list[str] = []
        trigger = candidate.get("source_trigger") or {}
        discovery_id = trigger.get("run_id")
        if isinstance(discovery_id, str):
            try:
                discovery = self.candidates.get_tool_run(discovery_id)
            except KeyError:
                discovery = None
            if discovery is not None and discovery["status"] == "COMPLETED":
                summary = discovery.get("summary") or {}
                matches = summary.get("matches") or []
                observed = next(
                    (item for item in matches if isinstance(item, dict)
                     and item.get("url") == source), None,
                )
                if observed is not None:
                    count = summary.get("routes_checked")
                    chain.append(
                        f"Discovery: {_line(discovery['tool'])} observed the exact route "
                        f"with HTTP {_status(observed.get('status'))}; "
                        f"{count if type(count) is int else 'unrecorded'} request(s). "
                        f"Run {_TICK}{_line(discovery_id)}{_TICK}."
                    )
        recorded = [
            item for item in self.experiments.list(candidate_id=candidate_id, limit=100)
            if item["status"] == "RECORDED" and item.get("result_artifact_id") in basis
            and item.get("result_run_id")
        ]
        for item in sorted(recorded, key=lambda row: row["created_unix"]):
            run = self.candidates.get_tool_run(item["result_run_id"])
            if run["status"] != "COMPLETED" or run["tool"] != item["plan"]["experiment"]["agent"]:
                raise ValueError("A model-guided report step lacks a matching completed run")
            plan = item["plan"]["experiment"]
            count = (run.get("summary") or {}).get("request_count")
            chain.append(
                f"Model-proposed {_line(plan['agent'])}: {_line(plan['hypothesis'], 300)} "
                f"Owner approved the exact plan, then Goblin recorded "
                f"{count if type(count) is int else 'unrecorded'} request(s). "
                f"Experiment {_TICK}{_line(item['experiment_id'])}{_TICK}; "
                f"run {_TICK}{_line(run['run_id'])}{_TICK}."
            )
            if plan["agent"] in {"dalfox", "xssfinder", "ghauri", "interactsh"}:
                summary = run.get("summary") or {}
                chain.append(
                    f"{_line(plan['agent'])} scanner outcome: "
                    f"{_line(summary.get('observation'))}; "
                    f"blocked requests {_line(summary.get('blocked_requests'))}. "
                    "An inconclusive scan is not finding proof."
                )
            if plan["agent"] == "nuclei":
                summary = run.get("summary") or {}
                matched = summary.get("template_ids") or []
                if not isinstance(matched, list) or not all(
                    isinstance(value, str) for value in matched
                ):
                    raise ValueError("Nuclei template evidence is invalid")
                chain.append(
                    f"Nuclei passive response evidence: HTTP {_status(summary.get('http_status'))}; "
                    f"reviewed template matches {_TICK}{_line(', '.join(matched) or 'none')}{_TICK}; "
                    f"body SHA-256 {_TICK}{_line(summary.get('body_sha256'))}{_TICK}. "
                    "A template match is a review signal, confirmed separately by the owner."
                )
        if baseline is not None:
            first = baseline.get("baseline") or {}
            control = baseline.get("control") or {}
            chain.append(
                f"Baseline/control evidence: candidate HTTP {_status(first.get('http_status'))}; "
                f"invalid child HTTP {_status(control.get('http_status'))}; "
                f"candidate body SHA-256 {_TICK}{_line(first.get('content_fingerprint') or 'unobserved')}{_TICK}."
            )
        if browser is not None:
            requests = browser.get("requests") or []
            first = requests[0] if requests and isinstance(requests[0], dict) else {}
            chain.append(
                f"Browser evidence: HTTP {_status(first.get('status'))}; "
                f"authenticated={str(browser.get('authenticated')).lower()}; "
                f"body SHA-256 {_TICK}{_line(first.get('body_sha256'))}{_TICK}."
            )
        if burp is not None:
            requests = burp.get("requests") or []
            first = requests[0] if len(requests) > 0 and isinstance(requests[0], dict) else {}
            second = requests[1] if len(requests) > 1 and isinstance(requests[1], dict) else {}
            chain.append(
                f"Burp Proxy replay: candidate HTTP {_status(first.get('status'))}; "
                f"invalid child HTTP {_status(second.get('status'))}; "
                f"observation {_line(burp.get('observation'))}; "
                f"candidate body SHA-256 {_TICK}{_line(first.get('body_sha256'))}{_TICK}."
            )
        if query is not None:
            normal, malformed, closed = query_observations
            chain.append(
                f"Native query validation: ordinary value HTTP 200 with "
                f"{normal['result_count']} result(s); malformed syntax HTTP "
                f"{malformed['status']} with {_line(malformed['sql_error_marker'])}; "
                f"comment closure HTTP 200 with {closed['result_count']} result(s). "
                "Three exact GETs, no gateway blocks. "
                f"Artifact {_TICK}query-validation{_TICK}."
            )
        if dom is not None:
            chain.append(
                f"Browser DOM validation: {_line(dom['request_count'])} exact-scope GET(s), "
                f"{_line(dom['blocked_requests'])} blocked request(s), "
                f"{_line(dom['failed_requests'])} failed request(s); "
                f"the unpredictable alert canary {_TICK}{_line(dom['dialog_marker'])}{_TICK} "
                "executed in the page. No callback or exfiltration was used. "
                f"Artifact {_TICK}dom-xss-validation{_TICK}."
            )
        if idor is not None:
            anon, own_a, own_b, other_a = rows
            chain.append(
                f"Owned-account object validation: anonymous HTTP {anon['status']}; "
                f"account A own HTTP {own_a['status']}; account B own HTTP "
                f"{own_b['status']}; account A reading B HTTP {other_a['status']}. "
                "The cross-account body digest exactly matched B's own response, "
                f"while the saved owner IDs {_TICK}{own_a['owner_id']}{_TICK} and "
                f"{_TICK}{own_b['owner_id']}{_TICK} differed. Four read-only GETs. "
                f"Artifact {_TICK}owned-idor-validation{_TICK}."
            )
        marker = _line(content.get("observed_marker"), 300) if content else ""
        if marker:
            chain.append(
                f"Owner content review: unauthenticated HTTP 200 body contained "
                f"{_TICK}{marker}{_TICK}; body SHA-256 "
                f"{_TICK}{_line(content.get('body_sha256'))}{_TICK}."
            )
        if not chain:
            raise ValueError("No completed attack-chain evidence is available")
        control_url = (
            (burp or {}).get("control_url")
            or ((baseline or {}).get("control") or {}).get("url")
        )
        reproduction = [
            f"Send a read-only {_TICK}GET {_line(source)}{_TICK} request"
            + (" without an authenticated session." if browser and browser.get("authenticated") is False else "."),
            "Compare the returned status and body digest to the saved evidence table below.",
        ]
        if isinstance(control_url, str):
            reproduction.append(
                f"Send one read-only {_TICK}GET {_line(control_url)}{_TICK} control request "
                "and compare its status with the candidate route."
            )
        if marker:
            reproduction.append(f"Confirm that the response body contains {_TICK}{marker}{_TICK}.")
        if query is not None:
            reproduction = []
            for item in query_observations:
                variant = source + "?" + urlencode({query["parameter"]: item["value"]})
                count = item.get("result_count")
                observation = (
                    f"HTTP {item['status']}"
                    + (f", {count} JSON result(s)" if type(count) is int else "")
                    + (
                        f", {_line(item['sql_error_marker'])}"
                        if item.get("sql_error_marker") else ""
                    )
                )
                reproduction.append(
                    f"Send unauthenticated read-only {_TICK}GET {_line(variant)}{_TICK}; "
                    f"observe {observation}; body SHA-256 "
                    f"{_TICK}{item['body_sha256']}{_TICK}."
                )
        if dom is not None:
            reproduction = [
                f"Open {_TICK}{_line(dom['probe_url'], 1200)}{_TICK} in a browser "
                "without an authenticated session.",
                f"Observe one alert containing only the unpredictable canary "
                f"{_TICK}{_line(dom['dialog_marker'])}{_TICK}. "
                f"The initial document was HTTP 200 with SHA-256 "
                f"{_TICK}{dom['initial_body_sha256']}{_TICK}.",
            ]
        if idor is not None:
            anon, own_a, own_b, other_a = rows
            reproduction = [
                f"Without a session, send {_TICK}GET {_line(source)}{_TICK}; "
                f"observe HTTP {anon['status']}.",
                f"With account A, send {_TICK}GET {_line(owned_url)}{_TICK}; "
                f"observe HTTP 200 and digest {_TICK}{own_a['body_sha256']}{_TICK}.",
                f"With account B, send {_TICK}GET {_line(source)}{_TICK}; "
                f"observe HTTP 200 and digest {_TICK}{own_b['body_sha256']}{_TICK}.",
                f"With account A, send {_TICK}GET {_line(source)}{_TICK}; "
                f"observe HTTP 200 and the same digest "
                f"{_TICK}{other_a['body_sha256']}{_TICK}. "
                "Use only accounts and objects that you own.",
            ]
        impact = (
            "An unauthenticated attacker can place JavaScript in the client-side "
            "search route so a visitor's browser executes it in this application's "
            "origin. No data exfiltration, credential access, or account action was tested."
            if dom is not None else
            "An authenticated account can read another owned account's object by "
            "selecting its numeric ID. The fixture demonstrated cross-account read "
            "only; no write, payment, or external user data was tested."
            if idor is not None else
            "An unauthenticated reader can alter the product search with SQL syntax and "
            "retrieve additional rows through the same endpoint. This proves a read-only "
            "filter bypass on this fixture; credential access or account takeover was "
            "not tested."
            if query is not None else
            "An unauthenticated reader can retrieve a document that explicitly labels "
            "its contents confidential. The real-world impact depends on the data and "
            "deployment context."
            if marker else
            "The owner classified the observed behavior as valid. Confirm the affected "
            "data, privileges, and business impact before external submission."
        )
        if query is not None:
            remediation = (
                "Use parameterized SQL queries for the search term, reject malformed "
                "query syntax, and enforce authorization on rows that should not be "
                "public. Retest the same three bounded GETs and confirm that the "
                "malformed and comment-closure values cannot expand the result set."
            )
        elif idor is not None:
            remediation = (
                "Authorize every object read on the server against the authenticated "
                "account, independent of any client-side object ID. Retest all four "
                "owned-account and anonymous GETs and require the cross-account read "
                "to be denied."
            )
        elif dom is not None:
            remediation = (
                "Render the search value as text or apply context-appropriate HTML "
                "sanitization before inserting it into the DOM. Remove unsafe trust "
                "bypasses, enforce a restrictive Content Security Policy, and retest "
                "the same bounded browser canary."
            )
        elif marker:
            remediation = (
                "Remove the sensitive document from the public web root or enforce "
                "server-side authorization on the route. Review caches and logs for "
                "prior access, then repeat the unauthenticated GET and control comparison."
            )
        else:
            remediation = (
                "Address the confirmed root cause in the affected route and rerun the "
                "same bounded request and control comparison. Add a regression check "
                "for the owner-reviewed behavior."
            )
        evidence_rows = [
            f"| {_TICK}{_line(item['artifact_id'])}{_TICK} | {_line(item['kind'])} | "
            f"{_TICK}{_line(item['sha256'])}{_TICK} |"
            for item in artifacts
        ]
        numbered_chain = [f"{index}. {step}" for index, step in enumerate(chain, 1)]
        numbered_repro = [f"{index}. {step}" for index, step in enumerate(reproduction, 1)]
        lines = [
            f"# Finding report: {_line(candidate.get('title'), 180)}",
            "",
            f"- Candidate: {_TICK}{_line(candidate_id)}{_TICK}",
            f"- Target: {_TICK}{_line(source)}{_TICK}",
            f"- Owner review: VALID at {_line(review.get('recorded_at'))}",
            "- Report basis: saved artifacts present at that review",
            "",
            "## Executive summary", "",
            _line(review.get("note"), 500), "",
            "## Model-guided attack chain and observations", "",
            *numbered_chain, "",
            "## Reproduction", "", *numbered_repro, "",
            "## Impact", "", impact, "",
            "## Remediation and retest", "", remediation, "",
            "## Evidence integrity", "",
            "| Artifact ID | Kind | SHA-256 |",
            "| --- | --- | --- |",
            *evidence_rows, "",
            "## Limits", "",
            "This report describes recorded requests and owner-reviewed observations. "
            "An owner classification and tool differential do not by themselves prove "
            "a broader exploit or establish impact on other targets. Review the exact "
            "saved artifacts and adapt the impact statement to the program before submission.",
            "",
        ]
        report="\n".join(lines)
        if len(report.encode("utf-8")) > 64 * 1024:
            raise ValueError("Finding report exceeds the bounded export size")
        return report
