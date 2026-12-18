"""Portable candidate proof gaps and replayable record transitions."""

from __future__ import annotations

from typing import Any


OBJECT_SIGNALS = {"id_param", "user_param", "org_param"}
AUTH_SIGNALS = {"auth_keyword", "oauth"}
EXPORT_SIGNALS = {"export_keyword", "download_keyword", "invoice_keyword", "billing_keyword"}
DISCLOSURE_SIGNALS = {"source_map_exposed", "secret_material", "internal_reference", "debug_keyword"}
NUCLEI_SIGNALS = {"nuclei", "nuclei_low", "nuclei_medium", "nuclei_high", "nuclei_critical"}
JS_SIGNALS = {"js_intel", "hidden_route"}
AI_SIGNALS = {"ai_workflow", "ai_attack_surface", "prompt_injection_surface", "agent_tool_surface", "rag_surface", "model_api"}


def build_candidate_proof_state(
    *,
    signals: list[str] | set[str] | tuple[str, ...],
    source: str,
    url: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    normalized_signals = {str(signal).strip().lower() for signal in signals if str(signal).strip()}
    evidence = dict(evidence or {})
    lowered_url = str(url or evidence.get("url") or "").lower()
    missing_primitives = ["baseline_response", "negative_control"]
    confidence = 35
    expected_bounty_class = "surface_discovery"
    cheapest_next_action = "capture_read_only_baseline"

    if normalized_signals & NUCLEI_SIGNALS:
        expected_bounty_class = "template_backed_exposure"
        cheapest_next_action = "review_nuclei_match_and_retest_with_negative_control"
        missing_primitives.extend(["template_match_confirmation", "affected_asset_context"])
        confidence = max(confidence, 55)

    if normalized_signals & DISCLOSURE_SIGNALS:
        expected_bounty_class = "information_disclosure"
        cheapest_next_action = "confirm_disclosed_material_is_real_and_in_scope"
        missing_primitives.extend(["content_sensitivity_review", "scope_confirmation"])
        confidence = max(confidence, 60)

    if normalized_signals & EXPORT_SIGNALS:
        expected_bounty_class = "data_exposure_or_export_authz"
        cheapest_next_action = "compare_export_or_download_metadata_across_auth_states"
        missing_primitives.extend(["auth_boundary_matrix", "owned_account_comparison"])
        confidence = max(confidence, 62)

    concrete_object_reference = bool(normalized_signals & OBJECT_SIGNALS) or any(
        token in lowered_url
        for token in (
            "_id=", "id=", "org=", "orgid=", "organisationid=", "organizationid=",
            "tenant=", "tenantid=", "user=", "userid=", "invoice=", "invoicenumber=",
            "accountid=", "teamid=", "workspaceid=", "documentid=", "fileid=", "orderid=",
        )
    )
    if concrete_object_reference:
        expected_bounty_class = "object_authorization"
        cheapest_next_action = "run_invalid_id_then_owned_object_comparison"
        missing_primitives.extend(["owned_object", "cross_account_comparison", "invalid_identifier_control"])
        confidence = max(confidence, 64)

    if normalized_signals & AUTH_SIGNALS:
        if expected_bounty_class == "surface_discovery":
            expected_bounty_class = "auth_boundary"
        cheapest_next_action = "compare_no_cookie_logged_out_and_owned_session_behavior"
        missing_primitives.extend(["no_cookie_control", "expired_session_control"])
        confidence = max(confidence, 58)

    if normalized_signals & JS_SIGNALS:
        if expected_bounty_class == "surface_discovery":
            expected_bounty_class = "hidden_workflow_surface"
        missing_primitives.extend(["route_baseline", "same_origin_workflow_context"])
        confidence = max(confidence, 50)

    # Signal extraction already applies route-token boundaries. Do not turn a
    # prose/docs URL containing words such as "agent" or "model" into an AI
    # security boundary merely because of a substring.
    if normalized_signals & AI_SIGNALS:
        expected_bounty_class = "ai_workflow_boundary"
        cheapest_next_action = "map_prompt_retrieval_tool_and_tenant_boundaries_with_owned_data"
        missing_primitives.extend(["owned_prompt", "retrieval_context_map", "tool_permission_map", "tenant_memory_boundary"])
        confidence = max(confidence, 66)

    proof_stage = "NEEDS_BASELINE"
    baseline_present = bool(
        evidence.get("baseline_response")
        or evidence.get("baseline_captured")
        or evidence.get("status_code") is not None
    )
    # An owned-account comparison is a later proof branch, not a reason to
    # skip the cheap public/no-cookie baseline. Only expose that blocker after
    # a baseline has actually been collected.
    if baseline_present and ("owned_object" in missing_primitives or "owned_account_comparison" in missing_primitives):
        proof_stage = "NEEDS_OWNED_ACCOUNT_CONTEXT"
    elif "template_match_confirmation" in missing_primitives:
        proof_stage = "NEEDS_TEMPLATE_CONFIRMATION"
    elif expected_bounty_class in {"information_disclosure", "hidden_workflow_surface"}:
        proof_stage = "NEEDS_CONTENT_REVIEW"

    ordered_missing = list(dict.fromkeys(missing_primitives))
    return {
        "proof_stage": proof_stage,
        "expected_bounty_class": expected_bounty_class,
        "missing_primitives": ordered_missing[:8],
        "cheapest_next_action": cheapest_next_action,
        "proof_confidence": confidence,
        "source": str(source or "unknown"),
    }


def normalize_candidate_record(finding_record: dict[str, Any]) -> dict[str, Any]:
    analysis = finding_record.get("analysis")
    if not isinstance(analysis, dict):
        analysis = {}
        finding_record["analysis"] = analysis
    morning_candidate = analysis.get("morning_candidate")
    if not isinstance(morning_candidate, dict):
        morning_candidate = {}
        analysis["morning_candidate"] = morning_candidate

    headline = str(
        morning_candidate.get("headline")
        or finding_record.get("title")
        or finding_record.get("headline")
        or finding_record.get("lead_title")
        or ""
    ).strip()
    status = str(
        morning_candidate.get("status")
        or finding_record.get("status")
        or "review"
    ).strip() or "review"
    score = int(morning_candidate.get("score") or finding_record.get("score") or 0)
    needs_burp = bool(
        morning_candidate.get("needs_burp")
        if morning_candidate.get("needs_burp") is not None
        else finding_record.get("needs_burp")
    )
    summary = str(
        analysis.get("summary")
        or finding_record.get("summary")
        or ""
    ).strip() or None

    morning_candidate["headline"] = headline or None
    morning_candidate["status"] = status
    morning_candidate["score"] = score
    morning_candidate["needs_burp"] = needs_burp
    finding_record["title"] = headline or finding_record.get("title")
    finding_record["headline"] = headline or finding_record.get("headline")
    finding_record["status"] = status
    finding_record["score"] = score
    finding_record["needs_burp"] = needs_burp
    finding_record["summary"] = summary
    return finding_record


def append_candidate_runtime_event(
    finding_record: dict[str, Any],
    *,
    timestamp: str,
    event: str,
    state: str | None = None,
    detail: str | None = None,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one replayable event to an in-memory candidate record."""
    runtime_events = finding_record.get("runtime_events")
    if not isinstance(runtime_events, list):
        runtime_events = []
        finding_record["runtime_events"] = runtime_events
    entry = {
        "timestamp": timestamp,
        "event": event,
        "state": state,
        "detail": detail,
        "payload": dict(payload or {}),
    }
    runtime_events.append(entry)
    return entry
