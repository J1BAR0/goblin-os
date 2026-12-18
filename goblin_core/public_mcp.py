"""Model-neutral MCP review and proposal access to the portable candidate ledger."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path

import httpx
from typing import Any

from goblin_core.candidate_store import CandidateStore
from goblin_core.model_router import ModelRouterError
from goblin_core.mcp_credentials import McpCredentialStore
from goblin_core.public_setup import PublicSetupStore, _external_transport_allowlist
from goblin_core.public_watch import PublicWatchIngest
from goblin_core.public_watch_runner import PublicWatchRunner
from goblin_core.public_discovery import PublicDiscoveryRunner
from goblin_core.public_history import PublicHistoryRunner
from goblin_core.public_inventory import PublicInventoryRunner
from goblin_core.public_resolve import PublicDnsxRunner
from goblin_core.public_httpx_probe import PublicHttpxRunner
from goblin_core.public_nuclei import PublicNucleiRunner
from goblin_core.public_query_validation import PublicQueryValidationRunner
from goblin_core.public_dom_xss import PublicDomXssRunner
from goblin_core.public_owned_idor import PublicOwnedIdorRunner
from goblin_core.public_vulnx import PublicVulnxRunner
from goblin_core.public_katana import PublicKatanaRunner
from goblin_core.public_script import PublicScriptRunner
from goblin_core.public_baseline import PublicBaselineRunner
from goblin_core.public_browser import PublicBrowserRunner
from goblin_core.public_burp import PublicBurpHandoff
from goblin_core.public_burp_automation import PublicAutomatedBurpRunner
from goblin_core.public_proof_handoff import MANUAL_PROOF_TOOLS, PublicProofHandoff
from goblin_core.public_proof_automation import PublicAutomatedProofRunner
from goblin_core.public_interactsh import PublicInteractshRunner
from goblin_core.public_planning import PublicToolPlanner, public_tool_manifest
from goblin_core.public_experiments import PublicExperimentStore
from goblin_core.public_tool_candidates import PublicToolCandidatePromoter
from goblin_core.public_model_planner import PublicModelPlanner
from goblin_core.public_wizard import run_wizard
from mcp.server import Server, ServerRequestContext
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import (
    CallToolRequestParams, CallToolResult, ListToolsResult, PaginatedRequestParams,
    TextContent, Tool, ToolAnnotations,
)
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


_INSTRUCTIONS = (
    "This server exposes saved candidates, bounded experiment proposals, and execution of a "
    "saved experiment only after separate local owner approval and an explicit MCP execution grant. "
    "The execution call accepts only the experiment ID; saved scope, adapter limits, and a durable "
    "one-attempt lease are rechecked before target traffic. Tool results are not vulnerability proof."
)


def _tool_result(payload: dict[str, Any], *, error: bool = False) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(payload, sort_keys=True))],
        structured_content=payload,
        is_error=error,
    )


def build_server(store: CandidateStore, setup: PublicSetupStore | None = None) -> Server:
    read_only = ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False,
    )
    proposal_write = ToolAnnotations(
        read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=False,
    )
    target_execution = ToolAnnotations(
        read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=True,
    )
    tools = [
        Tool(
            name="goblin_status", description="Describe Goblin candidate review and local proposal capabilities.",
            input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            annotations=read_only,
        ),
        Tool(
            name="goblin_list_candidates", description="List compact saved candidate review summaries.",
            input_schema={"type": "object", "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            }, "additionalProperties": False},
            annotations=read_only,
        ),
        Tool(
            name="goblin_get_candidate", description="Read one saved candidate with evidence lineage and notes.",
            input_schema={"type": "object", "properties": {
                "candidate_id": {"type": "string", "minLength": 1, "maxLength": 64},
            }, "required": ["candidate_id"], "additionalProperties": False},
            annotations=read_only,
        ),
        Tool(
            name="goblin_list_tool_agents", description="List all tool contracts and honest public adapter availability.",
            input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            annotations=read_only,
        ),
        Tool(
            name="goblin_validate_experiment",
            description="Validate one candidate-linked hypothesis against saved scope and budgets without executing it.",
            input_schema={"type": "object", "properties": {
                "candidate_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "agent": {"type": "string"},
                "hypothesis": {"type": "string", "minLength": 1, "maxLength": 500},
                "expected_artifact": {"type": "string", "minLength": 1, "maxLength": 200},
                "targets": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "budget_seconds": {"type": "integer", "minimum": 1},
                "max_requests": {"type": "integer", "minimum": 1},
                "expand_when": {"type": "string", "minLength": 1, "maxLength": 500},
                "stop_when": {"type": "string", "minLength": 1, "maxLength": 500},
                "parameter": {"type": "string", "maxLength": 64},
                "cve_id": {"type": "string", "pattern": "^CVE-[0-9]{4}-[0-9]{4,8}$"},
            }, "required": [
                "candidate_id", "agent", "hypothesis", "expected_artifact", "targets",
                "budget_seconds", "max_requests", "expand_when", "stop_when",
            ], "additionalProperties": False},
            annotations=read_only,
        ),
        Tool(
            name="goblin_propose_experiment",
            description="Persist a scoped candidate hypothesis for local owner review; never execute a target.",
            input_schema={"type": "object", "properties": {
                "candidate_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "agent": {"type": "string"},
                "hypothesis": {"type": "string", "minLength": 1, "maxLength": 500},
                "expected_artifact": {"type": "string", "minLength": 1, "maxLength": 200},
                "targets": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "budget_seconds": {"type": "integer", "minimum": 1},
                "max_requests": {"type": "integer", "minimum": 1},
                "expand_when": {"type": "string", "minLength": 1, "maxLength": 500},
                "stop_when": {"type": "string", "minLength": 1, "maxLength": 500},
                "parameter": {"type": "string", "maxLength": 64},
                "cve_id": {"type": "string", "pattern": "^CVE-[0-9]{4}-[0-9]{4,8}$"},
            }, "required": [
                "candidate_id", "agent", "hypothesis", "expected_artifact", "targets",
                "budget_seconds", "max_requests", "expand_when", "stop_when",
            ], "additionalProperties": False},
            annotations=proposal_write,
        ),
        Tool(
            name="goblin_execute_experiment",
            description=(
                "Run one exact saved experiment through its bounded adapter only after local owner "
                "approval explicitly granted MCP execution. Rechecks scope and claims a durable "
                "one-attempt lease; cannot approve, change targets, increase budgets, or retry."
            ),
            input_schema={"type": "object", "properties": {
                "experiment_id": {"type": "string", "minLength": 52, "maxLength": 52},
            }, "required": ["experiment_id"], "additionalProperties": False},
            annotations=target_execution,
        ),
        Tool(
            name="goblin_list_experiments",
            description="List saved experiment proposals and owner review state.",
            input_schema={"type": "object", "properties": {
                "candidate_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            }, "additionalProperties": False},
            annotations=read_only,
        ),
        Tool(
            name="goblin_get_experiment",
            description="Read one persisted experiment plan and result link.",
            input_schema={"type": "object", "properties": {
                "experiment_id": {"type": "string", "minLength": 52, "maxLength": 52},
            }, "required": ["experiment_id"], "additionalProperties": False},
            annotations=read_only,
        ),
    ]

    async def list_tools(
        context: ServerRequestContext, params: PaginatedRequestParams | None,
    ) -> ListToolsResult:
        del context, params
        return ListToolsResult(tools=tools)

    async def call_tool(
        context: ServerRequestContext, params: CallToolRequestParams,
    ) -> CallToolResult:
        del context
        args = params.arguments or {}
        if not isinstance(args, dict):
            return _tool_result({"error": "Invalid tool arguments"}, error=True)
        name = params.name
        try:
            if name == "goblin_status" and not args:
                latest = store.latest_watch_cycle()
                compact_cycle = ({
                    "cycle_id": latest["cycle_id"], "status": latest["status"],
                    "started_unix": latest["started_unix"],
                    "finished_unix": latest["finished_unix"],
                    "summary": latest["summary"], "error_type": latest["error_type"],
                } if latest is not None else None)
                return _tool_result({
                    "service": "goblin-os-core", "schema_version": 1,
                    "read_only": False,
                    "target_execution_enabled": setup.is_configured() if setup is not None else False,
                    "execution_requires_owner_grant": True,
                    "setup_configured": setup.is_configured() if setup is not None else False,
                    "last_watch_cycle": compact_cycle,
                    "last_tool_run": ({
                        "run_id": run["run_id"], "tool": run["tool"],
                        "target_url": run["target_url"], "status": run["status"],
                        "summary": run["summary"], "error_type": run["error_type"],
                    } if (run := store.latest_tool_run()) is not None else None),
                    "tools": [tool.name for tool in tools],
                })
            if name == "goblin_list_candidates" and set(args) <= {"limit"}:
                limit = args.get("limit", 20)
                if isinstance(limit, bool) or not isinstance(limit, int):
                    raise ValueError("limit must be an integer")
                records = store.list_candidates(limit=limit)
                return _tool_result({"candidates": [
                    {
                        "candidate_id": row["candidate_id"], "title": row["title"],
                        "state": row["candidate_state"]["state"],
                        "proof_stage": row["proof_state"]["proof_stage"],
                        "next_action": row.get("next_action"), "updated_at": row["updated_at"],
                    }
                    for row in records
                ]})
            if name == "goblin_get_candidate" and set(args) == {"candidate_id"}:
                candidate_id = args["candidate_id"]
                if not isinstance(candidate_id, str):
                    raise ValueError("candidate_id must be a string")
                return _tool_result({"candidate": store.get_candidate(candidate_id)})
            if name == "goblin_list_tool_agents" and not args:
                return _tool_result({"tool_agents": public_tool_manifest()})
            if name == "goblin_validate_experiment":
                if setup is None:
                    raise ValueError("Saved setup is unavailable for experiment planning")
                return _tool_result({"plan": PublicToolPlanner(setup.root).validate(args)})
            if name == "goblin_propose_experiment":
                if setup is None:
                    raise ValueError("Saved setup is unavailable for experiment planning")
                return _tool_result({"experiment": PublicExperimentStore(setup.root).propose(args)})
            if name == "goblin_execute_experiment" and set(args) == {"experiment_id"}:
                if setup is None:
                    raise ValueError("Saved setup is unavailable for experiment execution")
                if not isinstance(args["experiment_id"], str):
                    raise ValueError("experiment_id must be a string")
                ledger = PublicExperimentStore(setup.root)
                result = await run_in_threadpool(
                    lambda: ledger.run_approved(
                        args["experiment_id"], confirmed_permission=True,
                        mcp_invoked=True,
                        burp_proxy=os.getenv("GOBLIN_PUBLIC_BURP_PROXY", "http://127.0.0.1:8080"),
                        xssfinder_path=os.getenv("GOBLIN_PUBLIC_XSSFINDER_PATH") or None,
                    )
                )
                return _tool_result({
                    "experiment": result["experiment"],
                    "attempt_id": result["attempt_id"],
                    "run": ledger.candidates.get_tool_run(result["run_id"]),
                    "candidate_handoff": result["candidate_handoff"],
                    "handoff_error_type": result["handoff_error_type"],
                })
            if name == "goblin_list_experiments" and set(args) <= {"candidate_id", "limit"}:
                if setup is None:
                    raise ValueError("Saved setup is unavailable for experiment review")
                return _tool_result({"experiments": PublicExperimentStore(setup.root).list(
                    candidate_id=args.get("candidate_id"), limit=args.get("limit", 20),
                )})
            if name == "goblin_get_experiment" and set(args) == {"experiment_id"}:
                if setup is None:
                    raise ValueError("Saved setup is unavailable for experiment review")
                ledger = PublicExperimentStore(setup.root)
                experiment = ledger.get(args["experiment_id"])
                run_id = experiment.get("result_run_id")
                return _tool_result({
                    "experiment": experiment,
                    "run": ledger.candidates.get_tool_run(run_id) if run_id else None,
                })
        except (KeyError, ValueError) as exc:
            if isinstance(exc, KeyError):
                return _tool_result({"error": "Record not found"}, error=True)
            return _tool_result({"error": str(exc)}, error=True)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            return _tool_result({
                "error": "Experiment execution failed; inspect the saved attempt and run audit",
                "error_type": type(exc).__name__,
            }, error=True)
        return _tool_result({"error": "Unknown tool or arguments"}, error=True)

    return Server(
        "Goblin OS public edition", version="2.0.3", description=_INSTRUCTIONS,
        instructions=_INSTRUCTIONS, on_list_tools=list_tools, on_call_tool=call_tool,
    )


class BearerKeyMiddleware:
    def __init__(self, app: Any, credentials: McpCredentialStore) -> None:
        self.app = app
        self.credentials = credentials

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan" or (
            scope["type"] == "http" and scope.get("path") == "/healthz"
        ):
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 4401})
            return
        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        supplied = headers.get(b"authorization", b"").decode("ascii", errors="ignore")
        valid = supplied.startswith("Bearer ") and self.credentials.verify(supplied[7:])
        if valid:
            await self.app(scope, receive, send)
            return
        response = JSONResponse(
            {"detail": "A valid Goblin MCP access key is required"}, status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )
        await response(scope, receive, send)


def build_http_app(
    store: CandidateStore, credentials: McpCredentialStore, setup: PublicSetupStore | None = None,
    *, external_origin: str | None = None,
) -> Any:
    async def health(request: Request) -> JSONResponse:
        del request
        return JSONResponse({
            "status": "ok",
            "target_execution_enabled": setup.is_configured() if setup is not None else False,
            "execution_requires_owner_grant": True,
        })

    server = build_server(store, setup)
    external_hosts, external_origins = _external_transport_allowlist(external_origin)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[
            "127.0.0.1", "127.0.0.1:*", "localhost", "localhost:*", "[::1]", "[::1]:*",
            *external_hosts,
        ],
        allowed_origins=[
            "http://127.0.0.1", "http://127.0.0.1:*",
            "http://localhost", "http://localhost:*", "http://[::1]", "http://[::1]:*",
            *external_origins,
        ],
    )
    app = server.streamable_http_app(
        streamable_http_path="/mcp", json_response=True, stateless_http=True,
        transport_security=security, host="127.0.0.1",
        custom_starlette_routes=[Route("/healthz", endpoint=health)],
    )
    return BearerKeyMiddleware(app, credentials)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path.home() / ".local/share/goblin-os-core")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create an owner-only MCP access key if absent")
    commands.add_parser("rotate", help="Replace the MCP access key")
    commands.add_parser("revoke", help="Disable the MCP access key")
    commands.add_parser("wizard", help="Interactively confirm scope, budget, and model")
    commands.add_parser("panel-password", help="Set the separate owner password for the local panel")
    panel = commands.add_parser("panel", help="Serve the loopback-bound owner panel")
    panel.add_argument("--port", type=int, default=8767)
    panel.add_argument(
        "--external-origin", default=os.getenv("GOBLIN_PUBLIC_PANEL_ORIGIN") or None,
        help="Exact HTTPS origin of a separately configured TLS reverse proxy",
    )
    configure = commands.add_parser("setup", help="Validate and save user-supplied targets")
    configure.add_argument("--file", type=Path, required=True)
    configure.add_argument(
        "--confirm-permission", "--confirm-authorized",
        dest="confirm_authorized", action="store_true",
        help="Confirm you have permission to test the supplied targets",
    )
    commands.add_parser("show-setup", help="Show a compact setup summary")
    experiments = commands.add_parser("experiments", help="List saved experiment proposals")
    experiments.add_argument("--candidate", help="Filter by saved candidate ID")
    review = commands.add_parser("review-experiment", help="Approve or reject a saved proposal")
    review.add_argument("--id", required=True, help="Saved experiment ID")
    review.add_argument("--decision", required=True, choices=["approve", "reject"])
    review.add_argument("--confirm-owner-review", action="store_true")
    review.add_argument("--allow-model-execution", action="store_true",
                        help="Permit one MCP execution of this exact approved plan")
    review.add_argument("--allow-archive-query", action="store_true",
                        help="Consent to the approved archive agent's third-party query")
    review.add_argument("--allow-provider-query", action="store_true",
                        help="Consent to the approved provider agent's third-party query")
    revise = commands.add_parser(
        "revise-experiment-budget", help="Revise a saved plan's budget before any attempt",
    )
    revise.add_argument("--id", required=True, help="Saved experiment ID")
    revise.add_argument("--budget-seconds", type=int, required=True)
    revise.add_argument("--max-requests", type=int, required=True)
    revise.add_argument("--confirm-owner-review", action="store_true")
    record = commands.add_parser("record-experiment", help="Link an approved plan to a saved tool run")
    record.add_argument("--id", required=True, help="Approved experiment ID")
    record.add_argument("--run-id", required=True, help="Saved tool run ID")
    promote = commands.add_parser("promote-tool-run", help="Replay saved routes into scoped candidates")
    promote.add_argument("--run-id", required=True, help="Completed ffuf or archive run ID")
    promote.add_argument("--offset", type=int, default=0, help="Promote the next eight saved routes from this index")
    suggest = commands.add_parser("suggest-experiment", help="Ask the configured local or hosted model for one bounded plan")
    suggest.add_argument("--candidate", required=True, help="Saved candidate ID")
    run_approved = commands.add_parser(
        "run-approved-experiment", help="Claim and execute one owner-approved adapter attempt",
    )
    run_approved.add_argument("--id", required=True, help="Approved experiment ID")
    run_approved.add_argument("--confirm-permission", action="store_true")
    run_approved.add_argument("--confirm-archive-query", action="store_true")
    run_approved.add_argument("--confirm-provider-query", action="store_true")
    run_approved.add_argument("--retry-failed", action="store_true")
    run_approved.add_argument("--burp-proxy", default="http://127.0.0.1:8080")
    run_approved.add_argument("--xssfinder-path", type=Path)
    run_approved.add_argument("--interactsh-server", default="https://oast.pro")
    ingest = commands.add_parser("ingest", help="Ingest scoped JSONL watch observations")
    ingest.add_argument("--file", type=Path, required=True)
    commands.add_parser("watch-once", help="Run one bounded configured watch cycle")
    watch_loop = commands.add_parser("watch-loop", help="Repeat bounded watch cycles on the confirmed cadence")
    watch_loop.add_argument("--cycles", type=int, help="Stop after this many completed cycles")
    discover = commands.add_parser(
        "discover-once", help="Run one bounded RustScan then ffuf loop on a saved root target",
    )
    discover.add_argument("--target", required=True, help="Exact saved root target URL")
    discover.add_argument("--port", type=int, action="append", help="TCP port (repeat, 1 to 16)")
    discover.add_argument("--word", action="append", help="Route word (repeat, 1 to 32)")
    discover.add_argument(
        "--confirm-permission", action="store_true",
        help="Confirm permission for this active discovery run",
    )
    history = commands.add_parser(
        "history-once", help="Query GAU or Waybackurls for one saved root domain",
    )
    history.add_argument("--target", required=True, help="Exact saved root domain URL")
    history.add_argument(
        "--tool", action="append", choices=["gau", "waybackurls"],
        help="Archive tool to run (repeat; defaults to both)",
    )
    history.add_argument("--confirm-permission", action="store_true")
    history.add_argument("--confirm-archive-query", action="store_true")
    inventory = commands.add_parser(
        "inventory-once", help="Query one passive provider for an exact saved domain",
    )
    inventory.add_argument("--target", required=True, help="Exact saved root domain URL")
    inventory.add_argument("--confirm-permission", action="store_true")
    inventory.add_argument("--confirm-provider-query", action="store_true")
    resolve = commands.add_parser(
        "resolve-once", help="Resolve one exact saved domain through DNSx",
    )
    resolve.add_argument("--target", required=True, help="Exact saved root domain URL")
    resolve.add_argument("--confirm-permission", action="store_true")
    resolve.add_argument("--confirm-provider-query", action="store_true")
    probe = commands.add_parser(
        "probe-once", help="Run one pinned HTTPx HEAD probe on an exact saved URL",
    )
    probe.add_argument("--target", required=True, help="Exact saved URL")
    probe.add_argument("--confirm-permission", action="store_true")
    nuclei = commands.add_parser(
        "nuclei-once", help="Run offline passive Nuclei response review for one saved candidate",
    )
    nuclei.add_argument("--candidate", required=True, help="Saved candidate ID")
    nuclei.add_argument("--confirm-permission", action="store_true")
    query = commands.add_parser(
        "query-validate-once", help="Compare three exact read-only query variants for one candidate",
    )
    query.add_argument("--candidate", required=True, help="Saved candidate ID")
    query.add_argument("--parameter", required=True, help="One reviewed query parameter")
    query.add_argument("--control", required=True, help="Short normal query value")
    query.add_argument("--close-parens", type=int, default=0, choices=(0, 1, 2))
    query.add_argument("--confirm-permission", action="store_true")
    dom = commands.add_parser(
        "dom-xss-once", help="Check one scoped browser alert canary for client-side XSS",
    )
    dom.add_argument("--candidate", required=True, help="Saved candidate ID")
    dom.add_argument("--client-route", required=True, help="Client-side path, such as /search")
    dom.add_argument("--parameter", required=True, help="Client-side query parameter")
    dom.add_argument("--confirm-permission", action="store_true")
    idor = commands.add_parser(
        "owned-idor-once", help="Compare four read-only object responses with two owned accounts",
    )
    idor.add_argument("--candidate", required=True, help="Other account object candidate")
    idor.add_argument("--owned-url", required=True, help="First account own object URL")
    idor.add_argument("--account-a-token-file", required=True, type=Path)
    idor.add_argument("--account-b-token-file", required=True, type=Path)
    idor.add_argument("--confirm-permission", action="store_true")
    idor.add_argument("--confirm-owned-accounts", action="store_true")
    vulnx = commands.add_parser(
        "vulnx-once", help="Look up one public CVE for a saved candidate",
    )
    vulnx.add_argument("--candidate", required=True, help="Saved candidate ID")
    vulnx.add_argument("--cve", required=True, help="Uppercase CVE ID")
    vulnx.add_argument("--confirm-permission", action="store_true")
    vulnx.add_argument("--confirm-provider-query", action="store_true")
    katana = commands.add_parser(
        "katana-once", help="Extract offline Katana routes from one saved HTML page",
    )
    katana.add_argument("--target", required=True, help="Exact saved URL")
    katana.add_argument("--confirm-permission", action="store_true")
    script = commands.add_parser(
        "script-once", help="Extract bounded first-party JavaScript routes from a saved URL",
    )
    script.add_argument("--target", required=True, help="Exact saved page or script URL")
    script.add_argument("--max-requests", type=int, default=3)
    script.add_argument("--confirm-permission", action="store_true")
    baseline = commands.add_parser(
        "baseline-once", help="Compare one saved candidate route with an invalid child control",
    )
    baseline.add_argument("--candidate", required=True, help="Saved candidate ID")
    baseline.add_argument("--confirm-permission", action="store_true")
    browser = commands.add_parser(
        "browser-once", help="Capture bounded unauthenticated browser context for a candidate",
    )
    browser.add_argument("--candidate", required=True, help="Saved candidate ID")
    browser.add_argument("--max-requests", type=int, default=4)
    browser.add_argument("--cookie-state", type=Path, help="Owner-only Playwright cookie-state JSON file")
    browser.add_argument("--confirm-owned-account", action="store_true")
    browser.add_argument("--confirm-permission", action="store_true")
    oob_once = commands.add_parser(
        "interactsh-once", help="Inject one scoped Interactsh callback and poll",
    )
    oob_once.add_argument("--candidate", required=True)
    oob_once.add_argument("--parameter", required=True)
    oob_once.add_argument("--server", default="https://oast.pro")
    oob_once.add_argument("--poll-seconds", type=int, default=10)
    oob_once.add_argument("--confirm-permission", action="store_true")
    oob_once.add_argument("--confirm-provider-query", action="store_true")
    burp_once = commands.add_parser("burp-once", help="Replay two scoped GETs through local Burp Proxy")
    burp_once.add_argument("--candidate", required=True)
    burp_once.add_argument("--proxy", required=True, help="Local Burp Proxy URL, for example http://127.0.0.1:8080")
    burp_once.add_argument("--confirm-permission", action="store_true")
    burp_export = commands.add_parser("burp-export", help="Prepare scoped manual Burp Repeater requests")
    burp_export.add_argument("--candidate", required=True, help="Reviewed candidate ID")
    burp_export.add_argument("--confirm-permission", action="store_true")
    burp_import = commands.add_parser("burp-import", help="Record owner-entered Burp response observations")
    burp_import.add_argument("--candidate", required=True, help="Reviewed candidate ID")
    burp_import.add_argument("--file", type=Path, required=True, help="Owner-only completed result JSON")
    proof_export = commands.add_parser(
        "proof-export", help="Prepare an owner-only external proof-tool handoff",
    )
    proof_export.add_argument("--candidate", required=True)
    proof_export.add_argument("--tool", choices=sorted(MANUAL_PROOF_TOOLS), required=True)
    proof_export.add_argument("--parameter", help="One owner-reviewed query parameter")
    proof_export.add_argument("--confirm-permission", action="store_true")
    proof_once = commands.add_parser(
        "proof-once", help="Run one network-isolated, scoped proof scanner",
    )
    proof_once.add_argument("--candidate", required=True)
    proof_once.add_argument("--tool", choices=("dalfox", "xssfinder", "ghauri"), required=True)
    proof_once.add_argument("--parameter", required=True)
    proof_once.add_argument("--xssfinder-path", type=Path)
    proof_once.add_argument("--timeout", type=int, default=90)
    proof_once.add_argument("--confirm-permission", action="store_true")
    proof_import = commands.add_parser(
        "proof-import", help="Record owner-reported external proof observations",
    )
    proof_import.add_argument("--candidate", required=True)
    proof_import.add_argument("--tool", choices=sorted(MANUAL_PROOF_TOOLS), required=True)
    proof_import.add_argument("--file", type=Path, required=True)
    serve = commands.add_parser("serve", help="Serve read-only MCP on loopback")
    serve.add_argument("--port", type=int, default=8766)
    serve.add_argument(
        "--external-origin", default=os.getenv("GOBLIN_PUBLIC_MCP_ORIGIN") or None,
        help="Exact HTTPS origin of a separately configured TLS reverse proxy",
    )
    args = parser.parse_args()
    credentials = McpCredentialStore(args.state / "auth")
    if args.command == "init":
        if credentials.is_configured():
            print(f"MCP access key already configured: {credentials.token_path}")
        else:
            credentials.rotate()
            print(f"MCP access key created: {credentials.token_path}")
        return 0
    if args.command == "rotate":
        credentials.rotate()
        print(f"MCP access key rotated: {credentials.token_path}")
        return 0
    if args.command == "revoke":
        credentials.revoke()
        print("MCP access key revoked")
        return 0
    if args.command == "wizard":
        try:
            run_wizard(PublicSetupStore(args.state), credentials, prompt=input, output=print)
        except EOFError:
            parser.error("Interactive input ended before authorization")
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        return 0
    if args.command == "panel-password":
        import getpass
        from goblin_core.public_panel import PanelAuthStore

        password = getpass.getpass("New operator password: ")
        confirmation = getpass.getpass("Confirm operator password: ")
        if password != confirmation:
            parser.error("Operator passwords did not match")
        try:
            PanelAuthStore(args.state / "panel-auth").set_password(password)
        except ValueError as exc:
            parser.error(str(exc))
        print("Operator password configured; prior browser sessions are invalid.")
        return 0
    if args.command == "panel":
        from goblin_core.public_panel import PanelAuthStore, build_panel_app
        import uvicorn

        if not 1 <= args.port <= 65535:
            parser.error("port must be between 1 and 65535")
        if not PanelAuthStore(args.state / "panel-auth").is_configured():
            parser.error("Operator password is not configured; run panel-password first")
        try:
            app = build_panel_app(args.state, external_origin=args.external_origin)
        except ValueError as exc:
            parser.error(str(exc))
        uvicorn.run(
            app, host="127.0.0.1", port=args.port,
            log_level="warning", proxy_headers=False,
        )
        return 0
    if args.command == "setup":
        try:
            source = json.loads(args.file.read_text(encoding="utf-8"))
            record = PublicSetupStore(args.state).save(
                source, confirmed_authorized=args.confirm_authorized,
            )
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        config = record["configuration"]
        print(json.dumps({
            "setup": "saved", "target_count": len(config["target_urls"]),
            "exclusion_count": len(config["excluded_urls"]),
            "model_provider": config["model"]["provider"],
            "fingerprint": record["fingerprint"],
        }, sort_keys=True))
        return 0
    if args.command == "show-setup":
        try:
            record = PublicSetupStore(args.state).load()
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        if record is None:
            print(json.dumps({"setup": "not_configured"}))
        else:
            config = record["configuration"]
            print(json.dumps({
                "setup": "configured", "target_count": len(config["target_urls"]),
                "exclusion_count": len(config["excluded_urls"]),
                "interval_seconds": config["interval_seconds"],
                "max_requests_per_cycle": config["max_requests_per_cycle"],
                "model_provider": config["model"]["provider"],
                "fingerprint": record["fingerprint"],
            }, sort_keys=True))
        return 0
    if args.command in {
        "experiments", "review-experiment", "revise-experiment-budget",
        "record-experiment",
    }:
        try:
            ledger = PublicExperimentStore(args.state)
            if args.command == "experiments":
                result = ledger.list(candidate_id=args.candidate)
            elif args.command == "review-experiment":
                result = ledger.review(
                    args.id, decision=args.decision, confirmed_owner=args.confirm_owner_review,
                    allow_model_execution=args.allow_model_execution,
                    allow_archive_query=args.allow_archive_query,
                    allow_provider_query=args.allow_provider_query,
                )
            elif args.command == "revise-experiment-budget":
                result = ledger.revise_budget(
                    args.id, budget_seconds=args.budget_seconds,
                    max_requests=args.max_requests,
                    confirmed_owner=args.confirm_owner_review,
                )
            else:
                result = ledger.record_result(args.id, run_id=args.run_id)
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"experiments" if args.command == "experiments" else "experiment": result},
                         sort_keys=True))
        return 0
    if args.command == "run-approved-experiment":
        try:
            result = PublicExperimentStore(args.state).run_approved(
                args.id, confirmed_permission=args.confirm_permission,
                confirmed_archive_query=args.confirm_archive_query,
                confirmed_provider_query=args.confirm_provider_query,
                retry_failed=args.retry_failed,
                burp_proxy=args.burp_proxy,
                xssfinder_path=args.xssfinder_path,
                interactsh_server=args.interactsh_server,
            )
        except (KeyError, OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        print(json.dumps({"experiment_run": result}, sort_keys=True))
        return 0
    if args.command == "suggest-experiment":
        try:
            result = PublicModelPlanner(args.state).suggest(args.candidate)
        except (httpx.HTTPError, ModelRouterError):
            parser.error("Configured model request failed or returned invalid JSON")
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.command == "promote-tool-run":
        try:
            result = PublicToolCandidatePromoter(args.state).promote(
                args.run_id, offset=args.offset,
            )
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"candidate_handoff": result}, sort_keys=True))
        return 0
    if args.command == "ingest":
        try:
            setup = PublicSetupStore(args.state)
            record = setup.load()
            if record is None:
                raise ValueError("Authorized setup is required before ingestion")
            if args.file.is_symlink():
                raise ValueError("Observation file cannot be a symlink")
            raw = args.file.read_bytes()
            if len(raw) > 1024 * 1024:
                raise ValueError("Observation file exceeds 1 MiB")
            lines = [line for line in raw.decode("utf-8").splitlines() if line.strip()]
            if not 1 <= len(lines) <= record["configuration"]["max_requests_per_cycle"]:
                raise ValueError("Observation count exceeds the configured per-cycle budget")
            observations = [json.loads(line) for line in lines]
            candidates = CandidateStore(args.state / "candidates")
            watch = PublicWatchIngest(args.state / "watch", setup=setup, candidates=candidates)
            results = [watch.ingest(item) for item in observations]
        except (OSError, UnicodeError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({
            "observations": len(results),
            "baselines": sum(item["result"] == "baseline" for item in results),
            "unchanged": sum(item["result"] == "unchanged" for item in results),
            "candidates": [item["candidate_id"] for item in results if item["result"] == "candidate"],
        }, sort_keys=True))
        return 0
    if args.command == "watch-once":
        try:
            result = PublicWatchRunner(args.state).run_once()
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.command == "watch-loop":
        try:
            PublicWatchRunner(args.state).run_scheduled(
                cycles=args.cycles,
                emit=lambda result: print(json.dumps(result, sort_keys=True), flush=True),
            )
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        return 0
    if args.command == "discover-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this active discovery run")
        try:
            result = PublicDiscoveryRunner(args.state).run_once(
                args.target, ports=args.port, words=args.word,
            )
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        try:
            handoffs = [
                PublicToolCandidatePromoter(args.state).promote(run["run_id"])
                for run in result if run["tool"] == "ffuf"
            ]
        except (KeyError, OSError, ValueError) as exc:
            parser.error(f"Tool run saved; candidate promotion can be retried: {exc}")
        print(json.dumps({"tool_runs": result, "candidate_handoffs": handoffs}, sort_keys=True))
        return 0
    if args.command == "history-once":
        if not args.confirm_permission or not args.confirm_archive_query:
            parser.error("Confirm permission and third-party archive query for this run")
        try:
            result = PublicHistoryRunner(args.state).run_once(
                args.target, sources=tuple(args.tool or ("gau", "waybackurls")),
            )
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        try:
            handoffs = [
                PublicToolCandidatePromoter(args.state).promote(run["run_id"])
                for run in result
            ]
        except (KeyError, OSError, ValueError) as exc:
            parser.error(f"Tool run saved; candidate promotion can be retried: {exc}")
        print(json.dumps({"tool_runs": result, "candidate_handoffs": handoffs}, sort_keys=True))
        return 0
    if args.command == "inventory-once":
        if not args.confirm_permission or not args.confirm_provider_query:
            parser.error("Confirm permission and third-party passive provider query")
        try:
            result = PublicInventoryRunner(args.state).run_once(args.target)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "resolve-once":
        if not args.confirm_permission or not args.confirm_provider_query:
            parser.error("Confirm permission and DNS resolver query for this run")
        try:
            result = PublicDnsxRunner(args.state).run_once(args.target)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "probe-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this active HTTPx probe")
        try:
            result = PublicHttpxRunner(args.state).run_once(args.target)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "nuclei-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this passive Nuclei review")
        try:
            result = PublicNucleiRunner(args.state).run_once(args.candidate)
        except (KeyError, OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "query-validate-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for three read-only query probes")
        try:
            result = PublicQueryValidationRunner(args.state).run_once(
                args.candidate, parameter=args.parameter, control=args.control,
                syntax="'" + ")" * args.close_parens,
            )
        except (KeyError, OSError, RuntimeError, ValueError, httpx.HTTPError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "dom-xss-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this bounded browser canary")
        try:
            result = PublicDomXssRunner(args.state).run_once(
                args.candidate, client_route=args.client_route, parameter=args.parameter,
            )
        except (KeyError, OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "owned-idor-once":
        if not args.confirm_permission or not args.confirm_owned_accounts:
            parser.error("Confirm permission and ownership of both account tokens")
        try:
            result = PublicOwnedIdorRunner(args.state).run_once(
                args.candidate, owned_url=args.owned_url,
                account_a_token_file=args.account_a_token_file,
                account_b_token_file=args.account_b_token_file,
                confirmed_owned_accounts=True,
            )
        except (KeyError, OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "vulnx-once":
        if not args.confirm_permission or not args.confirm_provider_query:
            parser.error("Confirm permission and third-party CVE provider query")
        try:
            result = PublicVulnxRunner(args.state).run_once(args.candidate, args.cve)
        except (KeyError, OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "katana-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this Katana snapshot run")
        try:
            result = PublicKatanaRunner(args.state).run_once(args.target)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.error(str(exc))
        try:
            handoff = PublicToolCandidatePromoter(args.state).promote(result["run_id"])
        except (KeyError, OSError, ValueError) as exc:
            parser.error(f"Tool run saved; candidate promotion can be retried: {exc}")
        print(json.dumps({"tool_run": result, "candidate_handoff": handoff}, sort_keys=True))
        return 0
    if args.command == "script-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this active JavaScript probe")
        try:
            result = PublicScriptRunner(args.state).run_once(
                args.target, max_requests=args.max_requests,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
        try:
            handoff = PublicToolCandidatePromoter(args.state).promote(result["run_id"])
        except (KeyError, OSError, ValueError) as exc:
            parser.error(f"Tool run saved; candidate promotion can be retried: {exc}")
        print(json.dumps({"tool_run": result, "candidate_handoff": handoff}, sort_keys=True))
        return 0
    if args.command == "baseline-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this active baseline/control run")
        try:
            result = PublicBaselineRunner(args.state).run_once(args.candidate)
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "browser-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this browser evidence run")
        try:
            result = PublicBrowserRunner(args.state).run_once(
                args.candidate, max_requests=args.max_requests,
                cookie_state=args.cookie_state,
                confirmed_owned_account=args.confirm_owned_account,
            )
        except (KeyError, OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "interactsh-once":
        if not args.confirm_permission or not args.confirm_provider_query:
            parser.error("Confirm permission and Interactsh provider disclosure")
        try:
            result = PublicInteractshRunner(args.state).run_once(
                args.candidate, parameter=args.parameter, server_url=args.server,
                confirmed_provider_query=True, poll_seconds=args.poll_seconds,
            )
        except (KeyError, OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "burp-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this active Burp replay")
        try:
            result = PublicAutomatedBurpRunner(args.state).run_once(
                args.candidate, proxy=args.proxy,
            )
        except (KeyError, OSError, RuntimeError, ValueError, httpx.HTTPError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "burp-export":
        if not args.confirm_permission:
            parser.error("Confirm permission for manual Burp replay of this saved candidate")
        try:
            result = PublicBurpHandoff(args.state).export(args.candidate)
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.command == "burp-import":
        try:
            result = PublicBurpHandoff(args.state).import_result(args.candidate, args.file)
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.command == "proof-export":
        if not args.confirm_permission:
            parser.error("Confirm permission for external proof review")
        try:
            result = PublicProofHandoff(args.state).export(
                args.candidate, args.tool, parameter=args.parameter,
            )
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.command == "proof-once":
        if not args.confirm_permission:
            parser.error("Confirm permission for this active proof scan")
        try:
            result = PublicAutomatedProofRunner(args.state).run_once(
                args.candidate, tool=args.tool, parameter=args.parameter,
                xssfinder_path=args.xssfinder_path, timeout=args.timeout,
            )
        except (KeyError, OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps({"tool_run": result}, sort_keys=True))
        return 0
    if args.command == "proof-import":
        try:
            result = PublicProofHandoff(args.state).import_result(
                args.candidate, args.tool, args.file,
            )
        except (KeyError, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, sort_keys=True))
        return 0
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if not credentials.is_configured():
        parser.error("MCP access key is not configured; run init first")
    import uvicorn

    store = CandidateStore(args.state / "candidates")
    setup = PublicSetupStore(args.state)
    try:
        app = build_http_app(store, credentials, setup, external_origin=args.external_origin)
    except ValueError as exc:
        parser.error(str(exc))
    uvicorn.run(
        app, host="127.0.0.1", port=args.port, log_level="warning",
        proxy_headers=True, forwarded_allow_ips="127.0.0.1",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
