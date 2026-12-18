"""Interactive first-run setup for the portable, scope-bounded watch package."""

from __future__ import annotations

from typing import Any, Callable

from goblin_core.mcp_credentials import McpCredentialStore
from goblin_core.public_setup import PublicSetupStore, validate_setup
from goblin_core.scope import canonical_target_urls

Prompt = Callable[[str], str]
Output = Callable[[str], None]


def _scope_entries(prompt: Prompt, *, label: str, required: bool) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    while len(entries) < 64:
        value = prompt(f"{label} host, IP, or CIDR (blank to finish): ").strip()
        if not value:
            break
        if len(value) > 253:
            raise ValueError("Scope host is too long")
        scheme = prompt("  Scheme [https]: ").strip() or "https"
        raw_port = prompt("  Port [default]: ").strip()
        if raw_port and not raw_port.isdecimal():
            raise ValueError("Scope port must be a number")
        path = prompt("  Path prefix [/]: ").strip() or "/"
        entry: dict[str, Any] = {
            "cidr" if "/" in value else "host": value,
            "scheme": scheme,
            "path": path,
        }
        if raw_port:
            entry["port"] = int(raw_port)
        canonical_target_urls(entry)
        entries.append(entry)
    if required and not entries:
        raise ValueError("At least one explicit authorized target is required")
    return entries


def _number(prompt: Prompt, label: str, default: int) -> int:
    raw = prompt(f"{label} [{default}]: ").strip()
    if not raw:
        return default
    if not raw.isdecimal():
        raise ValueError(f"{label} must be a positive integer")
    return int(raw)


def _model(prompt: Prompt) -> dict[str, str]:
    choice = prompt("Model lane [external_mcp/ollama_native/openai_compat] (external_mcp): ").strip()
    choice = choice or "external_mcp"
    if choice == "external_mcp":
        return {"provider": choice}
    if choice == "ollama_native":
        return {
            "provider": choice,
            "base_url": prompt("  Ollama base URL [http://127.0.0.1:11434]: ").strip()
            or "http://127.0.0.1:11434",
            "model_name": prompt("  Local model name: ").strip(),
        }
    if choice == "openai_compat":
        return {
            "provider": choice,
            "base_url": prompt("  Hosted HTTPS base URL: ").strip(),
            "model_name": prompt("  Hosted model name: ").strip(),
            "api_key_env": prompt("  API key environment variable name: ").strip(),
        }
    raise ValueError("Unsupported model lane")


def run_wizard(
    setup: PublicSetupStore,
    credentials: McpCredentialStore,
    *,
    prompt: Prompt,
    output: Output,
) -> dict[str, Any]:
    """Save only after validation and the operator's exact authorization assertion."""
    output("Goblin portable first-run setup")
    output("Supply only targets for which you have explicit testing permission.")
    reference = prompt("Optional permission note for your records [blank]: ").strip()
    targets = _scope_entries(prompt, label="Target", required=True)
    exclusions = _scope_entries(prompt, label="Exclusion", required=False)
    expanded = sum(len(canonical_target_urls(item)) for item in targets)
    content_choice = prompt("Hash up to 64 KiB of complete GET content instead of HEAD metadata? [no]: ").strip().lower()
    if content_choice not in {"", "n", "no", "y", "yes"}:
        raise ValueError("Watch content choice must be yes or no")
    source = {
        "schema_version": 1,
        "watch_content": content_choice in {"y", "yes"},
        "targets": targets,
        "exclusions": exclusions,
        **({"authorization_reference": reference} if reference else {}),
        "interval_seconds": _number(prompt, "Watch interval in seconds", 3600),
        "max_requests_per_cycle": _number(
            prompt, "Maximum requests per cycle", min(64, max(1, expanded)),
        ),
        "model": _model(prompt),
    }
    config = validate_setup(source)
    if credentials.is_configured() and not credentials.token_path.is_file():
        raise ValueError("Active MCP key file is missing; run rotate to issue a new client key")
    output("Targets: " + ", ".join(config["target_urls"]))
    output("Exclusions: " + (", ".join(config["excluded_urls"]) or "none"))
    output(
        f"Cadence: {config['interval_seconds']}s; requests/cycle: "
        f"{config['max_requests_per_cycle']}; watch: "
        f"{'bounded GET digest' if config.get('watch_content') else 'HEAD metadata'}; "
        f"model: {config['model']['provider']}"
    )
    output("Confirm you have permission to test every target you supplied.")
    if prompt("Type YES to save this setup: ").strip().lower() not in {"yes", "authorize"}:
        raise ValueError("Permission was not confirmed; no configuration or key was saved")
    record = setup.save(source, confirmed_authorized=True)
    if not credentials.is_configured():
        credentials.rotate()
    output(f"Setup saved. Revision: {record['fingerprint']}")
    output(f"MCP key file: {credentials.token_path}")
    output("MCP URL on this host: http://127.0.0.1:8766/mcp")
    output("The MCP key is separate from any model-provider key; keep it private.")
    return record
