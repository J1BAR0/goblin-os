# Goblin OS 2.0 — local-first operator workstation

**Your targets. Your model. Your evidence. One reviewable run trail.**

Goblin turns a bounded watch into candidate evidence, a next hypothesis, and
an owner-reviewed tool run. Enter exact IPs or domains, choose a request budget,
and see what actually happened in the Operations scene and live Run audit.
Ask freeform questions in the Operator terminal using a configured local
Ollama model or hosted model; the model never gains permission to execute a
target. A model-neutral MCP endpoint lets other clients use the same saved
candidate and experiment ledger.

## A Windows workstation with Linux execution

The tested laptop layout uses Windows for the browser and private Tailscale
HTTPS route, while the Python runtime and tool adapters run inside WSL.
Ollama can run on the same machine or a trusted tailnet node; the tested
terminal used local Qwen 2.5 through Ollama. For the full proof-tool sandbox,
use Linux or WSL 2. The tested WSL 1 laptop runs setup, watch, panel, and MCP,
but is not a proof sandbox. Native Windows Python is not yet supported because
the core uses POSIX file locks.

Tailscale Serve can expose the owner panel privately over HTTPS. A
[Mullvad exit node](https://tailscale.com/docs/features/exit-nodes/mullvad-exit-nodes)
is an optional, separately configured egress choice; Goblin does not require
or manage it. The standalone MIT export contains no private programs,
sessions, findings, credentials, or research corpus.

See the [detailed guide](docs/USER_GUIDE.md) for setup and tool limits, and the
[real-target acceptance](docs/ACCEPTANCE.md) for the local Qwen → browser → Burp
finding trail and its [document exposure report](docs/EXAMPLE_REPORT.md), plus
[SQL query validation](docs/ACCEPTANCE.md#second-finding-read-only-sql-query-filter-bypass)
and the [SQL report](docs/EXAMPLE_SQLI_REPORT.md). The same local fixture also
produced [DOM XSS](docs/EXAMPLE_XSS_REPORT.md) and
[owned-account IDOR](docs/EXAMPLE_IDOR_REPORT.md) reports. Read the
[combined engagement report](docs/EXAMPLE_ENGAGEMENT_REPORT.md) for the full
saved attack chains and their limits.

## First run: Linux Compose

From this directory with Docker Compose installed:

~~~bash
docker compose build
docker compose --profile operator run --rm --no-deps -it panel panel-password
docker compose --profile operator up -d panel
~~~

Open http://127.0.0.1:8767/login. Sign in, choose **Setup**, enter one
authorized IP or domain per line, set exclusions and limits, and confirm
permission. The first saved setup displays a revocable MCP key once.
Then start the watch and MCP services:

~~~bash
docker compose --profile operator up -d
~~~

The panel has an **Operator terminal** for the configured local Ollama or
hosted model, plus a **Run audit** showing only actual watch and tool records.
Select a candidate and request one bounded next hypothesis; Goblin saves it
for owner review. After a reviewed tool result is recorded, the next
hypothesis sees that outcome. Candidate detail ranks model-ready next lanes
against saved evidence, exact roots, and budgets. **Findings** offers a full
Markdown attack-chain report once an owner-valid review has saved proof
evidence. No model chat or proposal executes a target. An
external MCP host can use the same candidate and experiment ledger.

The panel binds to loopback. The MCP endpoint is
http://127.0.0.1:8766/mcp and requires the separate bearer key. For remote
owner access, use TLS with exact Host and Origin settings. The
[guide](docs/USER_GUIDE.md#https-proxy-route-for-the-owner-panel) describes
a tested private Tailscale route.

## Direct install and Windows

Python 3.11 or newer on Linux can install the server extra:

~~~bash
python3 -m venv .venv
.venv/bin/python -m pip install '.[server]'
.venv/bin/goblin-public panel-password
.venv/bin/goblin-public panel --port 8767
~~~

Start watch-loop and serve in separate terminals after saving setup. On
Windows, run these commands inside WSL. The tested laptop path uses Kali
WSL 1; native Windows Python is unsupported because Goblin uses POSIX file
locks. See the [Windows guide](docs/USER_GUIDE.md#windows-installation-through-wsl)
for durable state, startup, and tailnet HTTPS.

## Operator flow and limits

Saved target and exclusions -> bounded watch -> candidate and artifacts ->
baseline/control -> optional Playwright context -> narrowed, owner-approved
proof adapter -> owner review and memory.

The default watch uses HEAD and follows no redirects. Content watching makes
one bounded GET per selected URL only after explicit opt-in. Setup accepts exact IPs, domains, and short
lists; /24 ranges are rejected. No curated program list or model permission
to execute exists. Basic watching works without a model.

The 17-tool manifest includes 16 reviewed owner-dispatch adapters and a
direct VulnX CVE lookup. Separate owner-only proof commands provide three-read
SQL query validation, a bounded Playwright DOM canary, and a four-read
owned-account object comparison. Nuclei performs one network-isolated, bounded passive
response review with vetted templates and persists only match metadata. Burp, Dalfox, XSSFinder, Ghauri, and Interactsh
run only after saved baseline and browser context. The owner approves an exact
candidate plan, then dispatches it locally. A scoped gateway caps target
requests and blocks redirects, other methods, other paths, and extra
parameters. The scanner subprocesses have no direct network access. Burp
requires the owner's local Burp Proxy; the other tools are optional external
installs under their own licenses. See [proof setup and limits](docs/USER_GUIDE.md#automated-proof-adapters).

## Synthetic preview

The single Goblin wears a pointy hat and ears, strikes each skeleton, then
jumps over it during recorded watch or tool work. Labels come from persisted
outcomes. Reduced-motion users get a still scene.

![Synthetic Operations panel](screenshots/operations-desktop.png)

![Synthetic mobile Setup panel](screenshots/setup-mobile.png)

![Synthetic Operator terminal](screenshots/terminal-desktop.png)

![Synthetic mobile Operator terminal](screenshots/terminal-mobile.png)

![Synthetic Run audit](screenshots/run-audit-desktop.png)

## License and support

Goblin source is [MIT](LICENSE). Forks are welcome. No maintenance schedule
is promised. Use only targets you are authorized to test.
