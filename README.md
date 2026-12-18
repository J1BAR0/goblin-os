# Goblin 2.0 public edition

Goblin is a local-first operator console for authorized hunting. Enter your
own IPs or domains, exclusions, watch interval, and request budget. A bounded
watch turns changes into replayable candidates and evidence for owner review.
The model-neutral MCP endpoint lets a local or hosted model propose a next
step; the owner controls execution. This standalone MIT export contains no
private Goblin programs, sessions, findings, credentials, or research corpus.

See the [detailed guide](docs/USER_GUIDE.md) for commands, safety boundaries,
MCP clients, HTTPS, Windows WSL, and tool-specific limits.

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
direct VulnX CVE lookup. Burp, Dalfox, XSSFinder, Ghauri, and Interactsh
run only after saved baseline and browser context. The owner approves an exact
candidate plan, then dispatches it locally. A scoped gateway caps target
requests and blocks redirects, other methods, other paths, and extra
parameters. The scanner subprocesses have no direct network access. Burp
requires the owner's local Burp Proxy; the other tools are optional external
installs under their own licenses. See [proof setup and limits](docs/USER_GUIDE.md#automated-proof-adapters).

## Synthetic preview

The live Goblin runs, jumps, and swings through repeating skeleton
checkpoints while a saved loop is active. Labels come from persisted
outcomes. Reduced-motion users get a still scene.

![Synthetic Operations panel](screenshots/operations-desktop.png)

![Synthetic mobile Setup panel](screenshots/setup-mobile.png)

## License and support

Goblin source is [MIT](LICENSE). Forks are welcome. No maintenance schedule
is promised. Use only targets you are authorized to test.
