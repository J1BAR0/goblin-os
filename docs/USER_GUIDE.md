# Goblin 2.0 detailed guide

Goblin is one operator workspace for a local model, bounded Linux tools,
and evidence you can replay. On a Windows workstation, the owner uses the
browser while WSL runs the Python core and tool adapters. Tailscale Serve can
provide private HTTPS; a local Ollama model can answer freeform questions,
propose one bounded plan, and call an owner-approved experiment through MCP in
the terminal. The model-neutral MCP endpoint keeps other clients on the same
candidate and experiment ledger. Targets and limits come only from the owner.
This standalone MIT export contains no private application data or credentials.

## Synthetic interface preview

These screenshots use only reserved synthetic target names and saved demo
outcomes. The desktop Operations view shows one pointy-hatted Goblin scene with an active
synthetic watch and saved tool checkpoints; the mobile Setup view shows the domain/IP list and
budget inputs. In the live panel, the Goblin runs and clears a repeating
skeleton lane while a watch or tool run is active. Motion is illustrative;
checkpoint labels always come from saved results. Reduced-motion settings
show the same scene without animation.

![Synthetic Goblin Operations panel](../screenshots/operations-desktop.png)

![Synthetic mobile Goblin Setup panel](../screenshots/setup-mobile.png)

![Synthetic Operator terminal](../screenshots/terminal-desktop.png)

![Synthetic mobile Operator terminal](../screenshots/terminal-mobile.png)

![Synthetic Run audit](../screenshots/run-audit-desktop.png)

## First-run setup record

Create a JSON setup file with your own domain, IP, or short target list,
optional exclusions, request budget, cadence, and model lane. The supplied
targets define the public edition's execution boundary; no private program
record or authorization-reference field is required. This example uses the
reserved synthetic `example.test` domain; replace it with targets you have
permission to test before running a watch or discovery command:

```json
{
  "schema_version": 1,
  "targets": [{"host": "example.test", "path": "/api"}],
  "exclusions": [{"host": "example.test", "path": "/api/private"}],
  "interval_seconds": 3600,
  "max_requests_per_cycle": 1,
  "model": {"provider": "external_mcp"}
}
```

The model can instead be `ollama_native` with `base_url` and `model_name`, or
`openai_compat` with an HTTPS `base_url`, `model_name`, and `api_key_env` name.
The provider key value stays outside this file. The setup command requires an
explicit permission confirmation, validates and normalizes targets and
exclusions, caps CIDR expansion and per-cycle requests, and saves owner-only revisioned
state. The optional top-level `"watch_content": true` replaces each scheduled
HEAD with one GET of the same exact configured URL. It hashes only a complete
identity-encoded 200 body of at most 64 KiB and never persists body bytes.
Without this opt-in, watching remains HEAD-only. Changing modes creates a new
setup revision and baseline. `goblin-public show-setup` prints a compact
summary. This setup record
makes no target request and does not grant execution by itself; each MCP action also needs a saved owner-approved plan and explicit model execution grant.

## Interactive first-run setup

Run `goblin-public wizard` on a terminal to enter host/IP targets and
optional small CIDR entries or exclusions, watch cadence and request budget,
HEAD or bounded-content watch mode, and a model lane. An optional permission
note is available for your own records. The wizard validates the same revisioned
setup contract as `setup --file`, shows the normalized target list, and requires
a `YES` permission confirmation before saving. It creates a revocable owner-only MCP
key if none exists and prints its file path and local MCP URL; repeating the
wizard preserves an existing client key. A rejected or invalid setup saves
neither configuration nor a key. The wizard asks for a hosted provider's
environment variable name, never its key value. A local Ollama model can be
chosen here. The built-in terminal can call the local Goblin MCP service after
owner review; an external MCP-capable host can use the same
bearer-protected service.

For Linux Compose, run `docker compose run --rm --no-deps -it mcp wizard`
after `docker compose build`, then `docker compose up -d`. This terminal
flow remains available. The browser setup below covers the same validated
scope record. Browser capture and proof adapters use owner CLI commands, with
their saved metadata shown in the review panel.

## Local operator review panel

The owner panel has Operations, Operator terminal, Run audit, Targets,
Candidates, Investigations, Findings, and System views. It projects confirmed
scope, watch cycles, executed tool runs, candidate evidence, experiment plans,
and MCP connection status from the portable stores. The run audit refreshes
every 15 seconds and distinguishes available adapters from executed runs. It
shows a Burp replay only when a Burp result was actually recorded; a timed-out
watch with no candidate remains a timed-out watch, not a finding.

The panel has a separate owner password and short-lived browser session. A
new MCP key appears only in the first successful setup response; later views
show connection status without the key value. A signed-in owner can add bounded
review notes and classified outcomes to a candidate. Each is recorded after
event and artifact integrity checks. Candidate detail shows proof gaps and
artifact metadata, never raw artifact bodies. Candidate detail ranks the
model-ready next lanes by saved evidence, exact target shape, and request
budget. Findings lists owner-validated candidates with their latest
validation state and review rationale. When the review basis includes a
saved proof observation, Candidate and Findings offer a full Markdown
attack-chain report. It traces completed model plans to exact run IDs and
request counts, then includes observed status and body digests, reproduction,
impact, remediation, and every reviewed artifact hash. An owner should check
the report against the saved artifacts before external submission. Historical
reports remain available after a later target-list revision. Investigation
timelines verify saved events and artifact digests before showing metadata.

In Operator terminal, select a saved candidate or the runtime overview and
ask a freeform question. The configured local Ollama or hosted model returns
a real answer in one scrolling owner-only terminal viewport. The terminal is
a conversation surface, not a fixed command parser. The model receives compact saved context,
not raw response bodies. Suggest next hypothesis asks the same configured
model for one scoped plan. The plan enters the existing PROPOSED ledger. The
owner must review its exact target, tool, and budgets and grant model MCP
execution. Neither chat nor suggestion sends target requests. Select that
approved plan in the terminal and choose Continue approved step. The model
may issue one native goblin_execute_experiment tool call with only that saved
ID through local MCP; the ledger rechecks scope and writes the attempt and
run audit. If the model declines or changes the arguments, no target request
is sent. Keep the local MCP service running alongside the panel. The
transcript stays inside a fixed scrolling viewport, with saved plans in a
collapsed review drawer. After a plan is recorded or rejected, another
suggestion sees the prior status and bounded result signal. Unresolved plans
block another suggestion. With external_mcp, use an MCP-capable client to
call Goblin's proposal tools; the built-in terminal needs a local or hosted
model selected in Setup. The panel always binds to loopback. An explicit HTTPS
proxy origin enables owner access through a separate TLS reverse proxy.

For a direct install, first set a password of at least 16 characters in a
terminal, then start the panel:

```bash
goblin-public panel-password
goblin-public panel --port 8767
```

Open `http://127.0.0.1:8767/login`, sign in, and choose **Setup**. Enter
one domain or IP per line, optional full HTTP(S) URLs for a path or
non-default port, exclusions, watch interval, per-cycle request budget, and
external MCP, local Ollama, or hosted OpenAI-compatible model lane. Bare
domains/IPs use the HTTPS root. For a small explicit IP range, use
`cidr:192.0.2.0/28 /api`; custom CIDR scheme/port uses
`cidr:192.0.2.0/28 https 8443 /api`. CIDR entries may cover at most sixteen
addresses, so a /24 is rejected. Check the permission box to save. Invalid or unconfirmed setup saves no
configuration or MCP key. First setup creates an MCP key and shows it in that
authenticated response only; copy it into your MCP host. Later saves preserve
the key. The hosted field accepts an environment variable name, not a key
value. The panel password is distinct from the MCP and model-provider keys;
changing it invalidates earlier browser sessions.

For Linux Compose, build the image, create the panel password interactively,
then start the panel before watch and MCP:

```bash
docker compose build
docker compose --profile operator run --rm --no-deps -it panel panel-password
docker compose --profile operator up -d panel
```

Open the same loopback login URL and complete **Setup**. Then start the watch
and MCP services with `docker compose --profile operator up -d`. The
`operator` profile leaves the default two-service installation available.
The setup form changes only validated owner state. The terminal proposes
bounded work; the owner CLI remains the execution lane for approved adapters.

## HTTPS proxy route for the owner panel

The panel listens only on 127.0.0.1. To use a separately configured TLS
reverse proxy, set the exact public HTTPS origin before starting the panel:

    goblin-public panel --external-origin https://goblin.example.test:8443

For Compose, set GOBLIN_PUBLIC_PANEL_ORIGIN to the same exact origin and
start the operator profile. Set GOBLIN_PUBLIC_MCP_ORIGIN separately when the
same proxy also forwards /mcp to the local MCP port. The panel then shows
that external HTTPS MCP URL in Setup and System. If only the panel origin is
set, it labels the MCP URL as local and explains that a remote client cannot
reach it. The proxy must terminate TLS, preserve the browser's Host header,
and forward only the intended paths to the local panel and MCP ports. The panel
does not trust forwarded protocol headers. The configured Host and Origin
must match; an unknown Host returns 421 and a cross-origin form returns 403.
Browser sessions issued through the external Host carry Secure, HttpOnly,
and SameSite=Strict cookies. The default configuration still accepts only
loopback Hosts and HTTP loopback Origins.

Independent private tailnet HTTPS acceptance verified owner login, the
review panel, Secure session cookies, wrong Host and Origin denial,
authenticated MCP calls, and key rotation and revocation. The installed
public laptop route also recovered after a controlled service restart.
This package does not install a proxy, certificate, or remote access policy.
Review tailnet grants before enabling a persistent remote route.

## Watch observations to candidates

An authorized operator or a separate bounded watcher can supply a JSON Lines
file of status observations. Each line contains only an absolute HTTP(S)
`endpoint` and `http_status` (100–599 or `null`):

```json
{"endpoint":"https://example.test/api/health","http_status":200}
```

```bash
goblin-public ingest --file observations.jsonl
```

The endpoint must fit the confirmed setup scope and exclusions. Operator-supplied
status lines cannot assert response-validator evidence. The command
accepts at most the configured per-cycle count and creates a baseline on first
sight. Repeating an observation is a no-op; a status transition creates one
candidate with a persisted transition artifact and source lineage. The state
survives restarts, a failed state write can be retried, and changing the setup
archives the old baseline. A transition is a review lead, not vulnerability
proof. Ingestion makes no target requests. Supply observations only from an
authorized, budgeted collection process. `goblin-public watch-once` can collect
the configured root URLs itself, as described below; other authorized collectors
may still provide observations through `ingest`.

## One bounded watch cycle

After confirming the setup record, run:

```bash
goblin-public watch-once
```

This command probes only the normalized configured target URLs. It rechecks the
current setup and exclusions before each request and after each response, sends
HEAD by default (or one GET per target when bounded content watching was
explicitly enabled), waits at least one second between requests, uses a
five-second socket timeout and verified TLS, and never follows redirects or
ambient proxies. Each hostname is resolved once per request and must have only
public unicast answers; the connection uses a checked numeric address while
retaining the original Host header and TLS server name. For an authorized
private or loopback destination, configure an explicit IP/CIDR target.
Link-local, multicast, unspecified, and reserved literal addresses other
than loopback are refused. A setup revision waits for an in-flight request or
status-artifact commit to finish; the watcher rechecks scope before any next
request and stops if authority changed.
A successful HEAD also hashes ETag and Last-Modified when supplied. Goblin stores
only the digest, never raw header values. A changed digest is held as pending;
if the same new digest appears on the next scheduled cycle with unchanged
status, Goblin creates one metadata-diff candidate and a replayable validation
round. A reverting or absent validator clears the pending diff.
In the opt-in GET mode, Goblin reads at most 65,537 bytes, retains a digest
only when the complete body is at most 64 KiB, and discards the body. Larger,
compressed, non-200, timed-out, or incomplete responses have no content digest.
A content digest change needs the same two-cycle confirmation, then creates a
replayable content-diff artifact and validation round. For a small valid
JSON response, Goblin also compares bounded field paths and types, showing
added or removed structure in the candidate detail. Scalar response values
are never saved. If paths and types stay the same, Goblin reports only that
the digest changed; it does not claim which values or array elements
changed. Unsupported, oversized, or deeply nested JSON keeps the digest-only
path. A reverting digest cancels pending work. These
changes are review leads, not vulnerability proof.

A list may contain up to 64 target URLs. When the per-cycle budget is smaller
than the list, watch cycles rotate through targets using a durable cursor, even
across restarts. One cycle makes at most `max_requests_per_cycle` requests.
The durable cycle lock enforces `interval_seconds` between scheduled and CLI
`watch-once` starts across processes and restarts. An explicit owner
**Hunt now** click bypasses that wait for one cycle and resets the deadline. It records only status or transport failure (`null`), then applies
the same persistent baseline/transition rules as `ingest`. A later scheduled
request for a changed target records one follow-up artifact and validation round.
A repeated known status stays open for review; a changed-again or unknown status
makes the prior lead inconclusive. The follow-up is linked to the original
transition and uses no request beyond the scheduled cycle budget. Subsequent
unchanged cycles are no-ops. It does not crawl, discover routes, run scanners,
or produce vulnerability proof. Schedule later cycles only within your
authorization; this command does not schedule itself.

## Hunt now from the owner panel

After saving setup, open **Operations** and click **Hunt now**. The owner-only
POST starts one background watch cycle immediately, even when the scheduled
interval has not elapsed. It still uses the exact saved roots, exclusions,
rotation cursor, HEAD or explicitly enabled bounded GET mode, request cap,
scope rechecks, and cross-process lock. The cycle resets the next scheduled
deadline to its start time plus the configured interval. A second click while
a manual cycle is running is rejected. Operations refreshes its persisted
checkpoints, and Run audit marks the completed row **Owner launch**.

The button launches a watch cycle, not every scanner or a model-approved
proof chain. Candidate review and tactical adapters stay separate owner
actions. An unavailable target produces an unknown-status audit entry rather
than a fabricated finding. If setup is missing, the panel sends the owner
to the setup wizard.

## Recurring bounded watch

Run a foreground scheduler after saving the authorized setup:

```bash
goblin-public watch-loop
```

The loop reads the durable next-allowed deadline, waits for the configured
cadence, and runs the same scoped configured cycle as `watch-once`. It reloads
the confirmed setup before each cycle and rechecks it at each request
boundary. Its cap is still `max_requests_per_cycle`; another process cannot
claim an extra cycle during the wait. Each completed cycle prints one JSON
summary to standard output. An invalid setup or watch state stops the process
with an error. Use `--cycles 1` for a one-cycle acceptance run; otherwise the
loop continues until stopped. Each reserved cycle writes a durable row in
the portable SQLite ledger with its start, terminal summary or failure type.
A process loss leaves a running row that the next cycle marks interrupted;
the goblin_status MCP tool returns the latest compact cycle state without
exposing the raw failure message. Run the loop under a process supervisor
for restart after host reboot; the Linux Compose path below provides one.

## Explicit bounded RustScan and ffuf discovery

Install RustScan and ffuf separately on the host, then select an exact saved
root target for one active discovery run:

```bash
goblin-public discover-once --target https://example.test/ --confirm-permission
```

This command requires a saved root host/IP target and explicit permission for
the run. It pins a checked DNS address (or uses the supplied literal IP), holds
the setup revision lock, and runs RustScan first on four default TCP ports
(80, 443, 8080, 8443), one connection at a time, without Nmap or scripts.
ffuf then requests six simple routes at at most two requests per second with
one worker. It does not follow redirects, recurse, calibrate, use ambient
proxies, or keep response bodies. Use repeated `--port` options to select up
to 16 ports and repeated `--word` options for up to 32 simple route names.
Excluded routes never reach ffuf. The selected port count plus allowed ffuf
route count must fit the saved per-cycle request budget. A non-root path-only target cannot authorize
host port discovery; add a bare domain/IP root if that is within your permission.
A cross-process lock prevents overlapping discovery loops, and a durable
one-minute cooldown limits retries even across process restarts. Each tool
start, completion, or failure is stored in the owner-only ledger; only bounded
ports, route URLs, and status codes are retained. The Operations
panel shows those saved checkpoints. Completed ffuf route matches also create up
to eight bounded review candidates automatically. Each gets a saved route
observation artifact and initial validation round; no extra target request is
made. The route is a lead, not vulnerability proof. Additional saved matches
can be promoted eight at a time with
`goblin-public promote-tool-run --run-id tool-... --offset 8`. Replaying the
same run does not duplicate a candidate or validation round. The promotion command does not run automatically from the watcher or MCP; an owner-granted MCP ffuf or archive run can invoke the bounded candidate handoff.

The Goblin source is MIT. [RustScan is GPL-3.0-only](https://docs.rs/crate/rustscan/2.4.1/source/Cargo.toml.orig)
and [ffuf is MIT](https://github.com/ffuf/ffuf/blob/master/LICENSE); their
binaries are external dependencies, not part of this MIT source export or
the current base container image. A future complete toolchain must preserve
each external tool's own license and installation requirements.

## Passive subdomain inventory

A separately installed Subfinder binary can query one fixed certificate
transparency provider for an exact saved root domain:

```bash
goblin-public inventory-once --target https://example.test/ \
  --confirm-permission --confirm-provider-query
```

This discloses the saved root domain to crt.sh. Goblin limits the provider
rate and process time, uses empty private tool configuration files, saves at
most 32 normalized names, and records the run under the existing cooldown.
The query makes no target request. Discovered subdomains remain observations;
Goblin cannot probe one until the owner explicitly adds it to the saved
target list. An owner-reviewed `subfinder` proposal can use
`run-approved-experiment --confirm-permission --confirm-provider-query`
with a 40-second or larger budget. The plan counts one provider query.
The base public image does not yet install Subfinder.

## Exact DNS and HTTP inventory

Separately installed DNSx and ProjectDiscovery HTTPx binaries can observe one
owner-saved target at a time:

```bash
goblin-public resolve-once --target https://example.test/ \
  --confirm-permission --confirm-provider-query
goblin-public probe-once --target https://example.test/health \
  --confirm-permission
```

DNSx asks the configured resolver for one A record set for an exact saved
root domain. Its default public resolvers receive the domain, so the command
requires a separate disclosure acknowledgment. One attempt is limited to
one query per second and a 15-second process cap. Only up to 16 public
IPv4 answers are saved; no answer becomes a configured target automatically.
HTTPx makes one HEAD request to an address checked and pinned for the exact
saved URL. Scheme fallback, redirects, retries, ambient proxies, and body
retention are disabled. It saves only the HTTP status, pinned address, and up to eight technology
labels inferred from that HEAD response, not page content or vulnerability proof. Both paths share the durable
cooldown and tool-run ledger. Their approved owner-dispatched plans need a
20-second budget and one request or query. DNSx also needs the resolver
disclosure flag at dispatch. The base image does not install either binary.

## Offline passive Nuclei response review

Install Nuclei and Linux unshare separately on the host. For a saved
candidate, the owner can run:

    goblin-public nuclei-once --candidate watch-... --confirm-permission

Goblin makes one exact candidate-path GET through checked DNS pinning and
verified TLS. It does not follow redirects or send cookies. Only a textual
response of at most 8 KiB enters a temporary owner-only snapshot. Nuclei runs
three bundled, reviewed passive templates inside a network namespace with no
network access: Server and X-Powered-By header clues, plus a potential public
confidential-document marker requiring HTTP 200 and both confidential and
do-not-distribute text. This last match is a triage signal, not proof by itself.
The owner must inspect the body and record the outcome separately.

The temporary response and raw Nuclei output are deleted after the run; the
durable ledger keeps the status, response and body digests, and matched
template IDs. An approved model or MCP Nuclei proposal dispatches the same
one-request step with a 35-second minimum time budget. The shared one-minute
cooldown and saved request budget apply. Hosts without unprivileged network
namespaces cannot run this optional adapter. The base container image does
not bundle Nuclei or the broader unreviewed template corpus.

## Direct owner VulnX CVE context

A separately installed ProjectDiscovery VulnX binary can look up one CVE ID
that the owner associates with a saved candidate:

    goblin-public vulnx-once --candidate watch-... --cve CVE-2021-44228 --confirm-permission --confirm-provider-query

The command sends only the CVE ID to ProjectDiscovery's vulnerability data
provider. It sends no target URL, credentials, or candidate text. It uses an
empty temporary tool home, disables update checks, allows one query, and
stores only severity, CVSS/EPSS scores, four triage flags, and the CVE ID in a
replayable candidate artifact. Provider descriptions and raw output are
discarded. This is external context, not evidence that the candidate's asset
uses an affected product or version. The owner must confirm the third-party
query separately. The shared cooldown applies. A model can propose a plan with one uppercase
`cve_id`, one candidate URL, and one provider query; the owner must separately
approve MCP execution and the provider disclosure before model dispatch.
The built-in local model suggests this lane only when a saved candidate title or
owner note names the CVE. The base image does not bundle VulnX.

## Offline Katana first-page routes

Install Katana, Linux unshare and iproute2, and Python 3 separately on a
Linux host. Select one exact saved HTML URL:

    goblin-public katana-once --target https://example.test/app/ --confirm-permission

Goblin makes exactly one DNS-pinned, TLS-verified GET with no redirects,
credentials, or proxy. It caps the HTML body at 64 KiB and stores it only in
owner-only temporary scratch. Katana then crawls that snapshot through a
local HTTP server inside a no-network namespace. Child paths return local
404s; they are never fetched from the real target. Katana is limited to
depth one, one worker, one request per second, and a short duration. Goblin
keeps at most 32 canonical routes inside the selected saved path and its
exclusions, then promotes up to eight into replayable review candidates
without another target request. This is first-page route extraction, not a
live authenticated crawl or proof of vulnerability. An owner-approved
Katana plan can dispatch the same one-target-request adapter with a
35-second minimum budget. Hosts without unprivileged network namespaces
cannot run it; the base image does not bundle Katana.

## Bounded static JavaScript route hints

The built-in JS lane fetches one exact saved page and at most two same-origin,
first-party script files whose paths remain inside the saved target and
exclusions. It does not run page scripts or authenticate a browser:

```bash
goblin-public script-once --target https://example.test/ \
  --max-requests 2 --confirm-permission
```

The request count must fit the saved per-cycle budget. Each GET uses checked
DNS pinning, verified TLS, no redirects or proxies, a five-second timeout,
and a 64 KiB uncompressed body cap. Goblin never persists HTML or JavaScript
bodies. It saves script hashes and up to 32 simple same-origin route hints;
at most eight become review candidates per promotion pass, with no new
request. The shared cooldown prevents repeated loops. An owner-approved
`js` plan can dispatch this same adapter with a 25-second minimum budget.
This is static route discovery, not vulnerability proof. Browser context is
available separately after a baseline/control round.

## Optional archive history lookup

The GAU and Waybackurls collector command shapes are available as an
explicit public lookup for one saved root domain. Install the binaries
separately and run either tool or both:

```bash
goblin-public history-once --target https://example.test/ --tool waybackurls \
  --confirm-permission --confirm-archive-query
```

The archive providers receive the supplied domain. This lookup requires a
separate acknowledgment for that disclosure; it never starts from the watch
loop or MCP. Results are reduced to at most 64 unique URLs on the exact saved
scheme, host, port, and allowed path. Query values, other domains, subdomains,
excluded paths, raw stdout, and provider credentials are not retained. Each
selected tool has a 30-second process limit and shares the discovery lock and
one-minute cooldown. The number of provider queries must fit the saved
per-cycle request budget. A missing binary fails before a run starts; oversized output is recorded
as a failed run in the owner-only tool ledger. The current base image does not include
these third-party binaries. Synthetic command and scope tests and installed-container smoke have
passed. A user still needs the optional binaries and provider access.
Each completed archive run promotes at most eight exact-scope routes into the
same bounded candidate ledger without contacting those routes. Repeated
provider observations for one route attach another source artifact to the
same candidate. Use `promote-tool-run --run-id tool-... --offset 8` for later
pages of its saved route list.

## Candidate baseline/control check

After a watch or scoped tool route creates a candidate and saves its initial
validation round, run one exact candidate route against an invalid child path:

```bash
goblin-public baseline-once --candidate watch-... --confirm-permission
```

This uses two DNS-pinned, TLS-verified, redirect-free GET requests with a
one-second gap. Both URLs must remain inside the current saved target revision,
and setup needs a per-cycle request budget of at least two. The control path
stays below the candidate path, so an excluded path never becomes an implicit
request. The check records bounded status and body digests, a linked evidence
artifact, and a second candidate validation round. Equal or unavailable
responses remain inconclusive; a route difference is a review signal, not a
vulnerability finding. The command shares the discovery lock and one-minute
cooldown. It is not launched by the watcher; an owner-granted MCP execution can dispatch it.

## Bounded Playwright browser context

Install the optional browser extra and Chromium on a Linux host, or use a
preinstalled system Chromium:

```bash
python3 -m pip install '.[server,browser]'
python3 -m playwright install chromium
goblin-public browser-once --candidate watch-... --max-requests 4 --confirm-permission
```

The candidate needs a recorded baseline/control round. This step captures
unauthenticated browser context for the candidate URL. It routes each browser
HTTP request through a checked, DNS-pinned, TLS-verified GET transport and a
fail-closed browser proxy. It allows at most four requests within the saved
candidate's origin and path plus saved exclusions, even if other targets
are configured; failed fetch attempts also consume that cap.
It blocks POSTs, query URLs, external assets, redirect hops, downloads,
and service workers. Each response body is limited
to 64 KiB. The owner-only artifact records only the scoped request URLs,
statuses, resource types, body hashes, and block counts. Failed scoped
request URLs and error types are retained without raw error messages. It
stores no response bodies, cookies, or screenshots. A third validation round links that artifact.
It shares the one-minute action cooldown. A browser result is context, not
proof of a vulnerability. To use a cookie-based session from an account you
own, save a Playwright `storage_state` JSON file outside the repository,
restrict it to your user (`chmod 600` on Linux/WSL), then run:

```bash
goblin-public browser-once --candidate watch-... --max-requests 4 \
  --cookie-state /private/path/owned-state.json --confirm-owned-account --confirm-permission
```

Goblin reads only current cookies for the candidate's exact host, ignores
other hosts and local storage, and sends the cookie header only through its
pinned, verified GET transport. The cookie file stays in your control and
cookie names/values never enter Goblin artifacts or tool summaries. The
`authenticated` evidence flag means an owner cookie was sent; it does not
prove that the server accepted the session. Only one browser capture can be
recorded per candidate, so choose owned context before the first capture if
it is needed. The panel shows saved browser and proof evidence; capture and bounded
proof runs use owner CLI commands. The Linux public container installs system
Chromium and the pinned Playwright browser extra. Its isolated CI smoke
exercises real browser capture. Direct installs still need Chromium separately.
MIT covers Goblin source; Chromium and Playwright retain their own upstream
[Chromium license](https://chromium.googlesource.com/chromium/src/+/HEAD/LICENSE)
and [Playwright Python license](https://github.com/microsoft/playwright-python/blob/main/LICENSE).
The image also contains distribution packages and Python dependencies under
their respective notices.

## Three-request SQL query validation

For a candidate with saved baseline/control and browser context, an owner can
compare one ordinary query value, a malformed quote/parenthesis value, and a
balanced comment closure. This is a narrow read-only follow-up when a general
SQL scanner cannot finish within its cap:

~~~bash
goblin-public query-validate-once --candidate watch-... --parameter q --control orange --close-parens 2 --confirm-permission
~~~

Goblin sends exactly three GETs through the same DNS-pinned, TLS-verified
scoped gateway. It permits one saved candidate path and one selected
parameter, follows no redirects, and sends no cookies. The saved artifact
contains statuses, JSON result counts, SQL error markers, and body digests;
the response bodies are not retained. A positive differential still needs an
owner's explicit review. A full finding report identifies these three
requests and preserves an inconclusive scanner outcome as inconclusive.

## Bounded browser DOM XSS validation

After a saved baseline and Playwright context, the owner can test one
client-side route and parameter with an unpredictable, harmless alert canary:

~~~bash
goblin-public dom-xss-once --candidate watch-... --client-route /search --parameter q --confirm-permission
~~~

The candidate is an exact saved document URL; the fragment route is appended
locally in Chromium. Goblin pins the origin address, verifies TLS, and fulfills
up to 48 same-origin GETs through its own fetcher. It blocks redirects,
external origins, socket traffic, non-GET requests, cookies, and downloads.
Each resource is capped at 2 MiB and the run at 8 MiB. A page alert matching
the unpredictable canary is saved as a review signal, with request counts and
digests but no page bodies. The saved setup must allow at least eight requests;
modern SPAs may need a higher budget. Linux or WSL 2 with Playwright and
Chromium is required. The owner reviews the artifact before classifying it.

## Four-read owned-account object validation

When you control two accounts and two numeric objects under the same saved
route, keep each account's bearer token in a separate owner-only file
(mode 0600). After baseline and browser context on account B's object URL:

~~~bash
goblin-public owned-idor-once --candidate watch-... --owned-url https://example.test/rest/basket/6 --account-a-token-file /private/a.token --account-b-token-file /private/b.token --confirm-permission --confirm-owned-accounts
~~~

Goblin performs exactly four DNS-pinned, TLS-verified GETs: anonymous B,
account A's own object, account B's own object, and account A reading B's
object. It follows no redirects and sends no cookies. The narrowly supported
JSON shape has a `data` object with numeric `id` and `UserId`; a
positive signal requires anonymous denial, distinct owners, and the exact
cross-account body digest matching B's own response. Tokens and raw bodies
are never stored or printed. This is a read-only proof lane for accounts and
objects you own; setup or mutation of test accounts happens outside Goblin
only in a fixture you control. An owner review is required before a report.

## Automated proof adapters

After baseline/control and Playwright context, the local owner can run one
narrowed proof adapter for a reviewed candidate. The tool process cannot reach
the target directly: a separate network namespace permits only a loopback
bridge to Goblin's gateway. The gateway pins the saved target address, sends
GET or HEAD only, follows no redirects, and enforces the exact candidate
path, one selected query parameter, and the saved request cap. It stores
status and digests rather than raw scanner output. A signal remains a lead
for owner review, not a confirmed vulnerability.

On a direct Linux install, install `bubblewrap`, `socat`, `prlimit` (usually
from `util-linux`), and `python3-requests` for XSSFinder. User namespaces
must be available for `bwrap --unshare-net`. The Compose image includes
these packages, but whether its host permits nested user namespaces varies;
run proof commands on a direct Linux install if the sandbox cannot start.
The tested Windows WSL 1 path covers setup, watch, panel, and MCP; it is
not a supported proof sandbox. Use a Linux host or WSL 2 for these adapters.

Install the optional tools separately. Goblin does not bundle their binaries
or source. The reviewed Linux x86-64 versions are
[Dalfox 3.3.0](https://github.com/hahwul/dalfox/releases/tag/v3.3.0),
[Interactsh client 1.4.1](https://github.com/projectdiscovery/interactsh/releases/tag/v1.4.1),
[Ghauri 1.4.3 source](https://github.com/r0oth3x49/ghauri), and
[HikmatAsifli/xssFinder](https://github.com/HikmatAsifli/xssFinder).
Put `dalfox`, `ghauri`, and `interactsh-client` on `PATH`.
The Ghauri entry point may live in its own Python virtual environment.
Pass the XSSFinder checkout path with `--xssfinder-path`; Goblin checks
SHA-256 of the two source files its adapter calls and fails closed if they
change. The reviewed checkout is commit
`05b8bb470f7e3cf602e7a60e003e2e889240a118` with
`src/scanner.py` digest
`e49e284ef99bc4ede1f18b34e1ed135fd824b34b2c3780923064ce0d103ac96c`
and `src/payloads/xss_payloads.py` digest
`0d402b5dc1348cfc7bd7da182a11161eeeb8e5081a31b33262ed3862e5be1a70`.
The verified official Linux x86-64 archives have SHA-256
`26e979d0f681d280fcf5121b7e59396c5c495c161ffddf411e4baec9fae8bcb4`
for `dalfox-v3.3.0-linux-x86_64-musl.tar.gz` and
`1b7e2f1c2f61b36b8d3ce9857f0f338ad7dba47c32274465c77e868bcbc5eeeb`
for `interactsh-client_1.4.1_linux_amd64.zip`.
Burp is an owner-provided local Burp Proxy listener and is not distributed
with Goblin.

For a saved candidate with a selected `q` parameter:

~~~bash
goblin-public burp-once --candidate watch-... --proxy http://127.0.0.1:8080 --confirm-permission
goblin-public proof-once --candidate watch-... --tool dalfox --parameter q --confirm-permission
goblin-public proof-once --candidate watch-... --tool xssfinder --parameter q --xssfinder-path /path/to/xssFinder --confirm-permission
goblin-public proof-once --candidate watch-... --tool ghauri --parameter q --confirm-permission
goblin-public interactsh-once --candidate watch-... --parameter q --server https://oast.pro --confirm-permission --confirm-provider-query
~~~

Burp automatically replays the candidate and its invalid child through the
local proxy, two target GETs total. Dalfox accepts at most eight target
requests, XSSFinder four, and Ghauri twelve; each is further limited by
the saved setup budget. Ghauri may exhaust its budget before completing a
broad detection pass, in which case Goblin records `inconclusive`.
Interactsh registers one callback with the selected HTTPS provider, injects
its URL in one candidate GET, and polls for at most 30 seconds. Provider
confirmation is required because registration and callback metadata leave
your machine. It does not require a domain you own. The public Interactsh
provider can be replaced with an owner-operated HTTPS server.

A model or MCP client can propose a proof plan with one `parameter` string;
the local owner reviews and approves it before any dispatch. The plan's
request and time budgets are enforced again at execution. The owner CLI can
dispatch directly; a model can call `goblin_execute_experiment` after
the owner explicitly grants MCP execution for that exact plan. Burp's proxy
URL and XSSFinder's checkout path are server-side MCP options
(`GOBLIN_PUBLIC_BURP_PROXY` and `GOBLIN_PUBLIC_XSSFINDER_PATH`);
the model cannot set them. The MCP Interactsh server uses the fixed default
provider; use the owner CLI for a custom server.

## Manual proof fallback

The previous `burp-export` / `burp-import` and `proof-export` /
`proof-import` commands remain available when the optional binaries or
sandbox cannot run. They prepare owner-only, candidate-bound handoffs and
record owner-reported observations. External requests made outside Goblin
cannot be capped by its gateway and are labeled as owner reports.

## Operator review memory

After a candidate has at least one validation round, the signed-in owner can
record a classified outcome in the candidate panel: `VALID`, `DEAD`,
`INTERESTING_LATER`, or `NEEDS_PROOF`. A short rationale and the current
artifact IDs and round are saved as a replayable event. Later decisions append
new events without erasing earlier ones. These are owner classifications,
not automatically proven findings.

For local or hosted model proposals, Goblin includes only recent aggregate
outcome counts for the same broad candidate class and up to three tool names
from completed experiments on owner-valid reviews. It does not send prior
notes, candidate URLs, or evidence bodies to the model. Those counts are
weak prioritization hints; scope, request caps, and owner approval still
control any action. A latest `DEAD` outcome stops new model/MCP plans and
candidate baseline/browser actions until the owner records a new outcome.
Basic watching works without a model.

## Local MCP connection

From this package directory, install the server extra, save the setup record,
create an access key, and bind the MCP endpoint to loopback:

```bash
python3 -m pip install '.[server]'
goblin-public setup --file setup.json --confirm-authorized
goblin-public init
goblin-public serve --port 8766
```

The key is stored at `~/.local/share/goblin-os-core/auth/mcp-access-key` with
owner-only permissions. Configure an MCP client with the Streamable HTTP URL
`http://127.0.0.1:8766/mcp` and an `Authorization: Bearer <key>` header, using
the value from that file. `goblin-public rotate` replaces the key immediately;
`goblin-public revoke` disables access. The server refuses to start without a
configured key. It binds only to `127.0.0.1`; any remote connection needs a
separately configured HTTPS transport and access policy. A key placed in an MCP
client is distinct from Goblin's operator password and any model-provider key.

The MCP endpoint exposes nine tools. Seven read saved state or validate a
hypothesis; `goblin_propose_experiment` writes a bounded local review record;
`goblin_execute_experiment` dispatches one saved owner-granted plan.
`goblin_list_tool_agents` describes 18 registered tool lanes, including
VulnX with a structured CVE ID and separate provider consent. All 18 lanes share one
model-facing execution call rather than 18 separate MCP methods.
`goblin_validate_experiment` accepts a candidate ID, a registered
tool-agent name, a hypothesis, expected artifact, exact saved target URLs,
time/request budgets, and explicit expand/stop conditions. It checks the
current saved target revision and candidate boundary and returns a stable
fingerprint and honest adapter availability without saving or executing.
`goblin_propose_experiment` applies the same checks and persists one deduplicated
proposal. `goblin_list_experiments` and `goblin_get_experiment` show its status
and any linked run to a bearer-authorized MCP client. An MCP client cannot
approve a proposal. It can execute only a plan that separately received an
owner MCP execution grant; the call takes only `experiment_id`, not new
targets, tool arguments, or budgets.

For model-driven execution, open a saved plan from **Run audit** or a
candidate's **Experiment plans** in the password-protected panel. Review its
exact target, hypothesis, and budgets; select **Let the model execute this exact
plan once through MCP** and confirm the review. The local CLI grants the same
permission:

```bash
goblin-public review-experiment --id exp-... --decision approve --confirm-owner-review --allow-model-execution
```

The model then calls `goblin_execute_experiment` with that ID and reads
the returned run summary. Archive agents additionally require
`--allow-archive-query` at review; Subfinder, DNSx, and Interactsh require
`--allow-provider-query`; VulnX needs it too. These flags record owner consent for the
third-party query. A rejected plan, an approval without
`--allow-model-execution`, a changed setup revision, or a duplicate call
cannot produce an MCP tool run. An MCP execution does not retry; the local
owner CLI retains the explicit failed-attempt retry path.

The local owner can also review and link an existing run:

```bash
goblin-public experiments --candidate watch-...
goblin-public review-experiment --id exp-... --decision approve --confirm-owner-review
goblin-public baseline-once --candidate watch-... --confirm-permission
goblin-public record-experiment --id exp-... --run-id tool-...
```

If a model proposes a budget too short for owner dispatch, revise only its
budgets before any attempt, then approve the revised plan:

```bash
goblin-public revise-experiment-budget --id exp-... --budget-seconds 30 \
  --max-requests 2 --confirm-owner-review
goblin-public review-experiment --id exp-... --decision approve --confirm-owner-review
```

A revision keeps the semantic experiment ID, records old and new budgets, and
withdraws any earlier approval and MCP grant. It rechecks current scope and adapter limits;
an attempted or recorded experiment cannot be revised. Up to sixteen budget
revisions are retained. MCP clients can inspect the revision history but cannot
revise budgets or approve a plan.

Approval requires the current saved scope and an available public adapter.
The separate active command still requires its own permission flag and enforces
its own scope, cooldown, and budget. Result write-back accepts only a saved
terminal tool run for the approved agent, target, setup revision, and request
budget, started after approval. A successful baseline additionally needs a
matching saved candidate evidence digest. The write-back adds a replayable
candidate artifact labeled as a tool result, not vulnerability proof. A failed
run can be linked as a terminal failure without inventing evidence.

For baseline/control, GAU, Waybackurls, RustScan, ffuf, Subfinder, DNSx, HTTPx, passive Nuclei, offline Katana, static JS, VulnX, Burp, Dalfox, XSSFinder, Ghauri, and Interactsh, the local owner
can claim one durable execution lease and dispatch the approved adapter:

```bash
goblin-public run-approved-experiment --id exp-... --confirm-permission
goblin-public run-approved-experiment --id exp-... --confirm-permission --confirm-archive-query
goblin-public run-approved-experiment --id exp-... --confirm-permission --xssfinder-path /path/to/xssFinder
goblin-public run-approved-experiment --id exp-... --confirm-permission --confirm-provider-query --interactsh-server https://oast.pro
```

The archive form is required for an archive provider because that query
discloses the saved domain to a third party. Dispatch requires at least
20 seconds for DNSx or HTTPx, 25 for static JS, 30 for baseline or archive, 35 for RustScan, passive Nuclei, or offline Katana, and 40 for ffuf or Subfinder. Shorter
plans remain reviewable; any separately run CLI result must still meet the
approved time budget. A lease is claimed before
execution, blocks concurrent dispatch, stores a bounded terminal failure
type, and permits at most two explicit `--retry-failed` attempts. The
adapter rechecks active scope and its own cooldown; a successful run is
linked to the approved plan and candidate artifact automatically. Archive
and ffuf routes then enter the bounded candidate handoff. A handoff failure is
saved separately and does not erase a completed tool result. The MCP execution
call uses this same lease, only after the owner grants it for the saved plan.
The older `discover-once` CLI still runs RustScan
and ffuf together, while owner dispatch selects exactly one of them. RustScan
uses the saved target port followed by a fixed short port list; ffuf uses a
fixed short route list. Each list is capped by the approved request budget,
and only the selected binary is needed. The manifest reports these lanes with
`owner_dispatch: true`, `mcp_dispatch_after_owner_grant: true`,
and their minimum dispatch times. Proof plans also
require a reviewed `parameter` except Burp. Interactsh requires the provider
disclosure flag, and Burp needs a local proxy. A model proposal alone does
not launch any tool.
VulnX also accepts a reviewed structured CVE lookup plan. Its query sends
the CVE ID, not the target URL, to ProjectDiscovery. No tool returns raw
evidence blobs.

A local model can use this connection when its host application supports MCP,
just as a hosted model can. The host application calls the tools; the model
adapter alone is not an MCP client. Browser Setup saves the model lane and
issues the separate MCP key. MCP clients can propose into the same ledger
used by the Operator terminal.

The saved `ollama_native` or `openai_compat` model lane can also propose from
the local CLI, without requiring an external MCP host:

```bash
goblin-public suggest-experiment --candidate toolroute-...
```

The model sees the candidate URL, compact proof gaps, recent artifact kinds
and validation states, the last four experiment statuses and bounded tool
signals, currently eligible adapter names, required evidence, expected
artifact types, exact suggested targets, budgets, and aggregate owner review
counts for the same broad class. Root discovery is offered only for an exact
saved root containing the candidate; domain-only lookups are not offered for
IP targets. Baseline, browser context, and Burp form a preferred evidence
sequence, while parameterized proof agents require a reviewed parameter.
It does not receive raw artifact bodies, session
cookies, or a private program corpus. A hosted model receives this compact
context at the configured HTTPS endpoint; its API key comes only from the
configured environment variable and is not persisted. Model JSON is
revalidated against current saved scope, candidate integrity, and tool limits
before it becomes a PROPOSED review record. An unresolved plan blocks the
next suggestion; a recorded result or rejection permits the next hypothesis.
No target request or automatic approval follows. For external_mcp, use
goblin_propose_experiment in the MCP host. A local model can also use the
built-in Operator terminal after selecting ollama_native in Setup.

For a client on the same host, use the loopback URL above. Remote use needs
an HTTPS proxy and exact Host/Origin policy. The laptop tailnet route was
tested with owner login, bearer denial, and certificate verification. Set
`GOBLIN_PUBLIC_MCP_KEY` in the MCP host's environment to the value in the
owner-only key file. [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp)
accepts:

```toml
[mcp_servers.goblin]
url = "http://127.0.0.1:8766/mcp"
bearer_token_env_var = "GOBLIN_PUBLIC_MCP_KEY"
```

[Claude Code MCP configuration](https://code.claude.com/docs/en/mcp) can use
an environment reference in `.mcp.json`:

```json
{
  "mcpServers": {
    "goblin": {
      "type": "http",
      "url": "${GOBLIN_PUBLIC_MCP_URL}",
      "headers": {"Authorization": "Bearer ${GOBLIN_PUBLIC_MCP_KEY}"}
    }
  }
}
```

Set `GOBLIN_PUBLIC_MCP_URL` to the same MCP URL. These are documented client
recipes; a disposable Kali acceptance also verified Claude Code 2.1.346
connects with the current Goblin bearer key, rejects the old key after rotation,
and reconnects with the new key. Another disposable acceptance verified Codex
CLI 0.177.4 with local Ollama `qwen2.5:7b-16k` calling `goblin_status` through
this bearer-protected MCP connection, receiving a status response, and completing
its turn. The test server, key, and client state were removed. A 4K-context
model rejected the Codex startup request; the tested 16K model passed.

A local model uses this connection when its host application supports MCP. In
that arrangement, a hosted model API key is unnecessary: the local host uses
the Goblin MCP key to call Goblin tools. Selecting `ollama_native` in Goblin
setup configures Goblin's internal model adapter; it does not configure an
external MCP host. For example, [Open WebUI](https://docs.openwebui.com/features/tools/mcp/)
can connect to a Streamable HTTP MCP server with Bearer auth. In its admin
Settings > Integrations, add an MCP connector, choose Bearer, enter the
Goblin key and reachable MCP URL, verify the connection, then enable the
server under Tools in a chat. Its backend must be able to reach the URL. A container's localhost is that container, so the
loopback URL above applies only to a client in the same network namespace. An
actual Open WebUI/local-model-host handshake remains unverified.

## HTTPS proxy Host and Origin policy

The MCP server continues to bind `127.0.0.1`; its default Host and Origin
allowlist accepts only loopback. If you operate a separate HTTPS reverse proxy,
set the exact externally visible origin before starting Goblin:

```bash
GOBLIN_PUBLIC_MCP_ORIGIN=https://goblin.example.test:8443 docker compose up -d
```

For a direct install, pass `--external-origin https://goblin.example.test:8443`
to `goblin-public serve`. The setting accepts one HTTPS authority,
including a nondefault port when used. It rejects HTTP, wildcards, credentials,
paths, and query strings. Goblin still binds loopback and accepts trusted proxy
headers only from loopback; the proxy must terminate TLS and preserve the public
Host header. This setting neither creates the proxy nor opens a remote port.
Keep the Goblin bearer key in the MCP host's environment, restrict proxy access,
and verify 401 without the key, 421 for a wrong Host, 403 for a wrong Origin,
and a successful client connection. Tailscale Serve can supply private tailnet
HTTPS, but its access grants still need review. Do not use a raw HTTP remote
forward or Tailscale Funnel for this owner panel. The graphical
wizard does not configure this proxy; use the explicit service origins below.

## Windows installation through WSL

The tested Windows path uses Windows for the owner browser and Tailscale
Serve, with Goblin's Python core and tools inside WSL. It needs Python 3.11 or
newer in the Linux distribution; Docker Desktop is not required. A configured
Ollama model, such as Qwen 2.5, can run locally or on a trusted tailnet node.
The model answers questions and proposes bounded plans. After an exact
owner grant, its terminal tool call can issue the approved bounded requests
through the local Goblin MCP service. A
[Mullvad exit node](https://tailscale.com/docs/features/exit-nodes/mullvad-exit-nodes)
is an optional Tailscale add-on for egress and is configured outside Goblin.
It does not replace target permission or the per-cycle request budget. On the tested Windows laptop,
a fresh package installed in a disposable WSL 1 Kali environment with Python
3.13, then completed owner setup, three scheduled content-watch cycles against
an owned loopback fixture, candidate replay, panel/MCP HTTPS, and key
rotation/revocation. The current public package requires POSIX file locks,
so a native Windows Python process is unsupported. Use WSL for the
Windows installation path. A later clean export also passed the full
synthetic public smoke and owner-panel login/animated-scene checks in a
disposable WSL 1 venv on the Windows laptop.

In PowerShell, inspect an existing WSL distribution with
`wsl --list --verbose`. If WSL is absent, follow
[Microsoft's WSL installation guide](https://learn.microsoft.com/en-us/windows/wsl/install)
and select a distribution with Python 3.11 or newer. Ensure that the
distribution has its Python venv and pip components installed. Some minimal
WSL distributions omit pip and ensurepip; install the matching packages from
the distribution's package manager before this setup, or bootstrap an
official pip wheel inside a disposable venv. Copy the clean public export to
a directory inside the WSL home filesystem. In the WSL shell:

```bash
cd ~/goblin-os-core
python3 --version
python3 -m venv .venv
.venv/bin/python -m pip --version
.venv/bin/python -m pip install '.[server]'
.venv/bin/goblin-public --help
.venv/bin/goblin-public panel-password
.venv/bin/goblin-public panel --port 8767
```

The panel password command is interactive. Open
`http://127.0.0.1:8767/login` on Windows, complete **Setup** using only
your authorized IPs or hostnames, and copy the one-time MCP key into your
trusted MCP host. Keep the WSL state directory private. In separate WSL
terminals, start `.venv/bin/goblin-public watch-loop` and
`.venv/bin/goblin-public serve --port 8766`. The default watch mode sends
bounded HEAD requests; content watching requires explicit opt-in in Setup.
A process supervisor is needed if you want these direct-install processes
to restart after reboot.

For access from another device in the same Tailscale network, enable
[Tailscale HTTPS certificates](https://tailscale.com/docs/how-to/set-up-https-certificates)
and check the [tailnet access rules](https://tailscale.com/docs/features/access-control/grants).
Stop the local panel and MCP processes, then restart them in separate WSL
terminals with the exact origins shown by Tailscale. For example:

```bash
GOBLIN_PUBLIC_MCP_ORIGIN="https://your-machine.your-tailnet.ts.net:8443" \
  .venv/bin/goblin-public panel --port 8767 \
  --external-origin "https://your-machine.your-tailnet.ts.net"
.venv/bin/goblin-public serve --port 8766 \
  --external-origin "https://your-machine.your-tailnet.ts.net:8443"
```

Replace the example name in both commands; the panel's MCP origin setting
makes Setup and System display a reachable URL. From an Administrator
PowerShell on Windows,
[Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) can
forward the panel and MCP loopback ports privately:

```powershell
tailscale serve --bg --https=443 http://127.0.0.1:8767
tailscale serve --bg --https=8443 http://127.0.0.1:8766
tailscale serve status
```

The matching WSL service origins are
`https://<machine>.<tailnet>.ts.net` for the panel and
`https://<machine>.<tailnet>.ts.net:8443` for MCP. Replace both placeholders
with the hostname shown by Tailscale. Serve names appear in public certificate
transparency logs, and Serve follows your tailnet's access policy. Verify
owner login and anonymous MCP rejection from the second device. To turn off
the routes, use `tailscale serve --https=8443 off` and
`tailscale serve --https=443 off`, then check `tailscale serve status`.

## Linux Docker Compose path

The clean MIT export includes a Linux Compose model with two default non-root
containers and an optional local panel service sharing a named owner-only state volume. The MCP server binds the
host's `127.0.0.1` on port 8766 through Linux host networking; the watch
process uses the same confirmed setup and durable cadence. It does not expose
an HTTP port on the LAN or provide remote HTTPS.

From the exported directory, create `setup.json` with your authorized
configuration from the example above, then run:

```bash
docker compose build
docker compose run --rm --no-deps -v "$PWD/setup.json:/input/setup.json:ro" mcp setup --file /input/setup.json --confirm-permission
docker compose run --rm --no-deps mcp init
docker compose up -d
docker compose ps
```

Read the key only when configuring a trusted MCP client:

```bash
docker compose run --rm --no-deps --entrypoint cat mcp /state/auth/mcp-access-key
```

Use `http://127.0.0.1:8766/mcp` and the bearer key in your MCP host.
`GOBLIN_PUBLIC_MCP_PORT` changes the MCP loopback port; `GOBLIN_PUBLIC_PANEL_PORT` changes the optional panel port. The model setup record alone does not grant target execution through MCP.
The bounded watch starts automatically in this Compose profile; tactical
adapters require a saved plan and explicit local owner review. A model can
dispatch an approved adapter only when that review grants MCP execution. This Compose path requires Linux host networking. The separate
direct-install WSL path above is the tested Windows option.

## Capabilities and limits

The public manifest describes 18 tool lanes. Bounded watch, baseline/control,
browser context,
GAU, Waybackurls, RustScan, ffuf, passive Subfinder and DNSx, exact-URL HTTPx,
passive Nuclei response matches, offline Katana routes, and static JavaScript routes
have reviewed owner-run paths. VulnX is a structured CVE lookup. Burp, Dalfox,
XSSFinder, Ghauri, and Interactsh additionally have automated, candidate-bound
proof adapters behind an exact-path request gateway. Their signals are leads,
not vulnerability proof. Optional external binaries are not bundled in the
base installation. Manual handoffs remain available as a fallback.

The default scheduled watch is HEAD-only. Content watching uses an explicit
GET opt-in and stores only a bounded digest and JSON structure. Browser
context uses a scoped fetch route and does not persist raw bodies or cookies.
Owner confirmation and saved target limits govern action; a model proposal
does not grant execution. Basic watching works without a model.

The MIT license applies to Goblin source. External tools retain their own
licenses and installation requirements. The tested paths are Linux Compose
on the Ubuntu CI runner and a direct Python install in Windows WSL 1 on the
owner laptop. Native Windows Python and macOS are not claimed as tested.
Forks are welcome; no maintenance schedule is promised.
