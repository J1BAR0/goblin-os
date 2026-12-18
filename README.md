# Goblin OS

**A local-first operator workstation for authorized web hunting.**

Bring your own targets and model. Goblin turns a bounded watch into saved
candidates, reviewable evidence, model-proposed next steps, and an
operator-controlled tool run. The panel shows what actually happened; a
scanner being installed never counts as a finding.

**Windows browser + WSL execution · local Ollama or compatible hosted model ·
owner-locked HTTPS panel · MIT source**

## See the operator workflow

These are recordings of the **actual public UI** against a disposable
loopback fixture. The target and permission note are synthetic. The setup
walkthrough uses the four-stage graphical wizard. The workflow walkthrough
clicks **Hunt now** twice, shows the running Goblin, and follows the resulting
audit and candidate. Two requests were saved. The status change is a review
lead, not vulnerability proof.

### Guided install and setup

https://github.com/user-attachments/assets/ed96cd98-7fbf-4f9c-80c2-f2c8bc7d0af9

### Hunt now → run audit → candidate

https://github.com/user-attachments/assets/2ee5fd2e-e4e8-4a40-a9ff-87c7651e3628

## What ships

| Lane | What the operator gets |
| --- | --- |
| Scope and setup | Exact domains or IPs, exclusions, a request cap, a graphical wizard, and revisioned authority. No /24 sweep. |
| Hunt now and scheduled watch | One bounded cycle on demand or at the configured cadence. Both use the saved scope, durable lock, rotation cursor, and SQLite audit. |
| Model and MCP | Freeform owner terminal with local Ollama or compatible hosted adapter. MCP clients can inspect state and propose bounded experiments; the owner approves execution. |
| Evidence | Candidates, artifact lineage, tool runs, experiment attempts, Burp replay status, and owner-reviewed Markdown reports. |
| Tools | 18 registered lanes including RustScan, ffuf, Nuclei, Burp, Dalfox, XSSFinder, Ghauri, and Interactsh. Optional binaries install separately under their own licenses. |

The running Goblin wears a pointy hat and ears, strikes each skeleton, then
jumps over it. Animation follows saved watch or tool checkpoints and has a
reduced-motion mode. The Run audit records requests and failures; Operations
shows an idle state when no tool ran.

## Start on Windows with WSL

Use a Linux distribution in WSL with Python 3.11 or newer. Run these commands
**inside WSL** after cloning this public repository:

~~~bash
git clone https://github.com/J1BAR0/goblin-os.git
cd goblin-os
python3 -m venv .venv
.venv/bin/python -m pip install '.[server]'
.venv/bin/goblin-public panel-password
.venv/bin/goblin-public panel --port 8767
~~~

Open `http://127.0.0.1:8767/login` from Windows. The four-stage **Setup**
wizard asks for exact targets, limits, the model lane, and permission
confirmation. For terminal setup, run `.venv/bin/goblin-public wizard`.
The panel can run **Hunt now** without a scheduler. To add recurring cycles,
start `.venv/bin/goblin-public watch-loop` in a separate WSL terminal.
To serve MCP locally, start `.venv/bin/goblin-public serve --port 8766`
in another terminal.

The tested laptop layout keeps the panel and Python core in WSL and uses
Tailscale Serve for private HTTPS. Tailscale and a Mullvad exit node are
optional, separately configured services. Native Windows Python is not
supported because the runtime uses POSIX file locks. WSL 2 or Linux is needed
for the full sandboxed proof-tool lane. Follow the
[Windows and HTTPS guide](docs/USER_GUIDE.md#windows-installation-through-wsl)
for durable state, service startup, and exact origins.

## From a change to a report

~~~mermaid
flowchart LR
    S["Saved scope"] --> W["Bounded watch"]
    W --> C["Candidate + artifacts"]
    C --> H["Model hypothesis"]
    H --> A["Owner review"]
    A --> T["Scoped tool or proof run"]
    T --> R["Audit + finding report"]
~~~

Basic watching works without a model. A model answer or hypothesis does not
send target requests. **Hunt now** launches one watch cycle immediately and
resets the next scheduled deadline. Baseline, browser, scanner, and proof
steps remain separate owner-reviewed actions. The default watch sends HEAD
and follows no redirects; content watching requires explicit bounded GET
opt-in. State stays in local SQLite databases and owner-only files.

## Evidence from a real training application

Goblin v2.0.1 completed four owner-reviewed findings against a locally hosted
[OWASP Juice Shop](https://owasp.org/projects/juice-shop) v20.5.0 fixture:

| Finding | Saved proof |
| --- | --- |
| [Confidential document exposure](docs/EXAMPLE_REPORT.md) | ffuf, baseline, browser, Burp replay, and offline passive Nuclei match |
| [Product search SQLi filter bypass](docs/EXAMPLE_SQLI_REPORT.md) | Control query, SQLite error, and wider result set in three read-only requests |
| [DOM XSS](docs/EXAMPLE_XSS_REPORT.md) | Same-origin browser canary with one observed alert |
| [Owned-account basket IDOR](docs/EXAMPLE_IDOR_REPORT.md) | Two disposable owned accounts and four pinned read-only requests |

Read the [combined engagement report](docs/EXAMPLE_ENGAGEMENT_REPORT.md)
and [acceptance notes](docs/ACCEPTANCE.md) for saved lineage and limits.
Ghauri's bounded SQLi probe was inconclusive; a separate native validator
supplied that proof. These results do not claim credential theft, account
takeover, or a distinct vulnerability from every installed tool. The laptop
panel starts with its own state; fixture findings are not seeded into user data.

## Guardrails and source

Goblin is for targets you are authorized to test. Setup enforces exact
targets and exclusions, per-cycle budgets, owner confirmation, and review
before tactical execution. The owner panel and MCP use separate credentials.
The public export contains no private programs, sessions, findings, keys, or
research corpus.

Read the [operator guide](docs/USER_GUIDE.md) for tool setup and limits,
the [MIT license](LICENSE), or the
[latest release](https://github.com/J1BAR0/goblin-os/releases/latest) for the
wheel and source archive. External tools retain their own licenses.
