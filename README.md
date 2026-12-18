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
| Model and MCP | A local Ollama or compatible hosted model can answer in the contained owner terminal, propose a bounded plan, and make a native tool call through local Goblin MCP after the owner grants that exact plan. External MCP clients use the same nine calls. |
| Evidence | Candidates, artifact lineage, tool runs, experiment attempts, Burp replay status, and owner-reviewed Markdown reports. |
| Tools | 18 registered lanes including RustScan, ffuf, Nuclei, Burp, Dalfox, XSSFinder, Ghauri, and Interactsh. Optional binaries install separately under their own licenses. |

The running Goblin wears a pointy hat and ears, strikes each skeleton, then
jumps over it. Animation follows saved watch or tool checkpoints and has a
reduced-motion mode. The Run audit records requests and failures; Operations
shows an idle state when no tool ran.

## Model-facing MCP calls

Goblin exposes a bearer-protected, model-neutral MCP operator surface. An
MCP-capable host can give a local or hosted model these nine calls. The
owner terminal can also answer and propose through Ollama or a hosted model.
After owner approval, it forwards one native model tool call to the local
MCP service with the same bearer key and exact experiment ID. Start both
panel and serve. Ollama alone is not an MCP client. See the
[MCP connection guide](docs/USER_GUIDE.md#local-mcp-connection).

| MCP call | Access | What it returns or records |
| --- | --- | --- |
| `goblin_status` | Read | Setup state, latest watch and tool summaries, and available MCP calls. |
| `goblin_list_candidates` | Read | A compact queue with candidate IDs, states, proof stages, and next actions. |
| `goblin_get_candidate` | Read | One candidate's saved trigger, evidence lineage, validation rounds, and notes. |
| `goblin_list_tool_agents` | Read | The public tool manifest, including adapter availability and execution mode. |
| `goblin_validate_experiment` | Validate | Checks a candidate-linked plan against the current saved scope, adapter contract, and budgets; sends no target request. |
| `goblin_propose_experiment` | Local write | Saves a validated hypothesis as a review record; sends no target request. |
| `goblin_execute_experiment` | Scoped execution | Runs one saved plan after the local owner explicitly grants MCP execution. Returns the recorded attempt and tool summary. |
| `goblin_list_experiments` | Read | Saved proposals and their owner review or attempt status. |
| `goblin_get_experiment` | Read | One persisted plan, review state, and any linked result. |

A model can call `goblin_status`, inspect a candidate, inspect the tool
manifest, validate one plan, and save it for review. A proposal names the
candidate, agent, hypothesis, expected artifact, exact targets, time and
request budgets, and expand/stop conditions. The owner opens the plan from
**Run audit** or the candidate view and checks **Let the model execute this exact
plan once through MCP**. The CLI provides the same grant:
`goblin-public review-experiment --id exp-... --decision approve --confirm-owner-review --allow-model-execution`.
An external MCP host or the built-in local-model terminal can then call
`goblin_execute_experiment` with only that experiment ID. Scope, budgets, prerequisites, and a durable
one-attempt lease are checked again; execution and result write-back use the same adapter path as
the owner CLI. Archive and provider agents need extra owner consent at approval.
**The 18 tool lanes share one MCP execution call, not 18 separate execute calls.**
VulnX uses one structured CVE ID and separate owner consent for its provider query.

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
send target requests; an owner-granted `goblin_execute_experiment` call does. **Hunt now** launches one watch cycle immediately and
resets the next scheduled deadline. Baseline, browser, scanner, and proof
steps remain separate owner-reviewed actions. The default watch sends HEAD
and follows no redirects; content watching requires explicit bounded GET
opt-in. State stays in local SQLite databases and owner-only files.

## Secure by construction

[ARTEX's published design](https://github.com/BaaRai/ARTEX#readme)
uses an autonomous planner and workers that run real tools in a continuing
loop. It also documents scope rules, approvals, and budgets. Goblin's
model-facing execution call requires a saved experiment that the local owner
approved with a separate, explicit MCP grant. The model can propose and then
execute that exact plan, but cannot approve itself, replace the target, raise
the budget, or retry a failed attempt through MCP. This boundary is enforced
in the ledger and dispatcher, not by asking the model to remember a rule.

- **Local authority.** The owner panel uses a password; MCP uses a separate,
  revocable bearer key. Both listen on loopback by default. Tailscale Serve
  can provide private HTTPS without exposing the panel to the public internet.
- **Bounded traffic.** Saved exact domains or IPs, exclusions, request caps,
  and adapter limits govern each run. The default watch uses HEAD and does
  not follow redirects. Tactical adapters recheck scope before execution.
- **Reviewable evidence.** SQLite and owner-only files retain candidates,
  proposals, owner execution grants, attempt initiators, audit failures, and artifact lineage. A scanner result
  becomes a finding only after proof and owner review.
- **Model choice.** Local Ollama keeps model context on the operator's
  machine. A hosted model is optional and receives the context sent to that
  provider; the model choice does not change target authority.

These controls narrow what a mistaken or compromised model-facing client
can initiate. Operators still need target permission and must review plans
and proof.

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
