# Real-target acceptance: an owned vulnerable app

Goblin 2.0.1 passed bounded, local acceptance across four findings against [OWASP Juice Shop](https://owasp.org/projects/juice-shop), an intentionally vulnerable training app. The tested v20.5.0 Node 22 build came from the [official release](https://github.com/juice-shop/juice-shop/releases/tag/v20.5.0) and listened only on `127.0.0.1:3007`. This fixture was separate from the Windows laptop's public panel and the private Goblin runtime.

## Built-in local-model terminal gate (2.0.4 synthetic acceptance)

The configured Qwen 2.5:7b model made a native
goblin_execute_experiment tool call with the exact saved ID against a
disposable owned loopback fixture. The terminal sent it through the
bearer-protected local MCP HTTP service after an explicit owner model grant.
The run completed with two bounded GETs, a saved result, and initiator=MCP.
The fixture and state were discarded after verification.

A separate deterministic test checks denial before owner grant with zero
requests, repeat denial without a third request, rejection of modified IDs
and multiple tool calls, and transcript placement inside a scrolling
same-origin terminal viewport. This is synthetic capability acceptance; it
does not claim a new Juice Shop finding.

## Model execution gate (2.0.3 synthetic acceptance)

A local MCP 2.2 host used the bearer-protected HTTP endpoint to propose a
baseline/control experiment against an owned disposable loopback fixture.
Calling `goblin_execute_experiment` before owner approval returned an
error and made zero target requests. The owner approved the exact saved plan
with an explicit MCP execution grant. One model-facing execution call then
made the two approved GETs, persisted a tool run and candidate artifact, and
returned its bounded summary. The attempt records `initiator=MCP`. A
repeated execution call was denied without a third request. Anonymous MCP
access and a cross-origin panel review were rejected.

The same test suite checks that an ordinary CLI approval grants no MCP
execution, provider and archive agents need their separate owner consent,
budget revisions withdraw previous grants, legacy experiment databases
migrate with grants disabled, and VulnX accepts only one structured uppercase
CVE ID and one provider query. The full primary backend environment passed
1,238 tests with one skip. This synthetic execution test demonstrates the
authority and audit path; it is not a claim of a new vulnerability or a
model-completed Juice Shop attack chain.

## What the operator actually observed

| Stage | Saved result |
| --- | --- |
| ffuf discovery | One exact word, `ftp/acquisitions.md`; one request; HTTP 200 route promoted to a candidate. |
| Local Qwen 2.5 | Proposed baseline/control, browser context, Burp replay, then Nuclei response review; each plan required owner review before execution. |
| Baseline/control | Two GETs; source HTTP 200, invalid child HTTP 500; source body SHA-256 `48321ee73b6b6de85cd390e3f395ba794639a268d094201f45c3f973cac441fd`. |
| Browser context | One GET; unauthenticated HTTP 200, same body SHA-256, no blocked requests or redirects. |
| Burp Proxy | Two scoped GETs; source HTTP 200, invalid child HTTP 500, same source body SHA-256. |
| Nuclei | One scoped GET; offline, network-isolated passive template matched a public confidential-document marker; body SHA-256 matched baseline, browser, and Burp. |
| Owner review | A separate bounded GET confirmed the document's explicit “This document is confidential! Do not distribute!” marker. After the Nuclei result, the owner rechecked the live body and saved a fresh `VALID` classification. |

The seven tool requests produced four completed, model-proposed experiment results and a nine-artifact candidate. The authenticated Operations, Run audit, Candidate, and Findings views each projected the saved state. Anonymous Findings access redirected to login. The owner-only full report download traces all completed stages, includes the source/control responses, reproduction, impact, remediation, and nine artifact hashes. The [generated full report](EXAMPLE_REPORT.md) has Markdown SHA-256 `88414ef219af19df089cac0edfda932860f1b67a92c2d542cb1ec6ee96b59dec` in this fixture.

This is evidence for an **unauthenticated document exposure in the local training fixture**. Burp's differential and Nuclei's template match are review signals; the owner inspected the document before classifying it. The result is not an external bug bounty claim, and it does not imply that every scanner ran or that every target yields a finding.

## Second finding: read-only SQL query filter bypass

The same loopback Juice Shop fixture produced a separate SQL query finding at
`/rest/products/search`. One exact ffuf word promoted the route. Local Qwen
proposed and the owner approved baseline/control, Playwright context, Burp
replay, then a Ghauri probe of the owner-confirmed `q` parameter. The Ghauri
adapter accepted 12 requests, blocked 69 beyond its cap, and recorded
**inconclusive**. Goblin did not turn that scanner result into a finding.

The owner then ran the bounded native query validator through the saved
candidate's scoped gateway. Three unauthenticated read-only GETs gave:

| `q` value | HTTP | JSON results | Observation |
| --- | ---: | ---: | --- |
| `orange` | 200 | 1 | Ordinary search control |
| `'))` | 500 | n/a | `SQLITE_ERROR` in the response |
| `'))--` | 200 | 56 | Comment closure expanded the result set |

All three response digests and exact encoded URLs are in the
[generated SQL report](EXAMPLE_SQLI_REPORT.md). The owner saved a fresh
`VALID` review over all ten candidate artifacts; the owner-only report
retains the inconclusive Ghauri outcome and the independent native
differential. Its Markdown SHA-256 is
`fa6a3c4bfc94f863028881dae6ba0f00428c714a22da456f4493647eff117ff1`.
This establishes a read-only filter bypass in the training fixture. No
credential access or account takeover was demonstrated by this SQL run.
Discovery and context tools contribute evidence rather than each producing a
distinct vulnerability.

## Third finding: browser-observed DOM XSS

One exact ffuf word, `index.html`, produced an HTTP 200 candidate.
Local Qwen proposed baseline and Playwright context, each reviewed and
dispatched by the owner. The owner then selected `/search` and `q`
for Goblin's bounded DOM canary. Its pinned Chromium lane made 30 same-origin
GETs, blocked zero, failed zero, and observed exactly one page alert carrying
an unpredictable `goblin_dom_` marker from the injected fragment value.
No external callback or exfiltration occurred. The owner reviewed the saved
six-artifact candidate and classified it `VALID`. The
[full XSS report](EXAMPLE_XSS_REPORT.md) has SHA-256
`bdc8f22376f97499dadfec7314437012c52d9b40a98e792af9b0449b8c83037e`.

## Fourth finding: owned-account IDOR read

Two disposable accounts were registered only in the loopback fixture. One
ffuf GET observed `/rest/basket/7` returning HTTP 401 and promoted the
route. Qwen proposed baseline and browser context, which the owner reviewed
and ran. Goblin then made four DNS-pinned, read-only GETs with the two owned
bearer token files:

| View | HTTP | Saved body digest |
| --- | ---: | --- |
| Anonymous → B's basket | 401 | Denial digest saved |
| A → A's basket | 200 | `632855a90726eea5ef4b5bb50fde7bcdea86547cc46e13f3d5bc0eb22244301e` |
| B → B's basket | 200 | `2ffe4b1a5b1f0dbbb89e3c825e17b3ce23723ea9f2a99da00f237f817de05c60` |
| A → B's basket | 200 | Same digest as B's own response |

The returned owner IDs differed (26 and 27), while A's cross-account
response carried B's object ID and owner ID. The token values and raw bodies
did not enter the artifact or report. The owner reviewed all six artifacts
and classified the read as `VALID`. The [full IDOR report](EXAMPLE_IDOR_REPORT.md)
has SHA-256 `d873f9448104979742efe789e3c0237a9dd6805f026c5037c9e996602915e73b`.
No basket write or real user data was tested.

The [combined engagement report](EXAMPLE_ENGAGEMENT_REPORT.md) contains all
four complete finding reports, their saved chains, impact, reproduction,
remediation, and evidence digests. These are local training findings, not
claims against a live bounty program. The broader optional toolchain was
validated in synthetic and CI lanes; this fixture did not make each tool find
a separate vulnerability.

## Reproduce on a system you control

1. Run the official Juice Shop build following its [running guide](https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html), bound to loopback.
2. In Goblin, save its exact local HTTP root as an authorized target with a four-request cycle cap and local Ollama/Qwen selected.
3. Run one bounded ffuf discovery with the exact word `ftp/acquisitions.md`, then promote the recorded route.
4. Ask Qwen for the next experiment, review its saved scope and budget, dispatch it, and repeat for browser context, Burp, and Nuclei. Burp requires an owner-provided loopback Proxy listener.
5. Inspect the actual body before recording a `VALID` owner outcome. Compare the body SHA-256 with the saved baseline, browser, and Burp artifacts. Open Run audit and Findings under owner authentication, then download and review the full finding report.

For the browser XSS case, save a separate root target revision with a
48-request cycle cap, promote `index.html`, run baseline and browser
context, then dispatch `dom-xss-once` on the `/search` client route.
For the IDOR case, save a separate four-request root revision, create only
disposable accounts in a fixture you own, promote an exact 401 object route,
then use two owner-only token files with `owned-idor-once`. Review each saved artifact and full report before
classifying the candidate.

The requested `testphp.vulnweb.com` host timed out from the test machines, so no finding is claimed there. The local fixture supplied the independent real-target acceptance without widening scope or inventing a result.
