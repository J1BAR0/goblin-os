# Finding report: Route observed: /index.html

- Candidate: `toolroute-1b11e855f247f202fca99b29c187c5ad`
- Target: `http://127.0.0.1:3007/index.html`
- Owner review: VALID at 2026-12-18T05:53:06.460346+00:00
- Report basis: saved artifacts present at that review

## Executive summary

Owner confirmed the scoped Playwright page executed only the unpredictable alert canary from the injected client-side search value; no callback, exfiltration, or account action occurred.

## Model-guided attack chain and observations

1. Discovery: ffuf observed the exact route with HTTP 200; 1 request(s). Run `tool-0c8851b7c7f0bb35feacf4500f6108f2`.
2. Model-proposed baseline_control: The response from the live URL http://127.0.0.1:3007/index.html will differ significantly from the response of an invalid control URL, indicating a potential vulnerability. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-90ceac2f4a634699ecd6a29e25d5c4f86273efd7062c96fe`; run `tool-beac1ed578b1fd7235bc8bb2ff45ea53`.
3. Model-proposed browser: The response from the live URL http://127.0.0.1:3007/index.html will be identical to the baseline response, indicating that no new vulnerabilities have been introduced. Owner approved the exact plan, then Goblin recorded 1 request(s). Experiment `exp-08bea2a82b2a0e775127cd55f0ba1d07d7ea2842587b9ada`; run `tool-5226b7c3e18b551fedfb4a1c5c8a150f`.
4. Baseline/control evidence: candidate HTTP 200; invalid child HTTP 200; candidate body SHA-256 `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`.
5. Browser evidence: HTTP 200; authenticated=false; body SHA-256 `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`.
6. Browser DOM validation: 30 exact-scope GET(s), 0 blocked request(s), 0 failed request(s); the unpredictable alert canary `goblin_dom_de4809cba94cb5db` executed in the page. No callback or exfiltration was used. Artifact `dom-xss-validation`.

## Reproduction

1. Open `http://127.0.0.1:3007/index.html#/search?q=%3Ciframe+src%3D%22javascript%3Aalert%28%27goblin_dom_de4809cba94cb5db%27%29%22%3E` in a browser without an authenticated session.
2. Observe one alert containing only the unpredictable canary `goblin_dom_de4809cba94cb5db`. The initial document was HTTP 200 with SHA-256 `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`.

## Impact

An unauthenticated attacker can place JavaScript in the client-side search route so a visitor's browser executes it in this application's origin. No data exfiltration, credential access, or account action was tested.

## Remediation and retest

Render the search value as text or apply context-appropriate HTML sanitization before inserting it into the DOM. Remove unsafe trust bypasses, enforce a restrictive Content Security Policy, and retest the same bounded browser canary.

## Evidence integrity

| Artifact ID | Kind | SHA-256 |
| --- | --- | --- |
| `route-16cfc9c32a35a0e05eca8e16e63bb9e1` | tool_route | `0451eedfa74c9bc7e54f6ce77b00b214d5f7f6bf0e3c4b0b147a493ead7c76b6` |
| `baseline-control` | baseline_control | `fe5c0d1ccd617c506ba33577a35cef88b0626a766a442c35c84a74442af9420c` |
| `exp-result-90ceac2f4a634699ecd6a29e25d5c4f86273efd7062c96fe` | experiment_result | `0afcc780e3893dcf39d9036eedfefe2e1feab90b8652c0a82b8eceaf0b7dcc75` |
| `browser-context` | browser_context | `613d0128e77913f877a5cd03576232502774eed999af032d5021851e34e01e14` |
| `exp-result-08bea2a82b2a0e775127cd55f0ba1d07d7ea2842587b9ada` | experiment_result | `27931406c81b64b27ab0a3683b5b63f7b2245e4080bca62323b3af6727b06926` |
| `dom-xss-validation` | automated_proof_observation | `812b16f99751a272c5c9c531612aad6ffddebad01b53c3dcb557ab8dfc945f11` |

## Limits

This report describes recorded requests and owner-reviewed observations. An owner classification and tool differential do not by themselves prove a broader exploit or establish impact on other targets. Review the exact saved artifacts and adapt the impact statement to the program before submission.
