# Finding report: Route observed: /ftp/acquisitions.md

- Candidate: `toolroute-88e7ec931b6b0e5e878feefb484060c9`
- Target: `http://127.0.0.1:3007/ftp/acquisitions.md`
- Owner review: VALID at 2026-12-18T05:29:52.103366+00:00
- Report basis: saved artifacts present at that review

## Executive summary

Owner rechecked the unauthenticated confidential document body and matched its digest across baseline, browser, Nuclei, and Burp; the complete saved lineage supports this classification.

## Model-guided attack chain and observations

1. Discovery: ffuf observed the exact route with HTTP 200; 1 request(s). Run `tool-8ebf3e11c790571093b0a18659646585`.
2. Model-proposed baseline_control: The baseline_control agent will provide a valid response for the given URL. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-c18e70fec583fa072722590b97c6b90bfafd76b6b71f3759`; run `tool-448ffe42abfa1db12725ef5d7633c0bb`.
3. Model-proposed browser: The browser agent will provide a valid response for the given URL, confirming the baseline control results. Owner approved the exact plan, then Goblin recorded 1 request(s). Experiment `exp-01f20f323eb396655a4ead84e22e8fdc6829e9281233f585`; run `tool-bf3b662c43a87b34de2490c4582e6154`.
4. Model-proposed burp: The burp agent will provide a proof differential for the given URL, helping to identify potential security vulnerabilities. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-bc92289469126802511255b0e51d1eb0f89dbcd88e8042bc`; run `tool-490e21a516e47c8a6e0ce20f6caf388c`.
5. Model-proposed nuclei: The nuclei agent will find template-related vulnerabilities in the exact saved URL with a bounded read-only adapter. Owner approved the exact plan, then Goblin recorded 1 request(s). Experiment `exp-e268a5185e4a3de9d67f4d02d908a1f7dfea7617abe14869`; run `tool-af92a4a36cfe2bd8ad5696fd98ef1c4a`.
6. Nuclei passive response evidence: HTTP 200; reviewed template matches `goblin-passive-confidential-document`; body SHA-256 `48321ee73b6b6de85cd390e3f395ba794639a268d094201f45c3f973cac441fd`. A template match is a review signal, confirmed separately by the owner.
7. Baseline/control evidence: candidate HTTP 200; invalid child HTTP 500; candidate body SHA-256 `48321ee73b6b6de85cd390e3f395ba794639a268d094201f45c3f973cac441fd`.
8. Browser evidence: HTTP 200; authenticated=false; body SHA-256 `48321ee73b6b6de85cd390e3f395ba794639a268d094201f45c3f973cac441fd`.
9. Burp Proxy replay: candidate HTTP 200; invalid child HTTP 500; observation differential; candidate body SHA-256 `48321ee73b6b6de85cd390e3f395ba794639a268d094201f45c3f973cac441fd`.
10. Owner content review: unauthenticated HTTP 200 body contained `This document is confidential! Do not distribute!`; body SHA-256 `48321ee73b6b6de85cd390e3f395ba794639a268d094201f45c3f973cac441fd`.

## Reproduction

1. Send a read-only `GET http://127.0.0.1:3007/ftp/acquisitions.md` request without an authenticated session.
2. Compare the returned status and body digest to the saved evidence table below.
3. Send one read-only `GET http://127.0.0.1:3007/ftp/acquisitions.md/__goblin_invalid_control__` control request and compare its status with the candidate route.
4. Confirm that the response body contains `This document is confidential! Do not distribute!`.

## Impact

An unauthenticated reader can retrieve a document that explicitly labels its contents confidential. The real-world impact depends on the data and deployment context.

## Remediation and retest

Remove the sensitive document from the public web root or enforce server-side authorization on the route. Review caches and logs for prior access, then repeat the unauthenticated GET and control comparison.

## Evidence integrity

| Artifact ID | Kind | SHA-256 |
| --- | --- | --- |
| `route-6e87c4dfb3197456ee4e860dc4f6daa5` | tool_route | `9040c33039cb38093395c16689a95f5a31eb366a1f8d1c8bb4db6ca16418caa4` |
| `baseline-control` | baseline_control | `6380a7a39523e2e018ad4dc8093b162f47a8f8cc0e75966ff2ed9220f7b057fc` |
| `exp-result-c18e70fec583fa072722590b97c6b90bfafd76b6b71f3759` | experiment_result | `f40edd88b138a42d8028c1416d8eabe78f5c5cc70ebdc138abdda9dfd53b75d1` |
| `browser-context` | browser_context | `2cc08337a360d6d6e5509bb5817fbbca566180c22ba01b8a20525d4c14a634cb` |
| `exp-result-01f20f323eb396655a4ead84e22e8fdc6829e9281233f585` | experiment_result | `eb24e7979a226abb57aa388d060c6e91d8a79c9d6f58caed4913c46483a4aec0` |
| `burp-automated` | automated_burp_observation | `22536ce88df66e9d8d2d8fcc78e0d654882a1422978decfa66f21a49df068fd6` |
| `exp-result-bc92289469126802511255b0e51d1eb0f89dbcd88e8042bc` | experiment_result | `4485bac2a33a8ea5dc9666bff22a7c6196e982565b7636bb4c747b2b11e0a2ce` |
| `owner-content-review` | owner_content_review | `2c0cc5471e7ab9b026591ea2ebf61220069ef82823c127be9f3b7c58d0d33a25` |
| `exp-result-e268a5185e4a3de9d67f4d02d908a1f7dfea7617abe14869` | experiment_result | `36aa0908743f45b8bfbc78ac1d9d8070d5ab11a94198807da32a5f5417b7d727` |

## Limits

This report describes recorded requests and owner-reviewed observations. An owner classification and tool differential do not by themselves prove a broader exploit or establish impact on other targets. Review the exact saved artifacts and adapt the impact statement to the program before submission.
