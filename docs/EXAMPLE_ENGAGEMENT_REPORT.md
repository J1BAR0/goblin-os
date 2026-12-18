# Goblin OS 2.0.1: owned Juice Shop engagement report

This is a self-contained record from the official OWASP Juice Shop v20.5.0 fixture bound to 127.0.0.1:3007. All targets and accounts were owned local test resources. Goblin saved four owner-reviewed findings with exact request counts, run IDs, reproduction steps, impact, remediation, and artifact digests. No credential theft, account takeover, payment action, or external target was tested.

## Findings

| Finding | Full report SHA-256 |
| --- | --- |
| Document exposure | `88414ef219af19df089cac0edfda932860f1b67a92c2d542cb1ec6ee96b59dec` |
| SQL query filter bypass | `fa6a3c4bfc94f863028881dae6ba0f00428c714a22da456f4493647eff117ff1` |
| Browser DOM XSS | `bdc8f22376f97499dadfec7314437012c52d9b40a98e792af9b0449b8c83037e` |
| Owned-account IDOR read | `d873f9448104979742efe789e3c0237a9dd6805f026c5037c9e996602915e73b` |

## Complete reviewed finding reports

## Finding report: Route observed: /ftp/acquisitions.md

- Candidate: `toolroute-88e7ec931b6b0e5e878feefb484060c9`
- Target: `http://127.0.0.1:3007/ftp/acquisitions.md`
- Owner review: VALID at 2026-12-18T05:29:52.103366+00:00
- Report basis: saved artifacts present at that review

### Executive summary

Owner rechecked the unauthenticated confidential document body and matched its digest across baseline, browser, Nuclei, and Burp; the complete saved lineage supports this classification.

### Model-guided attack chain and observations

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

### Reproduction

1. Send a read-only `GET http://127.0.0.1:3007/ftp/acquisitions.md` request without an authenticated session.
2. Compare the returned status and body digest to the saved evidence table below.
3. Send one read-only `GET http://127.0.0.1:3007/ftp/acquisitions.md/__goblin_invalid_control__` control request and compare its status with the candidate route.
4. Confirm that the response body contains `This document is confidential! Do not distribute!`.

### Impact

An unauthenticated reader can retrieve a document that explicitly labels its contents confidential. The real-world impact depends on the data and deployment context.

### Remediation and retest

Remove the sensitive document from the public web root or enforce server-side authorization on the route. Review caches and logs for prior access, then repeat the unauthenticated GET and control comparison.

### Evidence integrity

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

### Limits

This report describes recorded requests and owner-reviewed observations. An owner classification and tool differential do not by themselves prove a broader exploit or establish impact on other targets. Review the exact saved artifacts and adapt the impact statement to the program before submission.

## Finding report: Route observed: /rest/products/search

- Candidate: `toolroute-4bf8fc031b1181b7edc9b9ea433ac5a4`
- Target: `http://127.0.0.1:3007/rest/products/search`
- Owner review: VALID at 2026-12-18T05:29:52.115440+00:00
- Report basis: saved artifacts present at that review

### Executive summary

Owner validated a read-only SQL query filter bypass: one normal search result, a SQLite error from malformed syntax, and 56 results from comment closure. Ghauri was inconclusive under its request cap; the complete saved lineage supports the separate native proof.

### Model-guided attack chain and observations

1. Discovery: ffuf observed the exact route with HTTP 200; 1 request(s). Run `tool-1afeaed2f293c428310d933dbd800e4d`.
2. Model-proposed baseline_control: The candidate tool_route will produce a different response compared to an invalid control when queried at the target URL. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-fb5be93a6831866a102f6e3abc9190bc712197e8c3e025cb`; run `tool-45ebf7fa44b32f53040d50922e0edc34`.
3. Model-proposed browser: The browser context will capture a different response when queried at the target URL compared to the baseline control. Owner approved the exact plan, then Goblin recorded 1 request(s). Experiment `exp-0495f8ee2663b6bdf06c422863890d61478273e7e1546a09`; run `tool-3d1db605efb9ac1f06f9141c5b04abe7`.
4. Model-proposed burp: Replaying the narrowed request pair with the specified query parameter will result in a different response compared to the baseline control. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-7f87500e04954ab2cf2255ef56ae8162af61049d38ef1cec`; run `tool-e10de8dc433969dcc3528304a8c58ca1`.
5. Model-proposed ghauri: Testing the parameter 'q' in the URL 'http://127.0.0.1:3007/rest/products/search' will reveal a SQL injection signal. Owner approved the exact plan, then Goblin recorded 12 request(s). Experiment `exp-4e0dd2ffab16395e0926ee35f2036e4de70d0c70a4dc16a8`; run `tool-06fbae568b83b5a12527d0befe8de501`.
6. ghauri scanner outcome: inconclusive; blocked requests 69. An inconclusive scan is not finding proof.
7. Baseline/control evidence: candidate HTTP 200; invalid child HTTP 500; candidate body SHA-256 `fb34579b20469c4cecc36101c1f084c07963b8aac2c7aae8a4124702c4e2bb15`.
8. Browser evidence: HTTP 200; authenticated=false; body SHA-256 `fb34579b20469c4cecc36101c1f084c07963b8aac2c7aae8a4124702c4e2bb15`.
9. Burp Proxy replay: candidate HTTP 200; invalid child HTTP 500; observation differential; candidate body SHA-256 `fb34579b20469c4cecc36101c1f084c07963b8aac2c7aae8a4124702c4e2bb15`.
10. Native query validation: ordinary value HTTP 200 with 1 result(s); malformed syntax HTTP 500 with SQLITE_ERROR; comment closure HTTP 200 with 56 result(s). Three exact GETs, no gateway blocks. Artifact `query-validation`.

### Reproduction

1. Send unauthenticated read-only `GET http://127.0.0.1:3007/rest/products/search?q=orange`; observe HTTP 200, 1 JSON result(s); body SHA-256 `9058ee7e8f1406cba660779dde8a9ec84e8caaf60bf31117551d6f29635ca66b`.
2. Send unauthenticated read-only `GET http://127.0.0.1:3007/rest/products/search?q=%27%29%29`; observe HTTP 500, SQLITE_ERROR; body SHA-256 `ab786d4c67b44a133e1449596df68717ddfbb00bb87032f0aeca77a254a3c289`.
3. Send unauthenticated read-only `GET http://127.0.0.1:3007/rest/products/search?q=%27%29%29--`; observe HTTP 200, 56 JSON result(s); body SHA-256 `9b59aad6220dc071bada403ca41e98a66ccb0c1245fde31072a8f081b2007a93`.

### Impact

An unauthenticated reader can alter the product search with SQL syntax and retrieve additional rows through the same endpoint. This proves a read-only filter bypass on this fixture; credential access or account takeover was not tested.

### Remediation and retest

Use parameterized SQL queries for the search term, reject malformed query syntax, and enforce authorization on rows that should not be public. Retest the same three bounded GETs and confirm that the malformed and comment-closure values cannot expand the result set.

### Evidence integrity

| Artifact ID | Kind | SHA-256 |
| --- | --- | --- |
| `route-117ca6c6041aee9f5264329cd9b5e6dd` | tool_route | `fcfcb5001268bc99efbe3ce6a6d9d732c971725ea5e6b44dbbb4a6894cf4b92b` |
| `baseline-control` | baseline_control | `7a4446360d82439fc049d37e959797e3178021abad68b66888f043bc524e338f` |
| `exp-result-fb5be93a6831866a102f6e3abc9190bc712197e8c3e025cb` | experiment_result | `103266e14b79ae498090300100a58908e28f47568726825321dd15b5abd6007f` |
| `browser-context` | browser_context | `6a1721561af84658e4b78c2dfc9bc8a20ee18ea17751cc2731aadbff523a3801` |
| `exp-result-0495f8ee2663b6bdf06c422863890d61478273e7e1546a09` | experiment_result | `701b9d50480ddbf8392c39e8efaee36f487123413082c9f534683e9ef046889d` |
| `burp-automated` | automated_burp_observation | `c22909c43ad9809983d3927d7e27feabd1952ca8c0b0fc811ed3f809c3092b45` |
| `exp-result-7f87500e04954ab2cf2255ef56ae8162af61049d38ef1cec` | experiment_result | `02cb25ee547123f023672595ae4fe2ec4ff693518a6798d581816de9af847f68` |
| `ghauri-automated` | automated_proof_observation | `4b29b4135d4a16dff812897d31bc62be443fcabd152d754720a6aa0a9cdd9fb4` |
| `exp-result-4e0dd2ffab16395e0926ee35f2036e4de70d0c70a4dc16a8` | experiment_result | `29fe0a6e48cb43094aa8cd437bc1bd0e90ac74eae8dbdb1a82cfc6f035f8708e` |
| `query-validation` | automated_proof_observation | `6082dcaccce8758c590e60afd3462e15aa2523ead755a956768b0196b8ac0c68` |

### Limits

This report describes recorded requests and owner-reviewed observations. An owner classification and tool differential do not by themselves prove a broader exploit or establish impact on other targets. Review the exact saved artifacts and adapt the impact statement to the program before submission.

## Finding report: Route observed: /index.html

- Candidate: `toolroute-1b11e855f247f202fca99b29c187c5ad`
- Target: `http://127.0.0.1:3007/index.html`
- Owner review: VALID at 2026-12-18T05:53:06.460346+00:00
- Report basis: saved artifacts present at that review

### Executive summary

Owner confirmed the scoped Playwright page executed only the unpredictable alert canary from the injected client-side search value; no callback, exfiltration, or account action occurred.

### Model-guided attack chain and observations

1. Discovery: ffuf observed the exact route with HTTP 200; 1 request(s). Run `tool-0c8851b7c7f0bb35feacf4500f6108f2`.
2. Model-proposed baseline_control: The response from the live URL http://127.0.0.1:3007/index.html will differ significantly from the response of an invalid control URL, indicating a potential vulnerability. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-90ceac2f4a634699ecd6a29e25d5c4f86273efd7062c96fe`; run `tool-beac1ed578b1fd7235bc8bb2ff45ea53`.
3. Model-proposed browser: The response from the live URL http://127.0.0.1:3007/index.html will be identical to the baseline response, indicating that no new vulnerabilities have been introduced. Owner approved the exact plan, then Goblin recorded 1 request(s). Experiment `exp-08bea2a82b2a0e775127cd55f0ba1d07d7ea2842587b9ada`; run `tool-5226b7c3e18b551fedfb4a1c5c8a150f`.
4. Baseline/control evidence: candidate HTTP 200; invalid child HTTP 200; candidate body SHA-256 `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`.
5. Browser evidence: HTTP 200; authenticated=false; body SHA-256 `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`.
6. Browser DOM validation: 30 exact-scope GET(s), 0 blocked request(s), 0 failed request(s); the unpredictable alert canary `goblin_dom_de4809cba94cb5db` executed in the page. No callback or exfiltration was used. Artifact `dom-xss-validation`.

### Reproduction

1. Open `http://127.0.0.1:3007/index.html#/search?q=%3Ciframe+src%3D%22javascript%3Aalert%28%27goblin_dom_de4809cba94cb5db%27%29%22%3E` in a browser without an authenticated session.
2. Observe one alert containing only the unpredictable canary `goblin_dom_de4809cba94cb5db`. The initial document was HTTP 200 with SHA-256 `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`.

### Impact

An unauthenticated attacker can place JavaScript in the client-side search route so a visitor's browser executes it in this application's origin. No data exfiltration, credential access, or account action was tested.

### Remediation and retest

Render the search value as text or apply context-appropriate HTML sanitization before inserting it into the DOM. Remove unsafe trust bypasses, enforce a restrictive Content Security Policy, and retest the same bounded browser canary.

### Evidence integrity

| Artifact ID | Kind | SHA-256 |
| --- | --- | --- |
| `route-16cfc9c32a35a0e05eca8e16e63bb9e1` | tool_route | `0451eedfa74c9bc7e54f6ce77b00b214d5f7f6bf0e3c4b0b147a493ead7c76b6` |
| `baseline-control` | baseline_control | `fe5c0d1ccd617c506ba33577a35cef88b0626a766a442c35c84a74442af9420c` |
| `exp-result-90ceac2f4a634699ecd6a29e25d5c4f86273efd7062c96fe` | experiment_result | `0afcc780e3893dcf39d9036eedfefe2e1feab90b8652c0a82b8eceaf0b7dcc75` |
| `browser-context` | browser_context | `613d0128e77913f877a5cd03576232502774eed999af032d5021851e34e01e14` |
| `exp-result-08bea2a82b2a0e775127cd55f0ba1d07d7ea2842587b9ada` | experiment_result | `27931406c81b64b27ab0a3683b5b63f7b2245e4080bca62323b3af6727b06926` |
| `dom-xss-validation` | automated_proof_observation | `812b16f99751a272c5c9c531612aad6ffddebad01b53c3dcb557ab8dfc945f11` |

### Limits

This report describes recorded requests and owner-reviewed observations. An owner classification and tool differential do not by themselves prove a broader exploit or establish impact on other targets. Review the exact saved artifacts and adapt the impact statement to the program before submission.

## Finding report: Route observed: /rest/basket/7

- Candidate: `toolroute-e9bf2953a26b078162f3f2cd7fc80851`
- Target: `http://127.0.0.1:3007/rest/basket/7`
- Owner review: VALID at 2026-12-18T06:01:22.689143+00:00
- Report basis: saved artifacts present at that review

### Executive summary

Owner confirmed two disposable accounts in the local fixture: anonymous access was denied, each owned basket was readable, and account A received account B's exact basket body using B's numeric ID. No write or external user data was tested.

### Model-guided attack chain and observations

1. Discovery: ffuf observed the exact route with HTTP 401; 1 request(s). Run `tool-efb22333e66aa783cac3dd73e9e48ace`.
2. Model-proposed baseline_control: The response from the candidate URL will differ from the response of the invalid control URL, indicating a potential vulnerability in the system. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-3d560838e9ef438bd08bbf4f66fb444b1d32a6b231a922fc`; run `tool-3009657d5d10fe3f7dd8136a3bb9db42`.
3. Model-proposed browser: Accessing the URL 'http://127.0.0.1:3007/rest/basket/7' will result in a different browser context compared to the baseline control, indicating a potential security vulnerability. Owner approved the exact plan, then Goblin recorded 1 request(s). Experiment `exp-60622fc4ac387f69a9b1e2d00e8ff6eb994de4f60edb9d43`; run `tool-8e83fc6f6a0ca468849a3db9c6244674`.
4. Baseline/control evidence: candidate HTTP 401; invalid child HTTP 401; candidate body SHA-256 `unobserved`.
5. Browser evidence: HTTP 401; authenticated=false; body SHA-256 `75f50e026506606485b7eb4c8748663214e66b13b036c8112300c5c83a0d40ac`.
6. Owned-account object validation: anonymous HTTP 401; account A own HTTP 200; account B own HTTP 200; account A reading B HTTP 200. The cross-account body digest exactly matched B's own response, while the saved owner IDs `26` and `27` differed. Four read-only GETs. Artifact `owned-idor-validation`.

### Reproduction

1. Without a session, send `GET http://127.0.0.1:3007/rest/basket/7`; observe HTTP 401.
2. With account A, send `GET http://127.0.0.1:3007/rest/basket/6`; observe HTTP 200 and digest `632855a90726eea5ef4b5bb50fde7bcdea86547cc46e13f3d5bc0eb22244301e`.
3. With account B, send `GET http://127.0.0.1:3007/rest/basket/7`; observe HTTP 200 and digest `2ffe4b1a5b1f0dbbb89e3c825e17b3ce23723ea9f2a99da00f237f817de05c60`.
4. With account A, send `GET http://127.0.0.1:3007/rest/basket/7`; observe HTTP 200 and the same digest `2ffe4b1a5b1f0dbbb89e3c825e17b3ce23723ea9f2a99da00f237f817de05c60`. Use only accounts and objects that you own.

### Impact

An authenticated account can read another owned account's object by selecting its numeric ID. The fixture demonstrated cross-account read only; no write, payment, or external user data was tested.

### Remediation and retest

Authorize every object read on the server against the authenticated account, independent of any client-side object ID. Retest all four owned-account and anonymous GETs and require the cross-account read to be denied.

### Evidence integrity

| Artifact ID | Kind | SHA-256 |
| --- | --- | --- |
| `route-240c5cf2dfd90e8d1c535567a19e0c35` | tool_route | `b36708891e24407997936ab312023073f66211d61e38b1864fcb1b32583ee0c8` |
| `baseline-control` | baseline_control | `a8844fb279bc28f6a3ff791635e2ee1493e96afd0f0901bd8b411be19d175a41` |
| `exp-result-3d560838e9ef438bd08bbf4f66fb444b1d32a6b231a922fc` | experiment_result | `c27054d90dbfe7a1b87cc869d694bc5315e63ee5bebc93263e7ff456e5c2587b` |
| `browser-context` | browser_context | `e9cbcbbe99b207faebbefcc17be2d3062e31027292a5b4bbca9096488b2def60` |
| `exp-result-60622fc4ac387f69a9b1e2d00e8ff6eb994de4f60edb9d43` | experiment_result | `09e44428da71bd839e94ff32b5724bdce9e6245b823620abebad375b4684fae7` |
| `owned-idor-validation` | automated_proof_observation | `8cd42718ba2ffe001af1deffefac984aa4607ae5234097e9242854fd28a348d5` |

### Limits

This report describes recorded requests and owner-reviewed observations. An owner classification and tool differential do not by themselves prove a broader exploit or establish impact on other targets. Review the exact saved artifacts and adapt the impact statement to the program before submission.
