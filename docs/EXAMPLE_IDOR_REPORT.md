# Finding report: Route observed: /rest/basket/7

- Candidate: `toolroute-e9bf2953a26b078162f3f2cd7fc80851`
- Target: `http://127.0.0.1:3007/rest/basket/7`
- Owner review: VALID at 2026-12-18T06:01:22.689143+00:00
- Report basis: saved artifacts present at that review

## Executive summary

Owner confirmed two disposable accounts in the local fixture: anonymous access was denied, each owned basket was readable, and account A received account B's exact basket body using B's numeric ID. No write or external user data was tested.

## Model-guided attack chain and observations

1. Discovery: ffuf observed the exact route with HTTP 401; 1 request(s). Run `tool-efb22333e66aa783cac3dd73e9e48ace`.
2. Model-proposed baseline_control: The response from the candidate URL will differ from the response of the invalid control URL, indicating a potential vulnerability in the system. Owner approved the exact plan, then Goblin recorded 2 request(s). Experiment `exp-3d560838e9ef438bd08bbf4f66fb444b1d32a6b231a922fc`; run `tool-3009657d5d10fe3f7dd8136a3bb9db42`.
3. Model-proposed browser: Accessing the URL 'http://127.0.0.1:3007/rest/basket/7' will result in a different browser context compared to the baseline control, indicating a potential security vulnerability. Owner approved the exact plan, then Goblin recorded 1 request(s). Experiment `exp-60622fc4ac387f69a9b1e2d00e8ff6eb994de4f60edb9d43`; run `tool-8e83fc6f6a0ca468849a3db9c6244674`.
4. Baseline/control evidence: candidate HTTP 401; invalid child HTTP 401; candidate body SHA-256 `unobserved`.
5. Browser evidence: HTTP 401; authenticated=false; body SHA-256 `75f50e026506606485b7eb4c8748663214e66b13b036c8112300c5c83a0d40ac`.
6. Owned-account object validation: anonymous HTTP 401; account A own HTTP 200; account B own HTTP 200; account A reading B HTTP 200. The cross-account body digest exactly matched B's own response, while the saved owner IDs `26` and `27` differed. Four read-only GETs. Artifact `owned-idor-validation`.

## Reproduction

1. Without a session, send `GET http://127.0.0.1:3007/rest/basket/7`; observe HTTP 401.
2. With account A, send `GET http://127.0.0.1:3007/rest/basket/6`; observe HTTP 200 and digest `632855a90726eea5ef4b5bb50fde7bcdea86547cc46e13f3d5bc0eb22244301e`.
3. With account B, send `GET http://127.0.0.1:3007/rest/basket/7`; observe HTTP 200 and digest `2ffe4b1a5b1f0dbbb89e3c825e17b3ce23723ea9f2a99da00f237f817de05c60`.
4. With account A, send `GET http://127.0.0.1:3007/rest/basket/7`; observe HTTP 200 and the same digest `2ffe4b1a5b1f0dbbb89e3c825e17b3ce23723ea9f2a99da00f237f817de05c60`. Use only accounts and objects that you own.

## Impact

An authenticated account can read another owned account's object by selecting its numeric ID. The fixture demonstrated cross-account read only; no write, payment, or external user data was tested.

## Remediation and retest

Authorize every object read on the server against the authenticated account, independent of any client-side object ID. Retest all four owned-account and anonymous GETs and require the cross-account read to be denied.

## Evidence integrity

| Artifact ID | Kind | SHA-256 |
| --- | --- | --- |
| `route-240c5cf2dfd90e8d1c535567a19e0c35` | tool_route | `b36708891e24407997936ab312023073f66211d61e38b1864fcb1b32583ee0c8` |
| `baseline-control` | baseline_control | `a8844fb279bc28f6a3ff791635e2ee1493e96afd0f0901bd8b411be19d175a41` |
| `exp-result-3d560838e9ef438bd08bbf4f66fb444b1d32a6b231a922fc` | experiment_result | `c27054d90dbfe7a1b87cc869d694bc5315e63ee5bebc93263e7ff456e5c2587b` |
| `browser-context` | browser_context | `e9cbcbbe99b207faebbefcc17be2d3062e31027292a5b4bbca9096488b2def60` |
| `exp-result-60622fc4ac387f69a9b1e2d00e8ff6eb994de4f60edb9d43` | experiment_result | `09e44428da71bd839e94ff32b5724bdce9e6245b823620abebad375b4684fae7` |
| `owned-idor-validation` | automated_proof_observation | `8cd42718ba2ffe001af1deffefac984aa4607ae5234097e9242854fd28a348d5` |

## Limits

This report describes recorded requests and owner-reviewed observations. An owner classification and tool differential do not by themselves prove a broader exploit or establish impact on other targets. Review the exact saved artifacts and adapt the impact statement to the program before submission.
