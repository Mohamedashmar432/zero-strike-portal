# thinkathon: Frame vs thinkShield (before and after Phase 3.1)

Date: 2026-12-13. Target: a real Node/TypeScript Express + React repository (thinkathon, commit f8e09f9, 165 files, about 45k lines), not used to tune either tool. Scanner commits are local only (7ce1dfa Phase 3, 699df4c Phase 3.1); nothing was pushed.

## Method

1. Frame 1.4.0 and thinkShield (baseline, Phase 2, Phase 3) scanned the same commit.
2. All 237 Phase 3 findings from both tools were pooled with tool identity removed and judged blind by Haiku 5.5 in four shards (true, false, unsure, with a reason).
3. An independent Sonnet audit read the code with no scanner output and produced a ground truth: 30 real issues (2 Critical, 4 High, 5 Medium, 19 Low) and 15 spots verified as not vulnerable.
4. Recall means a tool reported a judged-true finding within 15 lines of a ground-truth issue in the same file.
5. Limits: one repository, one judge model, and a ground truth that is itself model-produced. Treat the numbers as directional, not as a benchmark.

## Result

| Measure | Frame 1.4.0 | thinkShield Phase 3 | thinkShield Phase 3.1 |
|---|---|---|---|
| Findings | 100 | 137 | 61 |
| Judged true | 9 | 64 | 57 |
| Judged false | 91 | 72 | 4 |
| Precision | 9% | 47% | 93% |
| Ground-truth issues found (of 30) | 3 | 8 | 9 |
| High or Critical found (of 6) | 1 | 3 | 4 |
| Scan time | about 33 s | 2.1 s | about 2 s |

The Phase 3.1 precision is computed from the Phase 3 verdicts for findings that were kept, plus one new finding (the database connection string) that matches a ground-truth Critical issue. It is not a fresh blind judging round, and the 57 includes 46 error-message-echo findings that are real but low severity. Removing 72 log-forging findings also removed 8 true low-severity ones.

## Where Frame lags

- 91 of 100 findings are false. 32 of 39 NoSQL findings are false (for example a user id taken from a token that `jwt.verify` already validated), 32 of 32 sensitive-data-log findings are false, and all 14 uncontrolled-recursion findings sit in committed `dist` build output (a compiler helper).
- It found 7 genuine query-string operator-injection spots that thinkShield does not report, and the hardcoded secrets in two files.
- It missed both Critical issues, the admin-by-email-substring check and the hardcoded database connection string.
- It is about 15 times slower.

## Where thinkShield lags

- Access-control and business-logic flaws are invisible to it: the admin check that passes any email containing "admin" (Critical), admin routes returning every user's API keys, keys derived from email plus a guessable timestamp, no password policy. No rule-based pattern scanner is likely to find these without per-framework authorization rules.
- NoSQL operator injection from `req.query` objects is not reported at all (Frame found 7 true ones). This is the largest recall gap that is tractable.
- Error-message echo (ZS-TS-120, 49 findings, 94% true) is correct but low severity and dominates the list; it should sit in a lower tier by default.
- It does not read `dist/` build output. This was right here (Frame's `dist` findings were all false) but means committed compiled code is unchecked.
- Remaining false positives: a dead duplicate route, two responses that echo the error only when `NODE_ENV` is development, and `fs.readFileSync` over a directory listing (needs array-element provenance).
- No dependency (SCA) run was part of this comparison.

## What Phase 3.1 changed (and what it cost)

- The mongodb and postgres connection-string secret rules had been retired on 2026-11-09 for production false positives, which is why the Critical hardcoded database string was missed. They are restored with a stricter placeholder filter, plus a new amqp rule.
- ZS-TS-081 (log forging, 8 of 72 true) is demoted to the hardening tier. ZS-TS-158, ZS-TS-033, ZS-TS-082, ZS-TS-083, ZS-TS-034 and ZS-JS-084 now ignore `process.env` callees and same-origin relative URLs. MatchSemanticsRevision is 16.
- Gates: `go vet` clean; corpus 707 true, 0 false, 0 missed; `go test` only the known corpus-coverage count failure.
- **Gate exception to decide on:** the 5-repo suite rose from 235 to 242 findings. All 7 are the restored postgres rule (pygoat 3, vulnerable-node 4) on literal credentials in deliberately vulnerable apps. They were not judged blind; some in vulnerable-node may be placeholders. If the 235 ceiling must hold, retire the postgres rule again; the thinkathon miss needs only the mongodb rule.

## Recommended next work

1. NoSQL operator-injection rule for query-object filters, with the string-coercion guard seen in the audit (toLowerCase, String()).
2. Move error-message echo to the quality tier by default.
3. A small set of authorization rules (substring email admin checks, role from request body).
4. Judge the 7 new postgres findings and decide the gate.
5. Verify the GitHub, Stripe and Slack example keys in the secrets table against provider documentation (still open from Phase 3).

Raw artefacts are in zero-strike-bench\thinkathon (out, judge).
