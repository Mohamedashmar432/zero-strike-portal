# Scanner precision uplift: Phase 3 results and full comparison (Frame vs thinkShield before and after)

Date: 10 December 2026. Scope: the thinkShield Go scanner (`zero-strike-code-scanner`, local branch `feat/precision-phase1`, Phases 1-2 committed locally as 60b51b8, Phase 3 uncommitted, nothing pushed). Compares Frame SAST (lambdasec/frame, measured 9 December 2026 from the earlier benchmark), the thinkShield baseline (HEAD 47b288a), Phase 1, Phase 2 and Phase 3 (`MatchSemanticsRevision` 15, cross-file on by default). Detail: `PLAN_PHASE3_CODE_LEVEL.md`, `PHASE3_RULE_EVIDENCE.md`, `PHASE3_CODE_MAP.md`, `PRECISION_UPLIFT_STATUS_LOG.md`. Raw outputs and verdicts: `zero-strike-bench\phase3\`.

## 1. Executive result

The scanner now reasons about whether code is actually vulnerable in more cases, and it reports fewer false alarms and more real flaws than at any earlier point. It has reached parity with Frame on Frame's own 33-case suite and on Frame's real-app answer key. Two caveats govern how far to trust that: both are suites we tuned against, and our blind precision estimate (80 percent on all findings, 86 percent leaving out scanner-bait fixture files) is below the 88 percent target set in the plan. Frame-level parity on unseen code is not shown and is not claimed.

| Measure (five training repos unless stated) | Frame | thinkShield baseline | Phase 1 | Phase 2 | Phase 3 |
|---|---|---|---|---|---|
| Frame 33-case suite: hits / safe-side false alarms | 33 / 0 | 12 / 12 | 11 / 11 | 32 / 0 | 33 / 0 |
| Frame real-app key, 10 seeded flaws | 7 / 10 (9 from repo root) | 3 / 10 | 3 / 10 | 6 / 10 | 10 / 10 |
| Findings reported (excluding dependency findings) | NodeGoat 20, pygoat 71, WebGoat 79 | 1001 | 240 | 253 | 235 |
| Estimated true-positive share of findings, blind judge | not measured | not measured | not measured | 74 percent | 80 percent (86 percent excluding fixtures) |
| Estimated false positives in the findings | not measured | not measured | not measured | about 66 | about 47 |
| Corpus bench (TP / FP / FN) | n/a | 681 / 33 / 0 | 681 / 0 / 0 | 697 / 0 / 0 | 704 / 0 / 0, also with cross-file off |
| Cross-file analysis | yes | no | no | opt-in | on by default |
| Same output at 1 and many workers | not tested | no | no | yes | yes (5 of 5 repos) |

Frame's 7 of 10 is what I reproduced in the earlier benchmark; its own published claim is 10 of 10. The Frame suite and the real-app answer key were written by Frame's authors, and the resolvers and rules since Phase 2 were developed with those cases in view, so 33 of 33 and 10 of 10 are not blind results. The twin cases we wrote independently (165 pairs, 176 of 178 expected findings found) are the better evidence of generality.

## 2. What Phase 3 changed

Cross-file analysis is now the default. `--cross-file off` stays only as a fallback, and the portal gained a `SCANNER_CROSS_FILE` setting (default on) so operations can switch it off for cloud scans. The corpus gate now runs with cross-file on for the first time and is clean both ways.

False-positive removal, each traced to a mechanism:

- Rule conversions: SSRF rules ZS-PY-025, 026 and 073 now need a real request source (operator tools no longer fire); ZS-JAVA-052 no longer matches any `.evaluate` call; ZS-JAVA-037 no longer duplicates ZS-JAVA-059; ZS-PY-078 moved to the hardening tier.
- Secrets: a private-key header alone no longer reports (needs key material); published documentation example keys move to the quality tier.
- Guards and constants: Java literal-only `matches` guards, fixed-origin URLs, ternaries of constants, constant object member chains, Flask `url_for` with a literal endpoint, sanitised path wrappers, quote-doubled SQL values, and Java bean-validation `@Pattern` on handler parameters and on validated request objects.
- Flow order inside a function: reassignment now clears taint, sanitise-then-use is clean, use-then-sanitise stays tainted, and a class-body field no longer clears a same-named parameter.
- Tool and CLI code (click or argparse scripts with no request source) drops to the quality tier instead of the default list.
- Every finding now carries a `proof` label (`flow`, `unproven`, `pattern`), and a rule can opt in to demote its unproven matches. No rule opts in yet, by decision.

Recall additions, all confirmed by the real-app key:

- dvpwa SQL injection through an aiohttp handler (new aiohttp profile plus the class-field fix).
- NodeGoat NoSQL injection at `user-dao.js` lines 91 and 104 (three separate gaps: `require(...).X` receivers, destructured request bodies, and object-literal keys wrongly matched as variables).
- vulnerable-node prototype pollution in `merge.js` (new rules ZS-JS-193 and ZS-TS-193; they fire only with strong taint into a recursive merge with no key guard).
- Frame's `js_constructor_dao` shape (a receiver created in an enclosing constructor and used in a nested function).
- Framework entry points inherited through project base classes (guards recall now that cross-file is default).

## 3. Blind judge evaluation (Haiku)

157 findings across the five repos were judged by five independent Haiku reviewers, one per repo, reading the code and not told which list an item came from. The pool is every finding that changed against Phase 2 (35 items, all judged) plus a stratified random sample of the 222 findings both builds report (seed 20261210, strata repo by evidence label). The Phase 2 and Phase 3 totals below are estimates built from that sample plus the exactly judged changes.

| Repo | Phase 2 estimated true share | Phase 3 estimated true share |
|---|---|---|
| NodeGoat | 14 of 15 (93 percent) | 16 of 16 (100 percent) |
| pygoat | 92 of 113 (81 percent) | 92 of 111 (83 percent) |
| WebGoat | 39 of 48 (81 percent) | 38 of 41 (92 percent) |
| vulpy | 25 of 39 (64 percent) | 24 of 28 (86 percent) |
| vulnerable-node | 18 of 38 (46 percent) | 18 of 39 (47 percent) |
| All findings | 187 of 253 (74.0 percent) | 188 of 235 (80.1 percent) |
| Leaving out vulnerable-node `sast/seeds/` | 187 of 236 (79.3 percent) | 188 of 218 (86.3 percent) |

The vulnerable-node result needs explanation. Twelve of its 24 judged findings are in `sast/seeds/`, a folder of deliberate scanner-bait files that the application never loads. The judge ruled them false positives because no attacker path reaches them. A scanner benchmark may reasonably count them as intended hits, so the second row removes them. The sample is about 120 items, so the 95 percent interval on the Phase 3 share is roughly plus or minus 7 points; the 88 percent target in the plan is inside that interval for the second row and outside it for the first.

Changes against Phase 2, all judged: 4 findings added, 3 real (the two NodeGoat NoSQL injections, the vulnerable-node `merge.js` pollution) and 1 the judge called a false positive (the same pollution pattern in the unreferenced seed fixture). 31 findings left the default list: 23 were false positives (including the WebGoat command-injection and SSRF false alarms, two PEM header findings, three operator-tool SSRF findings, a redirect to a constant) and 8 were real.

The 8 real findings that left were an error on my side worth reporting. I had demoted ZS-HTML-020 (`|safe` in templates) to the hardening tier on the evidence that 3 of 4 judged findings were constants. The larger sample showed 6 real (reflected and stored XSS in pygoat and vulpy) against 3 false. I reverted that demotion before finalising, so the 9 findings are back and counted in the Phase 3 figures above. The remaining losses are one ZS-PY-078 finding (a plaintext password written to a trace log, kept under the hardening flag) and one ZS-JAVA-037 duplicate of a line still reported by ZS-JAVA-059.

## 4. What is still wrong (honest list)

The 47 estimated false positives cluster in a few mechanisms:

- Reachability: a helper with no callers, or called only with fixed strings (WebGoat `SerializationHelper` and `CommandExecutionService`). The scanner does not model call-graph reachability.
- Template rules: ZS-HTML-003 and ZS-HTML-020 match syntax without knowing the value is user data (three pygoat `lab.name` cases validated by a regex, one `url_for` constant).
- Constants it cannot yet see: pygoat blog filenames from a directory listing, a redirect assembled from a fixed prefix, an allowlist check before a path join (vulnerable-node).
- Generic rules in demo and documentation files: pygoat README credential, SHA-1 in a one-time-password demo script, an unused secret key.
- Scanner-bait fixture folders, which a customer repo would not normally contain.

Known recall gap: WebGoat `UserService.java:78` (SQL built from a username that a form pattern restricts) is still reported, because taint is not field-sensitive through a constructor and `save()`; one of the two bean-validation targets therefore did not flip.

Measurement limits: five training applications, one judge model, no blind hold-out set, and sample intervals of about plus or minus 7 points. These numbers do not transfer to production code.

## 5. Scan time and memory

Median of three cold runs per repo, one worker, no cache, quiet machine, final build. Cross-file on (the default) against `--cross-file off`:

| Repo | On | Off | Ratio |
|---|---|---|---|
| NodeGoat | 1.1 s | 1.1 s | 1.06 |
| pygoat | 2.4 s | 2.5 s | 0.99 |
| WebGoat | 4.8 s | 3.7 s | 1.30 |
| vulpy | 0.6 s | 0.6 s | 1.03 |
| vulnerable-node | 0.8 s | 0.6 s | 1.19 |

Peak memory on WebGoat is about 51 MB on against 34 MB off (1.5x), inside the plan's 2x gate. The plan's gate was at most 2x time and memory; it passes. Two earlier measurements, 107 s and 21 s for WebGoat with cross-file on, were taken while other builds were running on the same machine and could not be reproduced on a quiet machine, so they are not representative. A profile shows the cross-file pass costs about 0.9 s of a 5 s WebGoat run, nearly all of it parsing each file a second time when the cache is off; a small change that skips an unused encoding step is included. Output is byte-identical at one and many workers on all five repos, with cross-file on and off, and with hardening findings shown. Larger customer repositories have not been measured; the `--cross-file off` fallback and the portal switch are the mitigation.

## 6. How Frame detects vulnerabilities, and where we now stand

Frame is rule-and-catalogue driven but not a plain pattern matcher. It keeps built-in tables of sources, sinks and sanitisers per vulnerability class and language, counts a source only at a framework entry point, applies sink-specific sanitisers, resolves flows across files with function summaries, and clears taint on guard branches; Z3 is only a dead-path filter, and its "solver-verified" label is applied to every taint finding. Its benchmark describes runtime marker proof rather than SMT proof. It analyses Python, JavaScript and TypeScript, Java, C# and C/C++ in depth. (Source note: this rests on the earlier source analysis; Frame's source was not on disk for Phases 2-3.)

thinkShield now has each of those mechanisms for Python, JavaScript/TypeScript and Java: catalogue tables plus 553 rules, sink-kind sanitisers, branch guards, constant folding, function-order taint, cross-file summaries and resolvers, and honest evidence and proof labels. We still lack Frame's runtime proof harness and its C/C++ memory analysis. Frame still lacks our language breadth (Go, PHP), secrets scanning, software-composition analysis, the portal, and verifiable deterministic output.

## 7. Decisions and risks for the owner

- Review corpus changes: seven Phase 2 cases now expect the new sink rules, and Phase 3 added a published-example key case, the aiohttp, NoSQL, prototype-pollution and helper cases, and swapped the AWS corpus key for a non-documentation key.
- Cross-file default and the portal switch (`SCANNER_CROSS_FILE`) are ready; cloud scans inherit the new default without a portal change. Edits to the portal repo are uncommitted.
- Demoted findings (ZS-PY-078, operator tools, example keys) will look "resolved" in the portal until an engine-update treatment exists.
- The GitHub, Stripe and Slack example keys in the secrets table were entered from memory of the provider documents and need checking against the live pages.
- Nothing is pushed. Phases 1-2 are one local commit; Phase 3 is a set of patches in `zero-strike-bench\patches\` integrated in `zero-strike-bench\wt3\final`.

## 8. Suggested next phase

Reachability (call-graph liveness for unused and fixed-input helpers), template-to-view proof for `|safe`, field-sensitive taint through constructors, allowlist and directory-listing constants, the blind hold-out set and metamorphic tests from the parent plan, and the optional two-level fingerprint work that was left out of Phase 3.
