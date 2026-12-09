# Scanner precision uplift: Phase 2 results and full comparison (2026-12-09)

Compares three binaries on the same inputs: baseline (scanner HEAD 47b288a), Phase 1 (`MatchSemanticsRevision` 13) and Phase 2 (revision 14, `--cross-file on`). Binaries and raw outputs are in `zero-strike-bench\` (`baseline-2026-12-09\`, `phase1\`, `phase2\`). The scanner work is uncommitted on branch `feat/precision-phase1`. Detail per phase: `PHASE1_RESULTS_2026-12-09.md`, `PLAN_PHASE2_CODE_LEVEL.md`, `PRECISION_UPLIFT_STATUS_LOG.md`.

## 1. Headline

Phase 1 removed false positives (1001 findings to 240 on five repos, none added). Phase 2 added the cross-file mechanism that finds real flows: on Frame's 33-case external suite the scanner went from 13 hits with 13 safe-side false alarms to 32 hits with none, and the real-app answer key went from 3 of 10 to 6 of 10. The scan with cross-file off behaves as in Phase 1 plus the new sink rules; cross-file is opt-in (`--cross-file on`).

## 2. Comparison table

| Measure | Baseline | Phase 1 | Phase 2 (cross-file on) |
|---|---|---|---|
| Findings, 5 repos (excluding dependency findings) | 1001 | 240 | 253 |
| NodeGoat / pygoat / WebGoat / vulpy / vulnerable-node | 15 / 132 / 780 / 35 / 39 | 15 / 111 / 43 / 35 / 36 | 15 / 113 / 48 / 39 / 38 |
| Corpus bench (TP / FP / FN) | 681 / 33 / 0 | 681 / 0 / 0 | 697 / 0 / 0 |
| Frame 33-case suite: hits / safe-side false alarms | 12 / 12 | 11 / 11 | 32 / 0 |
| Frame real-app key (10 seeded vulnerabilities) | 3 / 10 | 3 / 10 | 6 / 10 |
| Own twin harness | not built | 58 pairs, 57 hit, 4 safe-side false alarms | 118 pairs, 116 hit, 12 safe-side false alarms |
| Output identical for `--workers 1` and `8` | no (entropy digit, ordering) | no | yes |
| Scan time, cross-file on vs off (3 repos) | n/a | n/a | on is within about 3x of off; parallel runs about equal |

Notes. The Frame suite is the target the resolvers were built against, so the 32 of 33 is not a blind-test result; our own 41 cross-file twin cases (written independently) pass as well. The one Frame miss is `js_constructor_dao`. The 12 safe-side false alarms in the twin harness are the 14 remaining known gaps, not new regressions. The corpus bench rose from 681 to 697 because new rules came with fixtures and seven cases that expected no findings now correctly expect the new rules (see section 6).

Real-app key at Phase 2: vulpy 3 of 3 SQL injections now found (cross-file helper flows). Still missed: dvpwa SQL injection (needs aiohttp `request.post()` as a source), NodeGoat NoSQL injection (Phase 3), vulnerable-node `merge.js` prototype pollution.

## 3. Haiku evaluation of the Phase 2 build

Haiku read the code at each finding, independently of the scanner's verdict. Added and removed lists are relative to the Phase 1 build; the kept sample is up to 25 random findings per repo.

| Repo | Added: TP / FP | Removed: FP | Kept sample: TP / FP / unsure |
|---|---|---|---|
| NodeGoat | none | none | 14 / 1 / 0 |
| pygoat | 2 / 0 | none | 21 / 4 / 0 |
| WebGoat | 5 / 2 | 2 / 2 | 16 / 8 / 1 |
| vulpy | 3 / 1 | none | 17 / 6 / 2 |
| vulnerable-node | 2 / 0 | none | 24 / 0 / 1 |
| Total | 12 / 3 | 2 / 2 correct | 92 / 19 / 4 (of 115) |

- Phase 2 added 15 findings; 12 are real (80%): vulpy SQL injections through helper modules, pygoat SQL injection and template injection, WebGoat path traversal, command injection and SQL injection.
- The two removals (WebGoat `ZS-JAVA-019`, `ZS-JAVA-024`) were both false positives.
- Kept sample precision is 80% (83% leaving out unsure), against 85% for Phase 1's own sample. With samples of 115 that gap is within noise, but it is not an improvement: the remaining false positives are a different mix, mostly utility and CLI code and constant-valued sinks (below).

New false positives from Phase 2 rules: `ZS-JAVA-059` on a username constrained by an `@Pattern` annotation before the SQL (WebGoat `UserService.java:78`); `ZS-JAVA-058` on an escaped value (`SqlInjectionLesson8.java:142`); `ZS-PY-186` on a helper only called with hardcoded seed accounts (vulpy `good/libuser.py:61`).

Known remaining false-positive families (next targets): sinks fed by constants (NodeGoat `session.js:117`, WebGoat `ZS-JS-051`, vulpy `ZS-HTML-020` on constant flash messages); operator CLI and dev-tool code (vulpy `utils/`); bean-validation annotations as guards (Java); `ZS-JAVA-052` on a wrapper call; a generic `set_trace_callback(print)` rule.

## 4. What Phase 2 built

Opus plan, Sonnet code map and builders, Haiku review. Wave 1: stable finding order and the `--cross-file` flag (WP0); `internal/xfile` fact, summary and view types (WP1); new IR attributes for Python, JS/TS and Java imports, exports, classes and parameters (WP2a/b/c); proof-gated sink rules `ZS-PY-186`, `ZS-JS-191/192`, `ZS-TS-192`, `ZS-JAVA-056..060` and a taint check on `ZS-PY-005` (WP3); 41 cross-file twin cases (WP11a). Wave 2: per-file fact extraction (WP4); two-pass pipeline with a dependency-digest finding cache and a summary cache (WP5); Python, JS/TS and Java resolvers (WP6, WP7, WP8); return summaries and incoming-parameter fixpoint (WP9); taint and engine hooks including the `cross-file-flow` evidence label (WP10); `mechanism: xfile` twin check (WP11b). Integration added: hook wiring, project config loading for tsconfig aliases, summary-cache wiring, and a fix for secret-entropy summation order.

The key idea that removed false positives: when every caller of a function is found, its parameters take the taint of what callers actually pass, instead of treating all parameters as weakly tainted. If any caller cannot be found, behaviour stays as before, so this only removes false alarms.

Not built: WP12 (framework entry points through base classes in other files) and WP13 (fix-forward on remaining Frame misses). No remaining Frame case needs WP12, and WP13 would tune against one case.

## 5. Is Frame rule-based, and how does it detect vulnerabilities

Source note: Frame's source tree was not on disk for this phase, so this section rests on the earlier source-based analysis (`FRAME_ADOPTION_EXECUTIVE_REPORT.md`, `COMPETITOR_FRAME_VS_THINKSHIELD.md`) and Frame's benchmark README; it should be re-checked against the source if anything here drives a decision.

Frame is not a pure rule or pattern matcher, and it is not a solver-driven prover either. It is a taint-analysis engine driven by built-in catalogues:

1. Catalogue tables: sources, sinks and sanitizers per vulnerability class and language. A new class is added by extending those tables. This is the rule-like part, comparable to our YAML rules plus Go sanitizer tables.
2. Analysis on top of the tables: sources count only at framework entry points; sanitizers are specific to the sink kind (an HTML escaper does not clean a shell command); cross-file function summaries resolve flows through imports, classes, injected services and factories; branch guards on the path (for example an early return on a failed validity check) clear taint.
3. Z3 is a narrow dead-path filter. It removes a finding only when the branch conditions on the path contradict each other.
4. The "solver-verified" label is applied to every taint finding that has a source and a sink, whether or not the solver did any work, so it is not evidence of verification. We did not copy it.
5. Deep (dataflow) analysis applies to Python, JavaScript/TypeScript, Java, C# and C/C++ only; there is no PHP or Go depth, and no infrastructure-as-code or IOC scanner. Its malicious-package check is advisory data, not code analysis.
6. Its benchmark README describes runtime proof: a driver runs the project with a marker string and a spy observes the marker reach the sink (concolic style), not SMT proof. Its own Java result is described as "a recall tie and a false-alarm gap, not a recall win".

What thinkShield now has versus Frame: a larger rule catalogue (551 released rules across several languages, plus secrets, SCA and framework checks), sink-kind sanitizers, guards, constant tables, cross-file summaries and resolvers for Python, JS/TS and Java, and honest evidence labels (`matched`, `data-flow`, `cross-file-flow`). What we do not have: Frame's runtime proof harness, C/C++ memory analysis, and its function-level advisory knowledge base. What Frame lacks: our language breadth (including Go and PHP rules), secrets, SCA, portal integration, and deterministic output we can verify.

## 6. Decisions and risks to review

- Seven corpus cases that expected no findings now expect the new sink rules (they are real vulnerabilities the retired rules had silenced), and one IOC case dropped its `ZS-PY-005` expectation because its argument is constant. Please confirm these changes to the protected corpus.
- New rules revisit retired rules (`ZS-PY-004`, `ZS-JS-012`, `ZS-JAVA-010/011/012`) but only fire on a real source or a proven cross-file flow. Haiku judged 12 of 15 added findings real.
- A small Java-only engine change lets rules match chained calls such as `Runtime.getRuntime().exec`.
- `--cross-file` is off by default. Turning it on by default needs your decision after a CI trial.
- Known resolver limits: subclass overrides are not seen, untyped locals can misresolve against a same-named module variable, Java overload narrowing is approximate.

## 7. Suggested next phase

Remaining false-positive families in section 3, test, CLI and tool-code demotion, bean-validation guards for Java, NoSQL sinks (the dvpwa and NodeGoat misses), `merge.js` prototype pollution, and the secrets work (example keys, placeholders). WP12 and the `js_constructor_dao` case can follow if a real repo needs them.
