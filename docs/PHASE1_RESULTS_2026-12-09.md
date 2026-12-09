# Scanner precision uplift: Phase 1 results (2026-12-09)

Compares the baseline scanner (HEAD 47b288a, `zerostrike-baseline.exe`) with the Phase 1 build (`MatchSemanticsRevision` 13, `zs-phase1-final.exe`). Both binaries and all raw outputs are in `zero-strike-bench\` (`baseline-2026-12-09\`, `phase1\`). Scope: WP1 to WP10 built. WP11 (ZS-PY-186) not built, it needs owner approval. Nothing is committed yet.

Correction to the baseline doc: the corpus bench at HEAD was TP=681 FP=33 FN=0, not FP 0.

## Measured results

| Measure | Baseline | Phase 1 |
|---|---|---|
| Findings, 5 repos (excluding dependency findings) | 1001 | 240 |
| NodeGoat | 15 | 15 |
| pygoat | 132 | 111 |
| WebGoat | 780 | 43 |
| vulpy | 35 | 35 |
| vulnerable-node | 39 | 36 |
| Findings added by Phase 1 | n/a | 0 |
| Corpus bench (TP / FP / FN) | 681 / 33 / 0 | 681 / 0 / 0 |
| Own twin harness | 58 pairs | 57 of 58 markers hit, safe-side false alarms 28 -> 4 |
| Frame real-app key (10 seeded vulns) | 3 / 10 | 3 / 10 |

The 761 removed findings are 736 ZS-JAVA-052 and 22 ZS-JS-002 (callback and loader noise), plus 3 ZS-JS-015 redirects that were encoded or guarded.

## Haiku evaluation (independent judgement, sampled)

Haiku read the code at each finding and judged it without being told the scanner's verdict. Samples: up to 25 removed and 25 kept findings per repo.

| Repo | Removed: FP / TP / unsure | Kept: TP / FP / unsure |
|---|---|---|
| NodeGoat | none removed | 14 / 1 / 0 |
| pygoat | 5 / 0 / 15 (20 judged) | 22 / 2 / 1 |
| WebGoat | 24 / 1 / 0 | 19 / 6 / 0 |
| vulpy | none removed | 18 / 4 / 3 |
| vulnerable-node | 3 / 0 / 0 | 25 / 0 / 0 |
| Total | 32 / 1 / 15 (48 judged) | 98 / 13 / 4 (115 judged) |

- Of the 33 removed findings Haiku could decide, 32 were false positives. The one "true positive" (WebGoat clientSideFiltering.js:38) is a real innerHTML issue that the wrong rule (ZS-JAVA-052) matched by accident. It is a DOM XSS gap in the JS rules, not a lost detection.
- 15 pygoat removals are unsure: innerHTML sinks whose server-side origin Haiku could not trace. They need a human look before anyone claims they were all false.
- Remaining precision on the kept samples: 98 of 115 (85%) true positive, 88% when unsure is excluded. This is a sample, not a population figure.

## Known remaining false positives (next targets)

NodeGoat session.js:117 (redirect to one of two constants); WebGoat ZS-JAVA-019, ZS-JAVA-024, ZS-JAVA-052 (wrapper call), ZS-JS-037, ZS-JS-051, ZS-SEC-005; vulpy 4 false and 3 unsure (see `phase1\haiku\verdict_vulpy.json`); vulnerable-node clean-escaped.js guard accepts `/\host`.

## Not improved

Recall. The real-app key is unchanged at 3/10 (vulpy and dvpwa SQL injection, NodeGoat NoSQL injection, merge.js prototype pollution are still missed). Java Runtime.exec (ZS-JAVA-011/012) and JS exec (ZS-JS-012) rules remain retired, so command injection has no live coverage there. Frame's own twin cases show 11 of 33 hits versus 12 before: the lost hit was ZS-JAVA-052 noise on an XSS fixture.

## Open items

Five twin gaps remain: java-parseint-runtime-exec, py-summary-same-name-defs, py-summary-pass-through-helper, harness-py-gap, go-atoi-multivalue-sanitizer. `TestAllRules_HaveCoverageInBenchmarkCorpus` fails at baseline and now (29 rules lack corpus fixtures).
