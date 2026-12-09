# Scanner precision baseline, 9 December 2026

Recorded before any precision work, so the end of each phase can be compared with it. Scanner: `zero-strike-code-scanner` HEAD 47b288a (rule-set match-semantics revision 11), built with CGO. Binary and raw outputs are kept outside the repos in `C:\Users\MohamedAshmar\playground\zero-strike-bench\baseline-2026-12-09\` (`zerostrike-baseline.exe`, `raw\*.json`, `suite_summary.json`, `score_ts.json`, `score_real_ts_and_frame.json`). The harness (`bench\suite.py`, `score.py`, `score_real.py`) and the five target repos (`bench\targets`) are in `zero-strike-bench\`, so any later build is run the same way: `ZS_BIN=<exe> ZS_OUT=<dir> python suite.py <dir>`.

Flags used: SAST, secrets and framework checks, no SCA, `--no-cache`. Dependency findings are excluded; they are not the target of this work.

## 1. Non-dependency findings on five repos

| Repo | Findings | Highest-volume rule |
|---|---|---|
| NodeGoat (JavaScript) | 15 | |
| pygoat (Python/Django) | 132 | ZS-JS-002 (21) |
| WebGoat (Java/Spring) | 780 | ZS-JAVA-052 (737) |
| vulpy `bad/` (Python/Flask) | 35 | |
| vulnerable-node (JavaScript) | 39 | |
| Total | 1,001 | |

WebGoat's 737 ZS-JAVA-052 findings come from a loader bug (the rule's `callee_pattern` is silently dropped), described in `PLAN_SCANNER_PRECISION_UPLIFT.md`.

## 2. Twin cases (33 labelled vulnerable/safe pairs, Frame's corpus)

| Measure | Baseline |
|---|---|
| Vulnerable file hit | 12 / 33 |
| False alarm on the safe twin | 12 (every hit also fired on its safe twin) |
| Clean separations (hit and no false alarm) | 0 / 33 |
| Python / JS / TS / Java hits | 5/13, 1/7, 2/3, 4/10 |
| Any finding in a safe twin directory | 16 |

Frame on the same cases, for reference: 33 / 33, 0 false alarms (its own corpus, so it favours Frame).

## 3. Seeded vulnerabilities in real apps (Frame's answer key, 10 seeds)

thinkShield 3 / 10 (all in vulnerable-node `db.js`; 0 of 4 Python SQL injections, also 0 with `--enable-graphs`; 0 of 2 NodeGoat NoSQL injections). Frame 7 / 10 in the same harness (9 / 10 with NodeGoat scanned from its repo root).

## 4. Caveats

The twin corpus and answer key are written by Frame's authors. Counts on the five repos are counts, not verified true positives; precision on them is judged separately per run (a model-labelled sample, indicative only). Our own `baseline.md` (100% on a self-authored corpus) is not comparable and is not used.
