# Frame vs **think**Shield: competitor teardown and benchmark

Date: 9 December 2026. Author: Claude Code, for the founder. Status: internal, not for customers.

## Verdict

Frame is the better SAST engine today. On the one dimension that decides whether a security team keeps a scanner, telling a real flaw from a safe look-alike, it beats the thinkShield scanner by a wide margin, and the gap shows up on real apps, not only on its own test corpus. Frame found 7 of 10 seeded vulnerabilities in four pinned open-source apps (9 of 10 once NodeGoat is scanned from the repo root); thinkShield found 3. On 33 labelled vulnerable/safe twin cases Frame scored 33 hits with 0 false alarms; thinkShield scored 12 hits, and every one of those 12 also fired on the safe twin, so it separated vulnerable from safe in none of them.

thinkShield still wins on four things Frame does not have: it is roughly 2 to 40 times faster, it covers Go and PHP with real rules, it ships an indicator-of-compromise scanner, and it is a product (portal, RBAC, review workflow, auto-fix, MCP, compliance) where Frame is a CLI. That is a real moat, but it is a moat around a weaker engine. The engine is what the portal's value rests on, so the engine is where the money should go.

We also found a live defect in our own scanner during this exercise (section 6). It alone explains why WebGoat produced 777 SAST findings for us against 79 for Frame.

## 1. What was run

Frame 1.4.0 (`frame-security[scan]`, installed from the cloned main branch into an isolated venv; advisory data pulled from its public Hugging Face dataset). thinkShield scanner built from `zero-strike-code-scanner` HEAD (commit 47b288a), because the prebuilt `zerostrike.exe` in that folder was older than HEAD.

Targets, all intentionally vulnerable public apps: NodeGoat (JavaScript), pygoat (Python/Django), WebGoat (Java/Spring), plus vulpy, dvpwa and vulnerable-node at the commits Frame's answer key pins. Frame was run with `--sca --iac`; thinkShield with `--enable-secrets --enable-sca --enable-framework-checks`. Raw outputs are in the session scratchpad under `bench/out/`.

## 2. Benchmark results

| Measure | Frame | thinkShield |
|---|---|---|
| Labelled twin cases, vulnerable found (33 cases: Python 13, JS 7, TS 3, Java 10) | 33 / 33 | 12 / 33 |
| Same cases, false alarm on the safe twin | 0 | 12 (every hit) |
| Python / JS / TS / Java hit rate | 13/13, 7/7, 3/3, 10/10 | 5/13, 1/7, 2/3, 4/10 |
| Seeded vulns in real apps (10 seeds, 4 apps) | 7 / 10 (9 / 10 with NodeGoat scanned from repo root) | 3 / 10 |
| Python SQL injection seeds (4) | 3 / 4 | 0 / 4, also 0 / 4 with `--enable-graphs` |
| Scan time, NodeGoat / pygoat / WebGoat | 40 s / 27 s / 345 s (SCA and IaC on, offline advisories) | 1 s / 13 s / 20 s (no SCA) |
| Average time per labelled case (two scans) | 1.76 s | 0.54 s |

Real-app volume, all non-dependency findings (SAST, secrets, config):

| App | Frame | thinkShield |
|---|---|---|
| NodeGoat | 20 (16 taint-proved, 4 secret) | 15 |
| pygoat | 71 | 132 |
| WebGoat | 79 | 780 (737 from one rule, see section 6) |

Dependency findings are close to parity: pygoat 587 vs 587, WebGoat 36 vs 36, NodeGoat 379 (232 distinct advisories) vs 219 for us. Counting conventions differ, so treat NodeGoat as "Frame reports more", not as a precise ratio.

NodeGoat in detail: both tools found the three `eval` injections in `contributions.js`, the SSRF in `research.js` and the open redirect in `index.js`. Frame also found all five NoSQL injections (the textbook NodeGoat flaw, in the DAO files), three XSS, a command injection in `Gruntfile.js`, and a ReDoS. We missed every NoSQL injection. We found one thing Frame did not: the second open redirect in `session.js:117`, plus the private key file and the config secrets.

WebGoat SQL injection lessons: we flag 32 files across the sqlinjection and challenge packages, Frame 19, but our flags there come overwhelmingly from the broken rule in section 6, so file count is not a coverage measure. Only 10 of our files carry an actual SQL rule. Frame flagged 14 files as `sql_injection`, including Lessons 3, 4 and 5b and the challenge 5 login that we labelled with the wrong rule.

## 3. Caveats that matter

The 33-case corpus and the real-app answer key are written by Frame's authors, so they favour Frame. I used their own scoring rule (a hit is a finding within two lines of the labelled sink; a finding there on the safe twin is a false alarm). That is the reason the real-app result matters more than the twin result: it is the same direction on code Frame's authors did not write, though the answer key is still theirs.

Frame's published claim is 10 of 10 on the real-app key. I reproduced 7, or 9 when scanning NodeGoat from the repo root. The NodeGoat miss under `app/` is a harness effect (its framework detection reads the root `package.json`). The dvpwa static async DAO miss I could not reproduce. Vendor numbers on the Frame README (XBOW/ZeroPath 78.8%, OWASP 80.9, BAC-Bench 22 of 30) were not rerun and should be read as claims.

Our own `baseline.md` reports 100% precision and 100% recall on 450 cases. That corpus is self-authored and saturated; it cannot separate us from anyone and it did not predict either the twin result or the WebGoat noise. Do not quote it externally as an accuracy figure.

No hand-triage of precision on pygoat, NodeGoat or WebGoat was done, so "findings" above are counts, not true positives. One run per tool, Windows, 20 cores; memory was not measured. 128 Linux-only container fixtures in Frame's repo were skipped because their filenames contain a colon, which Windows cannot create; they are irrelevant to these runs.

## 4. How each one works

Frame is a Python tool (277 modules, about 122,000 lines) that is two products in one. The lower half is a separation-logic solver on Z3. The upper half, `frame/sil`, parses source with tree-sitter into its own intermediate language (SIL) for Python, Java, JavaScript/TypeScript, C/C++ and C#. A `ProjectContext` builds one program for the whole repository and runs a fixpoint over the import graph, so a request read in a controller and a query run three files away is one flow. Each flow is then checked by Z3 for feasibility, and every finding carries an evidence level (matched, data-flow, solver-verified, exploit-confirmed), which is what makes `--fail-on-evidence` possible in CI. Sources, sinks and sanitizers live in TOML "packs" (121 for frameworks) and its vulnerability database is a public dataset, both separate from the engine. Around that sit dependency reachability, secrets in git history, Kubernetes/Terraform/Docker policy, container images, AI and MCP checks, baselines, `verify`/`diff`, and an optional LLM layer for business logic and access control. A GitHub Action and an MCP server exist; I found no web UI or multi-user platform in its repo.

The thinkShield scanner is a Go binary (about 23,000 lines of non-test code in `internal/`) with about 1,000 embedded YAML rule files. It parses with tree-sitter through CGo into a shared IR for seven languages plus HTML, matches rules through an indexed engine, and does taint tracking that is intra-procedural with file-scoped function summaries. The README and code both state the limit plainly: there is no cross-file call graph (`graph.CallGraph` is a stub), and the CFG/DFG layer is Python-only and opt-in. It runs four modalities in one pass (SAST, secrets, SCA against live OSV, framework misconfiguration) plus an IOC scanner for install-hook downloaders, encoded payloads and compromised actions. Output is JSON, SARIF and HTML with content-based fingerprints that survive reformatting.

The architectural difference is one sentence: Frame reasons about the whole program and proves a flow, we match a pattern inside one file and ask whether the argument looks tainted. Our design is fast and simple and cannot see what the twin cases test, a sanitizer or a source living in another file. That is why we flag both twins.

## 5. What they have that we do not

Whole-repo cross-file taint, which is the headline gap and the reason for most of the numbers above. A solver-backed evidence ladder, so findings are ranked by proof, not by rule confidence. Broken-access-control and business-logic detection (IDOR, missing authorization, mass assignment) with an LLM-assisted hunt. Reachability-ranked dependency findings that say whether your code calls the vulnerable function, fix planning, SBOM and VEX output. Live verification of leaked credentials against the provider, and scanning of git history. Infrastructure as code and container image checks. AI-app and MCP-server security checks. Baselines, `diff`, `verify` that a fix removed the bug, and reproducible proof tests. C and C++ memory-safety analysis. Rules and advisories as versioned open data that update without a release. Eleven SCA ecosystems against the three our README documents (the code also handles pip and NuGet).

## 6. A defect we found in our own scanner

Rule ZS-JAVA-052 ("Script/Expression Engine Injection") fires on any two-segment call that receives a tainted argument, although its `callee_pattern` should only allow `MVEL.eval`, `Ognl.getValue`, `Velocity.evaluate` and `*.eval`/`*.evaluate`. A file with a servlet reading a header and then calling `log.debug("x {}", lang)`, `foo.bar(lang)` or `new URI(lang)` produces a high-severity "remote code execution risk" finding; `x.eval(lang)` also fires, and `lang.equals(..)`, `lang.trim()` and `System.out.println` do not. On WebGoat it accounts for 737 of 777 SAST findings, spread over 148 of 167 flagged files, all rated high with medium confidence. Reproduction is a seven-line Java file against the HEAD build. The root cause is not yet located; the pattern is a top-level `match` callee pattern, and the filter-level handling in `engine/jsfamily.go` is not where it fails. This is a customer-visible false-positive flood for any Java project and should be treated as the first fix.

## 7. What we have that they do not

Speed: roughly 17 times faster on a 1,000-file Java repo and under a second on a small Node app, with a single static binary and no Python, Z3 or model downloads. Real rule coverage for Go and PHP (Frame runs those only through an LLM pass). A clean HTML report and SARIF with stable fingerprints. The IOC scanner for supply-chain indicators in CI configs and install hooks. Most important commercially, the platform: portal with RBAC and viewer/auditor roles, accepted-risk review and expiry, compliance audits, Auto-Fix with batched pull requests, AI analysis with budgets, notifications, MCP for admins and users, and CI/CD timeout handling. None of that exists in Frame, and a CLI cannot grow it quickly.

## 8. What I would do

First, fix ZS-JAVA-052 and add a regression test using the seven-line repro, then rerun WebGoat and re-baseline. Second, stop treating `baseline.md` as an accuracy claim and adopt Frame's twin-case idea: every rule gets a vulnerable file and a safe twin, scored by the same hit-within-tolerance rule, and the metric that matters is false alarms on twins. Third, decide the cross-file question deliberately, because it is the whole gap. A two-phase scan (summaries first, matching second) is the design our roadmap already points at; it needs to be scheduled, starting with Python and JavaScript where Frame's lead is largest, and Java next. Fourth, add NoSQL injection sinks for the MongoDB driver, since we missed the single most recognisable NodeGoat flaw. Fifth, consider an optional bridge: the portal already treats the scanner as a replaceable binary, so running Frame as a second engine behind the same ingestion path is cheaper than catching up on the solver, and would turn a competitor into a feature. That needs a licence check (Frame is Apache 2.0) and a decision on whether we want to depend on it.

Do not compete on its home ground by writing a solver. Compete on speed, on the platform, and on getting cross-file taint good enough that the twin cases stop firing on both sides.
