# Phase 3 rule evidence: which rules produce false positives

Date: 2026-12-09. Scope: read-only analysis of the thinkShield SAST scanner (working tree with Phases 1-2 uncommitted) against five benchmark repos. All numbers below were computed by script from the raw scanner JSON, the Haiku verdict files, the rule YAMLs, the corpus manifests and the twin cases; none are estimated. Scripts live in the session scratchpad (`an.py`, `an8.py`).

## 0. Headline

- Total non-dependency findings: baseline 1001, Phase 1 240, Phase 2 (current) 253. One rule, ZS-JAVA-052, was 737 of the 1001 baseline findings and is now 1; Haiku judged 24 FP and 1 TP among its 25 sampled Phase 1 removals. Phase 1/2 already removed the dominant noise source.
- Phase 2 Haiku coverage: 121 distinct findings judged (kept + added) of 253 (47.8%). Verdicts: 96 TP, 21 FP, 4 UNSURE. FP = 17.4% of judged. The sample is partial and its selection method is not recorded, so this is a rate over the sample, not over the scan.
- The 21 FP are spread over 18 rules. Only two rules have more than one FP: ZS-HTML-020 (3 of 4 judged) and ZS-PY-025 (2 of 3 judged). Every other noisy rule has exactly one judged FP. Per-rule false-positive rates are therefore not statistically estimable; what the data supports is mechanisms, not rates.
- No rule meets the bar for RETIRE on this evidence. The one rule that did (ZS-JAVA-052) was already gated in Phase 2. Recommendations below are CONVERT (proof-gate or narrow) and DEMOTE.
- Proof-gating alone does not remove semantic-guard false positives. Judged FP rate by rule gate type (Phase 2): rules with `require_real_source` 5 of 20 (25%); `tainted_argument` without `require_real_source` 8 of 28 (29%); rules with neither (pure pattern) 7 of 64 (10.9%); secret rules 1 of 9. By evidence label: `matched` 11 of 77 (14.3%), `data-flow` 4 of 22 (18.2%), `cross-file-flow` 5 of 13 (38.5%). The cross-file label is the least reliable in this sample, because the FPs there come from validators and constants the taint engine does not model (section 3). Pattern rules look better only because the judged pattern findings are dominated by high-yield rules (ZS-PY-016/020/141, ZS-JS-141) that are plainly correct.

## 1. Ranked table: observed false-positive burden (Phase 2, current)

Ranking key: FP count, then FP share of judged, then Phase 2 finding count. "Share of all FP" is FP divided by the 21 judged FPs. "P2 n" is the rule's total non-dependency findings across the five repos in Phase 2, of which only "Judged" were reviewed. Gate: P = pure pattern, T = `tainted_argument`, R = `tainted_argument` + `require_real_source`. Evidence labels are over all P2 findings of the rule (m = matched, d = data-flow, x = cross-file-flow).

| # | Rule | Sev | Gate | P2 n | Judged | TP | FP | UNSURE | FP / judged | Share of all FP | Evidence labels (all P2 n) |
|---|------|-----|------|------|--------|----|----|--------|-------------|-----------------|----------------------------|
| 1 | ZS-HTML-020 template output marked safe | high | P | 9 | 4 | 1 | 3 | 0 | 75% | 14.3% | m9 |
| 2 | ZS-PY-025 SSRF requests.get | high | T | 3 | 3 | 1 | 2 | 0 | 67% | 9.5% | m2, d1 |
| 3 | ZS-HTML-003 inline event handler | med | P | 9 | 1 | 0 | 1 | 0 | 100% | 4.8% | m9 |
| 4 | ZS-PY-008 open() user path | high | P | 4 | 1 | 0 | 1 | 0 | 100% | 4.8% | m4 |
| 5 | ZS-PY-028 Flask redirect | med | T | 1 | 1 | 0 | 1 | 0 | 100% | 4.8% | d1 |
| 6 | ZS-JAVA-019 SSRF java.net.URL | high | T | 2 | 1 | 0 | 1 | 0 | 100% | 4.8% | d2 |
| 7 | ZS-JAVA-037 Statement.execute | high | T | 2 | 1 | 0 | 1 | 0 | 100% | 4.8% | d1, x1 |
| 8 | ZS-JAVA-052 script/expression engine | high | R | 1 | 1 | 0 | 1 | 0 | 100% | 4.8% | d1 |
| 9 | ZS-JAVA-059 JdbcTemplate (real source) | high | R | 1 | 1 | 0 | 1 | 0 | 100% | 4.8% | x1 |
| 10 | ZS-JS-051 location.replace | med | T | 1 | 1 | 0 | 1 | 0 | 100% | 4.8% | x1 |
| 11 | ZS-PY-022 sensitive value logged | med | P | 1 | 1 | 0 | 1 | 0 | 100% | 4.8% | m1 |
| 12 | ZS-PY-026 SSRF requests.post | high | T | 1 | 1 | 0 | 1 | 0 | 100% | 4.8% | m1 |
| 13 | ZS-SEC-005 private-key PEM | crit | secret | 3 | 2 | 1 | 1 | 0 | 50% | 4.8% | none3 |
| 14 | ZS-JAVA-002 ObjectInputStream | crit | P | 2 | 2 | 1 | 1 | 0 | 50% | 4.8% | m2 |
| 15 | ZS-JS-037 SSRF fetch | high | R | 3 | 2 | 1 | 1 | 0 | 50% | 4.8% | d3 |
| 16 | ZS-JAVA-058 JDBC execute (real source) | high | R | 3 | 3 | 2 | 1 | 0 | 33% | 4.8% | d2, x1 |
| 17 | ZS-JS-015 open redirect | med | T | 5 | 4 | 3 | 1 | 0 | 25% | 4.8% | m2, d3 |
| 18 | ZS-PY-186 DB-API execute (real source) | high | R | 5 | 5 | 4 | 1 | 0 | 20% | 4.8% | d1, x4 |

Notes on the table:

- ZS-JAVA-037 and ZS-JAVA-059 are the same location (WebGoat `UserService.java:78`) reported by two rules, so the 21 FP findings are 20 distinct code locations. ZS-JAVA-059 ("Real Source") and ZS-JAVA-037 both fire on `jdbcTemplate.execute(...)`; one finding should supersede the other.
- ZS-PY-078 and ZS-JAVA-005 are in the brief's noisy list but have zero judged FP: ZS-PY-078 has 6 findings, 2 judged, both UNSURE; ZS-JAVA-005 has 11 findings, 2 judged (1 TP, 1 UNSURE). They are treated in section 2 as insufficient-evidence cases, not as demonstrated FP.
- ZS-JAVA-024 and the second ZS-JAVA-019 finding (Maven wrapper downloader) were FPs in Phase 1 and are gone in Phase 2 (ZS-JAVA-024: 1 finding at baseline, 0 now).
- Rules with the largest volume are not noisy in the sample: ZS-PY-016 (23), ZS-PY-020 (19), ZS-PY-141 (14), ZS-PY-173 (12) have 3, 3, 1, 0 judged and zero FP. They are unjudged-heavy, so "no FP observed" there is weak (ZS-PY-173: 12 findings, 0 judged).

Historical FP burden already removed (Phase 1 `removed` verdicts, for context): ZS-JAVA-052 24 FP / 1 TP; ZS-JS-002 5 FP / 15 UNSURE; ZS-JS-015 3 FP. Phase 2 `removed` verdicts: ZS-JAVA-019 1 FP, ZS-JAVA-024 1 FP. Every removal Haiku judged was an FP or UNSURE except one ZS-JAVA-052 TP.

## 2. Classification

Support columns: "Corpus" = number of `benchmark/corpus/*/manifest.yaml` expectations naming the rule; "Twins" = number of `benchmark/twins/*/*/case.yaml` cases naming it. Both counts were computed. "TP lost" is what the proposed change would remove, checked against the files named.

No rule is classified RETIRE. Reason: the highest-FP rules (ZS-HTML-020, ZS-PY-025) each have a judged TP and corpus support, and the other 16 each have exactly one judged FP, so no rule has a "high FP and no TP support" profile that the sample can show.

### CONVERT to proof-gated or narrowed

| Rule | Proposed change | Why | TP that would be lost |
|------|-----------------|-----|-----------------------|
| ZS-PY-025 and ZS-PY-026 (and sibling ZS-PY-073) | Add `require_real_source: true` next to the existing `tainted_argument_index: 0`. This is the same filter already on ZS-JS-037 and ZS-JAVA-056. | All 3 judged FPs (PY-025 x2, PY-026 x1) carry evidence `matched` (weak, parameter-seeded taint) in operator CLI tools; the only judged TP (pygoat `app.py:37`) carries `data-flow`. Corpus cases `vuln_ssrf_get.py`, `vuln_ssrf_post.py` and `vuln_realistic_flask.py` all take the URL from `request.args`, so they survive. | Judged TP lost: 0. Corpus lost: 0 (all use a real request source). Bare-parameter SSRF in helper functions (weak taint) is lost by design. Corpus 2+1, twins 0. |
| ZS-PY-008 | Add the `sanitizer_callee` style filter ZS-PY-022 already uses (callee matching `sanitiz\|redact\|mask\|scrub\|hash`) so a project helper like `_sanitize_username()` inside `os.path.join(...)` is treated as sanitised. Do NOT use `require_real_source`. | The one judged FP (pygoat `views.py:296`) builds a path from a sanitised username in a fixed temp dir. Pure pattern rule; `argument_not_constant` cannot see through a wrapper. `require_real_source` is unsafe here because corpus `vuln_path_traversal.py` is a bare parameter (`open(user_path)`) with no request source. | None from the sanitiser filter beyond helpers literally named sanitiz*/etc. Corpus 2, twin 1 (`xf-py-constant-returning-helper`). 3 other P2 findings (pygoat `app.py:22,43,56`) are unjudged, so the effect on them is unknown. |
| ZS-SEC-005 (private-key-pem) | Require key body, not just the `-----BEGIN ... PRIVATE KEY-----` header: a base64 run of at least 64 characters on the following line(s). | The judged FP (WebGoat `CryptoUtil.java:49`) is a header string literal prepended at runtime. The TP (NodeGoat `server.key`) and the corpus file contain a header plus a body line. | None judged. Corpus 1 (`private-key-pem.txt`, has a body line). One more P2 finding in `CryptoUtil.java:137` is unjudged. |
| ZS-JAVA-052 | Remove or restrict the generic arm `[A-Za-z_$][\w$]*\.(eval\|evaluate)` to engine-like receivers; keep the named MVEL/Ognl/Velocity arms. | Remaining P2 finding is `service.evaluate(configuration)` in WebGoat `CommandInjectionTask5Evaluation.java:60`, matched on the method name; the rule already requires a real source, so the gate cannot help. 24 of 25 sampled Phase 1 removals were the same name-only mechanism. | Judged TP lost: 0 in Phase 2 (the single judged finding is FP). Twin `java-052-mvel-callee` exercises the MVEL arm, which is retained. Corpus 0. The one Phase 1 ZS-JAVA-052 TP that Haiku saw removed is not identified by arm in the data, so which arm it used is unknown. |
| ZS-JS-051 | Add a constant-member-expression filter so `location.replace(Route.START.hash)` (a constant route) does not fire. | Single judged FP (WebGoat `router.js:171`) with evidence `cross-file-flow`, which is labelled a strong fact, so the taint engine is not seeing the argument as constant. Why is not established by this data; it needs an engine trace. | None judged. Corpus 2 (`vuln_location_replace.js`, `vuln_xss_receiver_location_assign.js`). |
| ZS-JAVA-019 | Do NOT add `require_real_source`. The rule YAML records it was tried and reverted because it deleted WebGoat's own SSRF lesson (`SSRFTask2`) and JWT jku attack. Instead extend guard recognition. | Single judged FP (`SSRFTask2.java:36`): the sink is inside `if (url.matches("http://ifconfig\\.pro"))`, a full-string literal match. Guard twins exist (`java-guard-matches-*`: compound, else-branch, other-var, reassigned) yet this shape still fires, so the recogniser has a gap that the twins do not cover. | Not applicable. Corpus 1 (`vuln_url_ssrf.java`). |

### DEMOTE to quality or hardening tier

| Rule | Why | TP lost by default output | Compensating note |
|------|-----|---------------------------|-------------------|
| ZS-HTML-020 (interim, until a proof gate exists) | 3 of 4 judged are FP: `|safe` on a variable that only ever holds server constants (`flash()` messages in vulpy `messages.html` in both `bad/` and `good/`; an `error` string in pygoat `lab.html:22`). The one judged TP (vulpy `posts.view.html:23`, stored `post.text`) is a data attribute. The rule is a pure `argument_literal_matches` on `\|safe`, so it cannot distinguish them. | 1 judged TP (stored XSS) and 5 unjudged P2 findings. Corpus 1 (`vuln_020_template_safe.html`); the html corpus already runs `include_hardening: true`, so it stays green. Twins 0. | The real fix is a proof gate: link the template variable to its `render_template`/`flash` source across the file boundary. A cheaper heuristic, ignoring `|safe` on `messages`/`error`/flash loop variables, trades the 3 FP for name-based blind spots and is not recommended without more labels. |
| ZS-HTML-003 (tentative) | 1 of 1 judged is FP (DB-sourced fixed lab name in an inline handler), 8 of 9 P2 findings unjudged and all 9 are in one repo (pygoat). Pure syntactic `on*="{{...}}"`; its own tags are `csp`, `inline-handler`. | 0 judged TP. Corpus 1 (`vuln_003_inline_handler.html`) and twin 1 (`html-003-onclick-interp`); the html corpus already runs `include_hardening: true`. | Decide after labelling the other 8; one verdict is not enough to demote on its own. |
| ZS-PY-078 | 6 findings, all in vulpy (3 files, `bad/` and `good/`), 0 TP, 2 judged UNSURE ("whether bound values appear in the trace was not verified"). It logs SQL text to stdout; exploit needs read access to logs. | 0 judged TP. Corpus 2 (`vuln_sqlite_trace*.py`); the python corpus already runs `include_hardening: true`. | Consistent with its CWE-532 hygiene character; the evidence is thin (0 FP, 2 UNSURE), so this is a judgement call, not a data-driven one. |

### KEEP and fix in the engine, not the rule

These have one judged FP each and the mechanism lives in taint or guard modelling rather than in the rule file. Changing the rule would cost real detections.

| Rule | Mechanism | Corpus / twins |
|------|-----------|----------------|
| ZS-JAVA-037, ZS-JAVA-059 | Bean-validation `@Pattern(regexp="[a-z0-9-]*")` + `@Valid` on `UserForm` is not recognised as a sanitiser before `jdbcTemplate.execute("CREATE SCHEMA ...")`. One location, two rules (dedupe). | 1 / 0 and 1 / 2 |
| ZS-JAVA-058 | `SqlInjectionLesson8.java:142`: user value inserted into a quoted literal after a helper replaces `'` with `''`; the helper is not modelled as a sanitiser. | 2 / 2 |
| ZS-JS-015, ZS-PY-028 | Both are constants selected by a branch (`isAdmin ? '/benefits' : '/dashboard'`) and an internal `url_for(...)` route with a server-generated filename; constant propagation through ternary and `url_for` is missing. | 1 / 4 and 3 / 0 |
| ZS-JS-037 | `window.location.origin + data-url` plus a query-string token: the host is fixed, only a query parameter is attacker-controlled. A prefix guard like ZS-PY-028's `^(/\|\s*["']/)[A-Za-z0-9_.~-]` has no JS analogue here. | 1 / 0 |
| ZS-PY-186 | `libuser.py:61`: tainted-looking function whose only caller passes hardcoded seeds. Caller-context reachability, not a rule defect; the other 4 judged are TP. | 3 / 2 |
| ZS-JAVA-002 | `ois.readObject` is a pure callee match; the one FP is a method with no callers anywhere in the checkout (dead code). Reachability, not rule logic. The 1 judged TP is a real request-derived deserialisation. | 1 / 0 |
| ZS-PY-022 | Fires in CLI brute-force tooling (vulpy `httpbrute.py:26`) where the "secret" is a wordlist guess. See the family note below; a file-role exclusion fits better than a rule edit. Corpus cases (`vuln_sensitive_log.py`: `logging.info(password)`) require the bare-name form to keep firing. | 2 / 0 |

### Not classifiable on this data

ZS-JAVA-005 (11 findings in WebGoat, 2 judged: 1 TP in `JWTRefreshEndpoint.java:45`, 1 UNSURE lesson placeholder) and ZS-PY-173 (12 findings, 0 judged) are high-volume and underlabelled. Judge them before deciding anything.

### What a blanket proof gate would cost

Adding `require_real_source` to every `tainted_argument` rule that currently has weak (`matched`) evidence would remove 4 judged FPs (ZS-PY-025 x2, ZS-PY-026 x1, ZS-JS-015 x1) but also 8 judged TPs (ZS-JS-001 x3, ZS-JS-015 x1, and one each of ZS-JS-025, ZS-JS-060, ZS-JS-091, ZS-JS-021). Gating must be per rule, and only where the weak-taint population is demonstrably CLI/tool code (the SSRF pair).

## 3. Noisy rule families and mechanisms

| Family | Rules | Mechanism of the false positive | Evidence |
|--------|-------|----------------------------------|----------|
| Constant output marked safe | ZS-HTML-020, ZS-HTML-003 | Rule matches the syntax (`|safe`, `on*="{{ }}"`) with no knowledge of what the interpolated variable holds. The variables here are server constants (`flash("...")` literals, fixed `error` strings) or DB rows seeded by a management command. | HTML-020: 3 FP of 4 judged; vulpy flash messages in both `bad/` and `good/`; HTML-003: pygoat `_sidebar.html:87`. |
| SSRF and logging in operator tools | ZS-PY-025, ZS-PY-026, ZS-PY-022 | Weak taint seeds every function parameter and CLI option as attacker-controlled. The files are operator-run client tools (vulpy `httpbrute.py`, `generate_bad_passwords.py`, `api_list.py`) that call a fixed or operator-chosen host and log wordlist guesses; there is no privilege boundary. All 3 SSRF FPs are evidence `matched`. | 4 judged FP, all in vulpy utilities; 1 judged TP (pygoat `app.py:37`, `data-flow`). The engine already has test-file roles (`py-test-role-*` twins); a CLI-tool role is the natural extension. |
| Name-only callee match | ZS-JAVA-052 | Generic receiver arm fires on any `x.evaluate(...)` / `x.eval(...)`. At baseline this was 737 findings; Phase 1 removed 24 of 25 sampled FPs, one remains (`service.evaluate(configuration)`). | Phase 1 removed: 24 FP, 1 TP. Phase 2 residual: 1 FP of 1. |
| Open-redirect and location sinks on constants | ZS-JS-015, ZS-JS-051, ZS-PY-028 | Destination is a constant or a branch between constants (`user.isAdmin ? '/benefits' : '/dashboard'`, `Route.START.hash`, `url_for(...)`). Taint engine does not constant-fold these. | 3 FP (one each); ZS-JS-051 is labelled `cross-file-flow`, so the engine believed it had proven a flow. |
| SSRF on constrained URLs | ZS-JAVA-019, ZS-JS-037 | `url.matches("http://ifconfig\\.pro")` (full-string equality to a constant) guards the sink; or the host is `window.location.origin` and only a query parameter is tainted. The destination host is not attacker-controlled. | 2 FP; the Maven-wrapper FP (build-time `urlString`) was already removed in Phase 2. |
| Unmodelled validators on SQL sinks | ZS-JAVA-037, ZS-JAVA-058, ZS-JAVA-059, (ZS-JAVA-024 removed in Phase 2) | Bean-validation annotations (`@Pattern` + `@Valid`) and helper-based quote escaping are not recognised as sanitisers. ZS-JAVA-024 was `String.format` with a constant pattern from another file. All carry `data-flow` or `cross-file-flow` evidence. | 3 FP in the P2 sample (2 distinct locations for 037/059). |
| Reachability and caller context | ZS-PY-186, ZS-JAVA-002 | Real sink with real tainted-looking data, but the only caller passes constants (`db_init.py` seed accounts) or there is no caller at all (`SerializationHelper.fromString`). Haiku marked these FP because no attacker-controlled bytes arrive in the checkout; they are latent-risk findings. | 2 FP. |
| Literal header without body | ZS-SEC-005 | `-----BEGIN ... PRIVATE KEY-----` appears as a string constant in code that builds a PEM at runtime. | 1 FP of 2 judged; the TP is a committed key file. |
| Syntactic path rule | ZS-PY-008 | Non-constant argument to `open()` flagged without seeing a project-local sanitiser wrapper. | 1 FP of 1 judged; 3 more findings unjudged. |

Brief-listed rules with no judged FP: ZS-PY-078 and ZS-JAVA-005 show UNSURE only (section 2). The other brief-listed rules (ZS-HTML-020, ZS-PY-025/026, ZS-JAVA-052/019/024/037/059, ZS-JS-037/051, ZS-PY-022) appear in the table above.

## 4. Caveats: what this data cannot prove

1. Sample size. 121 of 253 Phase 2 findings were judged (47.8%); 10 of the 18 noisy rules have exactly one judged finding, and 15 of the 18 have three or fewer. A rule shown at "100% FP" is 1 of 1. Rates in section 1 are descriptive only and must not be read as precision.
2. Selection bias. How Haiku's `kept` sample (about 25 per repo) was drawn is not recorded. If it was random, the 17.4% FP rate is an estimate over the scan with wide error; if it was stratified or top-ranked, it is not. Phase 2 `added` findings (15 judged) were selected because they are new, not at random.
3. Five repos, all deliberately vulnerable training apps. WebGoat, pygoat, vulpy, NodeGoat and vulnerable-node over-represent real vulnerabilities and under-represent production code, where the pattern rules' FP rate could be much higher. Conversely, "FP" verdicts on vulpy `bad/` vs `good/` or on lab code depend on how the judge treated intentionally insecure fixtures.
4. Haiku is a single model's judgement. There is no second labeller, no inter-rater agreement and no ground truth beyond its reasoning. Some verdicts are about reachability or latent risk (ZS-PY-186 `libuser.py:61`, ZS-JAVA-002 dead code) where a security reviewer might say TP. Verdicts were not re-verified against source, except that `SSRFTask2.java:36`, `UserService.java:78`, `router.js:171` and `CommandInjectionTask5Evaluation.java:60` were opened and agree with the stated reason.
5. Duplicate counting. The same location in two rules (ZS-JAVA-037/059 at `UserService.java:78`) counts as 2 FP findings but 1 code location; some verdict files list the same finding in both `kept` and `added`, which were de-duplicated here by repo, normalised path tail and line. File paths in verdict files are relative for some repos and absolute for others, so matching to raw JSON used (rule, repo, basename, line); two vulpy `messages.html` copies share a basename and line and were joined via their path tails.
6. The gate classification (P/T/R) is derived from non-comment YAML lines (`tainted_argument: true`, `require_real_source`). Rules in `ZS-SEC-*` and `ZS-CFG-*` are not YAML rules in `internal/rules/data` and were grouped as "secret/cfg". Only 7 rule YAMLs currently set `tier` (5 hardening, 2 quality: ZS-HTML-001/005/008/011/027, ZS-PY-023/024), so "demote" assumes the existing tier mechanism accepts a new tier assignment on these rules without further code change; that was not checked.
7. Corpus and twin counts are expectation counts (a case can assert several rules) and are inventory, not coverage quality. A "TP lost" statement is verified only for the cases named (e.g. the three SSRF corpus files do read `request.args`); other proposed changes were not executed against the corpus, so the loss claims are by inspection, not by running `go test` or the bench harness.
8. Unjudged findings. 132 of 253 Phase 2 findings carry no verdict. Zero observed FP on a rule with few or no judged findings (ZS-PY-173, ZS-PY-016's 20 unjudged, ZS-JAVA-005's 9 unjudged) is absence of evidence. Section 1 lists only rules with at least one judged FP, so it cannot rank noise that was never sampled.
9. Dependency findings were excluded per the brief; SCA false positives (advisory applicability, transitive reachability) are out of scope here.
10. The engine-side mechanism for ZS-JS-051 (why a constant `Route.START.hash` is labelled `cross-file-flow`) and for ZS-JAVA-019's `matches` guard gap were not traced; both are hypotheses until someone runs the engine on those lines.
