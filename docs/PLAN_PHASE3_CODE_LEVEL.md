# Phase 3 code-level build plan (Opus): from pattern matches to proven flows, scanner `zero-strike-code-scanner`

Date: 9 December 2026. Status: proposed; build starts when the owner answers section 9. Base: the Phase 2 working tree on `feat/precision-phase1` (HEAD 47b288a plus the uncommitted Phases 1-2 diff, `MatchSemanticsRevision` 14). Builders: Sonnet, one per work package, in worktrees, patch-merged. Testers: Haiku. Inputs: `PHASE3_RULE_EVIDENCE.md` (which rules are noisy and why), `PHASE3_CODE_MAP.md` (where the code is), `PHASE2_RESULTS_AND_COMPARISON_2026-12-09.md`, `PLAN_PHASE2_CODE_LEVEL.md` (format and conventions reused here), `PLAN_SCANNER_PRECISION_UPLIFT.md` (parent plan, Phase 3 items P3-1..P3-3).

Owner goal: the scanner should decide whether code is actually vulnerable, not only that a dangerous call is present. Fewer false positives, more real true positives. Owner decisions already taken: (1) `--cross-file` becomes ON by default, `--cross-file off` stays as a fallback; (2) noisy rules are converted, narrowed or demoted per the evidence document (none qualifies for pure retirement); (3) the next step in flow understanding is flow-sensitive ordering inside a function, plus the specific resolution and constant gaps the evidence names.

## 0. What checking the code changed

Claims re-checked in the working tree on 2026-12-09 (others are taken from the code map as written):

1. `pipeline/scanner.go:112` is `crossFile := cfg.CrossFile == "on" && cfg.Precision != "legacy"`, and `cmd/zerostrike/scan.go:451` registers the flag with default `"off"`. Flipping only the flag default would leave every programmatic `ScanConfig{}` off, including `internal/benchmark/score.go:87` (the corpus gate). The predicate must become `cfg.CrossFile != "off"`. Consequence: **the corpus bench has never run with cross-file on**; the "697/0/0 under cross-file on" figure in the Phase 2 results was measured with it off. WP1 re-measures it.
2. `version.go:68` is `MatchSemanticsRevision = 14`.
3. ZS-PY-025/026/073 use `callee: requests.get|post|put` with `tainted_argument_index: 0` and no `require_real_source`. A one-line YAML change each, as the evidence document says.
4. ZS-JAVA-052's `callee_pattern` still ends in the generic arm `[A-Za-z_$][\w$]*\.(eval|evaluate)`, alongside `require_real_source: true`. The real-source gate cannot help; the arm must narrow.
5. `sanitizer_callee` exists only inside the `logged_identifier` filter (ZS-PY-022; engine.go:1194). It is **not** available on `argument_not_constant`, so the ZS-PY-008 conversion needs a small engine change (WP6), not a YAML edit.
6. ZS-JAVA-037's `callee_matches` includes `jdbc|template` receivers, which is why it double-reports the same `jdbcTemplate.execute` line as ZS-JAVA-059. Narrow 037 (WP2b) rather than invent a supersedes mechanism.
7. `tier:` is already a top-level rule key (`ZS-HTML-001.yaml:13 tier: hardening`), so demotions are YAML edits; caveat 6 of the evidence document is resolved.
8. The PEM detector (`secrets/scanner.go:120`) matches the header line only; the body requirement is a Go change.
9. `facts.go` has the ordered per-function walk (`stmt` 828, `assign` 875, scoped `lookup` 263); WP5 copies that model for verdicts rather than reusing `graph.NewCFG` (Python-only).
10. Portal `cloud_scan_service.py:356-372` never passes `--cross-file`, so cloud scans inherit the new default with no portal code change; the portal change is an escape hatch only.

## 1. Targets (measured, with the default build, i.e. cross-file on)

| Gate | Target | Phase 2 today |
|---|---|---|
| 5-repo precision, Haiku-judged, unbiased sample (section 8) | point estimate at least 88% TP among decided, reported with a 95% Wilson interval per repo and pooled; the interval is reported whatever it is | 80% on a kept sample whose selection was not recorded (not comparable; section 8 re-judges a Phase 2 sample with the same protocol to give a like-for-like baseline) |
| Known Phase 2 false positives (20 distinct locations, evidence doc section 1) | at least 14 of 20 removed or moved out of the default tier, each attributed to a WP | 20 present |
| Added findings vs Phase 2 | at least 80% TP among decided; every added FP itemised with cause | n/a |
| Protected true positives | zero lost (Phase 1 set, Phase 2 Haiku TPs, Frame hits, corpus `expect` entries) | n/a |
| Frame 33-case suite | at least 32 hits, 0 safe-side false alarms (no regression); 33/33 if WP10 lands | 32 / 0 |
| Frame real-app key (10 seeded) | at least 8/10 (dvpwa via WP11, NodeGoat NoSQL via WP10); 9/10 if WP12 finds `merge.js` | 6/10 |
| Corpus bench with cross-file on | FP 0, FN 0, TP at least 697 plus new cases | 697/0/0, measured off |
| Own twin harness | every non-gap case passes; safe-side false alarms at most 4 (from 12) | 118 pairs, 12 safe-side false alarms |
| Secrets twins and corpus | 0 safe-side false alarms; every provider-format corpus key still found | n/a |
| Determinism | byte-identical JSON for `--workers 1` and `--workers 0` on all 5 repos, default flags, `--no-cache` | yes |
| Scan time and memory | default (on) cold `--no-cache` at most 2x the `--cross-file off` time per repo at `--workers 1`; peak RSS on WebGoat at most 2x off | unmeasured on a clean run |

What is **not** promised: Frame-level parity. Frame has a runtime marker harness and a narrow Z3 dead-path filter; this plan builds neither, and we tuned Phase 2 against Frame's own suite, so its 32/33 is not a blind result. The blind holdout (parent plan P0-4) still does not exist; until it does, no claim beyond these five training repos, the corpus and our own twins should be made in release notes. The 5 repos are deliberately vulnerable training apps: a precision number from them does not transfer to production code.

## 2. Conventions for every builder

- Base. D7 (section 9): if the owner agrees, the integrator commits Phases 1-2 on `feat/precision-phase1` (one local commit, no push) and every worktree branches from it. Otherwise the integrator writes `C:\Users\MohamedAshmar\playground\zero-strike-bench\patches\phase2-final.patch` once (`git add -N . && git diff --binary HEAD`) and every builder applies it to a worktree off 47b288a with `git apply --whitespace=nowarn`; `go build ./...` must pass before the first edit.
- Worktree `C:\Users\MohamedAshmar\playground\zero-strike-bench\wt3\<wp>`, branch `wt3/<wp>`. No commits, no stash. Output `git add -N . && git diff --binary > ...\patches\p3-<wp>.patch` against the base. Write the patch at every checkpoint (after tests first go green, then at the end), so a builder stopped by a rate limit can be resumed with `SendMessage` from the last patch rather than restarted.
- Integrator applies patches in the stated order with `git apply --3way`. A conflict goes back to the WP's builder, except the append-only files listed in section 5, which the integrator merges by concatenation.
- Edit only the files the WP lists. Need another file: stop and report.
- Single owners: `internal/version/version.go` only WP1 (14 to 15) and WP15 (history line). `internal/ir/serialize.go` only WP7a. `internal/engine/guards.go` only WP8. `internal/engine/context.go` only WP6. `internal/engine/engine.go` only WP5. `internal/analyzer/taint/taint.go`: WP5, then small fixed hunks by WP6 and WP7b in wave 3 (section 5).
- Commands from the worktree root: `CGO_ENABLED=1 go build ./... ; go vet ./...`, then `CGO_ENABLED=1 go test ./cmd/... ./internal/...`. Allowed pre-existing failures: `internal/rules TestAllRules_HaveCoverageInBenchmarkCorpus` (count must not rise above its Phase 2 value; every new rule brings a corpus case) and `internal/scanner/sca TestInventoryEqualsParsedDeps`.
- Corpus bench: `CGO_ENABLED=1 go run ./cmd/zerostrike-bench --min-recall 0.98 --max-fp 0` (after WP1 this runs cross-file on). FP 0, FN 0.
- Twins: `CGO_ENABLED=1 go test ./internal/twin/ -v -run TestTwins`; record the `TWIN SUMMARY` line in the WP report.
- Every WP adds twin pairs before the fix (vulnerable side with `zs-expect` markers, safe side clean), checks the safe side fails on the base, then fixes. Fixtures are synthetic. Never copy Frame or benchmark-repo files into the scanner repo. No real credentials. No test-framework imports in twin files (content role would demote them).
- Precision changes may only remove or demote when the mechanism is proven for that shape; anything ambiguous behaves as today. Strong taint always wins.
- Determinism rules from Phase 2 hold: sorted map iteration for anything that feeds output, slices crossing goroutines written by index.
- WP report (in the builder's final message, not a file): files touched, tests added, `TWIN SUMMARY`, corpus result, and a 5-repo diff against the Phase 2 binary (`zs-phase2-final.exe`) keyed by (repo, relative file, line, rule), each removal labelled with the Phase 2 Haiku verdict if one exists.

## 3. Work packages

Effort in engineer-days. "Corpus impact" is what the corpus bench should show; "Risks" names the TP that could be lost.

### Wave 1 (independent, parallel)

#### WP1: cross-file on by default (1.5 d)

Files: `cmd/zerostrike/scan.go`, `internal/pipeline/{config.go,scanner.go}`, `internal/benchmark/score.go`, `cmd/zerostrike-bench/main.go`, `internal/twin/twin.go` (comment only), `internal/version/version.go`, six stale `benchmark/twins/**/case.yaml` (`java/xf-java-interface-single-impl`, `javascript/xf-js-sanitizer-module`, `javascript/xf-js-this-field-dao`, `python/xf-py-fastapi-depends`, `typescript/xf-ts-barrel-cycle`, `typescript/xf-ts-param-property`), `README.md`, tests named below. Portal (separate patch `p3-wp1-portal.patch`, portal repo): `backend/app/core/config.py`, `backend/app/services/cloud_scan_service.py`, its test, `docs/LOCAL_DEV_SETUP.md`.

- Flag default `"on"`, help text `cross-file analysis: on (default) | off (fallback)`. Validation unchanged (`""`, `on`, `off`).
- `pipeline/scanner.go:112`: `crossFile := cfg.CrossFile != "off" && cfg.Precision != "legacy"`. `config.go` comment: `""` means on.
- Cache key: `ruleSetHash` keeps appending `"|xfile|on"` when on; `off` keeps today's key. Add `TestRuleSetHashCrossFileModes`: `""` and `"on"` equal, `"off"` different.
- `sast.Options.CrossFile` zero value stays `false` (direct `sast.New` callers in engine and content-role tests are unaffected); only the pipeline decides.
- `benchmark/score.go`: `ScanConfig{..., CrossFile: opts.CrossFile}`; `zerostrike-bench --cross-file on|off`, default `on`.
- Version 14 to 15, history line "Phase 3: cross-file on by default" (WP15 extends it).
- Twin harness already sets `CrossFile` explicitly; fix the doc comment at twin.go:50-55. Replace the six stale `reason: "cross-file resolver not built"` with the real reason found by running each case (or remove `known_gap` if it now passes; the harness will say "known gap fixed").
- Tests whose expectations assumed off: run `pipeline/{cache,determinism,disabled_rules,extra_rules,framework,ioc,scanner_integration,validation}_test.go` and `scanner/sast/xfile_pass_test.go`; where a test asserts off-mode behaviour, set `CrossFile: "off"` explicitly rather than changing the assertion. List each in the report.
- README: replace the stale line 380 ("no cross-file call graph"), add a flag section: what cross-file does, `off` as a fallback for memory-constrained runners, evidence labels.
- Portal: setting `scanner_cross_file: bool = True` (env `SCANNER_CROSS_FILE`); when false, `cloud_scan_service` appends `--cross-file off`. No UI. Test: argv contains `--cross-file off` only when false. Docs line in `LOCAL_DEV_SETUP.md`.
- Measurement (this WP, before merge): WebGoat, pygoat, NodeGoat cold `--no-cache --workers 1` on vs off, wall time and peak RSS (PowerShell `Get-Process` peak working set). Report numbers; they feed the time gate.
Twins: none new. Corpus impact: first run with cross-file on. FP must stay 0; any new FP or FN is a blocking finding reported with its file, not fixed in this WP. Risks: a cross-file-only FP in the corpus; memory on large repos (portal container).

#### WP2a: Python rule conversions (1 d)

Files: `internal/rules/data/python/ZS-PY-{025,026,073,078}.yaml`, `benchmark/corpus/python/manifest.yaml` (append), new twin dirs.
- ZS-PY-025/026/073: add `require_real_source: true` beside `tainted_argument_index: 0`; comment naming the operator-tool false positives (vulpy `utils/`) and the evidence document.
- ZS-PY-078: `tier: hardening` (CWE-532 hygiene; the python corpus already runs `include_hardening: true`).
Twins: `python/py-025-ssrf-real-source` (vulnerable `requests.get(request.args['u'])`; safe: helper `def fetch(u): requests.get(u)` called only from a `__main__` block with a literal); same pair shape for 026 and 073. Corpus impact: none expected (the three SSRF cases read `request.args`). Risks: bare-parameter SSRF in helpers whose caller is unresolved is lost by design; with cross-file on, a resolved caller passing a request value still fires as `cross-file-flow`. Add one twin proving that: `python/xf-py-ssrf-helper` (route passes `request.args['u']` to `fetch` in another module).

#### WP2b: Java, JS and HTML rule edits (1 d)

Files: `internal/rules/data/java/ZS-JAVA-{052,037}.yaml`, `internal/rules/data/html/ZS-HTML-{020,003}.yaml`, manifests (append), twin dirs.
- ZS-JAVA-052: replace the generic arm with engine-like receivers: `(?i)(engine|scriptEngine|js|nashorn|groovy|shell|interpreter|spel|parser|expression)\w*\.(eval|evaluate)`, plus `ScriptEngine`-typed names; keep the MVEL, OGNL, Velocity arms. Twin: vulnerable `scriptEngine.eval(req.getParameter("e"))`; safe `service.evaluate(req.getParameter("c"))` with `service` a plain project class. Twin `java-052-mvel-callee` must still pass.
- ZS-JAVA-037: drop `jdbc|template` from `callee_matches` (ZS-JAVA-059 owns `JdbcTemplate`); add a corpus case to prove 037 still fires on `stmt.execute` and 059 on `jdbcTemplate.execute`.
- ZS-HTML-020: `tier: hardening` as an interim (until a view-to-template proof exists; out of scope). ZS-HTML-003: `tier: hardening` pending labels on its 8 unjudged findings (D3 covers both).
Corpus impact: html corpus runs with hardening, unchanged; java corpus unchanged. Risks: one judged TP (vulpy `posts.view.html:23`, stored XSS) leaves default output; recorded in release notes as a deliberate trade (D3).

#### WP3: secrets precision (2.5 d)

Files: `internal/scanner/secrets/{scanner.go,scanner_test.go}`, `benchmark/corpus/secrets/` (append), secrets twins.
- `private-key-pem` (ZS-SEC-005): after the header match, require a body: within the next 3 lines, a run of at least 64 characters from `[A-Za-z0-9+/=]` (or the same run on the header line after `\n` escapes in a string literal). Header-only matches are not reported.
- Published example keys (D4): table `publishedExampleKeys` (AWS `AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, GitHub/Stripe/Slack documentation keys taken from the provider docs by the builder and cited in a comment). Recommended treatment: report with `Tier = quality` and `Metadata["secret_kind"] = "published-example"`, not dropped (keeps the deliberate choice at scanner.go:32-36 visible but out of default output).
- Name-only matches whose variable name ends in `_PATH|_FILE|_URL|_NAME|_DIR|_ENV|_KEY_ID` and whose value looks like a path or URL: not reported (generic detectors only).
Twins: `secrets/pem-header-only` (safe: `String h = "-----BEGIN PRIVATE KEY-----\n" + body;`; vulnerable: a synthetic PEM block generated at test time from a throwaway key, never a real key); `secrets/example-aws-key` (quality tier, not default); `secrets/name-locates-secret` (`API_KEY_PATH = "/etc/x/key"`). Corpus impact: `private-key-pem.txt` has a body line and stays found. Risks: PEM bodies split by unusual formatting; the 3-line window covers base64 wrapped at 64.

#### WP4: proof labels and the per-rule unproven tier (2.5 d)

Files: `internal/rules/{rules.go,loader.go,validator.go}`, `internal/findings/{builder.go,builder_test.go}`, `internal/core/finding.go` (constants only), tests.
- `Metadata["proof"]`, set in `BuildFinding` after the evidence label: `flow` when evidence is `data-flow` or `cross-file-flow`; `unproven` when the rule has a taint filter (`tainted_argument`, `tainted_rhs`, kwarg taint) and evidence is `matched`; `pattern` when the rule has no taint filter. Secret, dependency and config findings get no `proof` key (layout contract untouched: Metadata is already free-form; run `TestReportLayoutContract`).
- Rule field `unproven_tier: hardening|quality` (top-level YAML, `Rule.UnprovenTier core.Tier`). In `BuildFinding`: if `proof == unproven` and the rule sets it, `f.Tier = rule.UnprovenTier`, `Metadata["tier_reason"] = "unproven"`. Validator: only on rules with a taint filter and without `require_real_source` (where it would be dead).
- No rule sets `unproven_tier` in this WP (D2). The Haiku protocol (section 8) reports precision per `proof` label; a rule joins the opt-in list only when its `unproven` findings are judged mostly FP and none of them is a protected TP. The evidence doc's blanket-gate calculation (4 FP removed, 8 TP lost) is why this is per rule.
Tests: label table (each evidence × filter combination); tier override; validator rejections. Corpus impact: none. Risks: none to findings; portal may later surface `proof` (out of scope).

#### WP7a: Java annotation arguments and field annotations in the IR (2 d)

Files: `internal/parser/java/{builder.go,builder_test.go}`, `internal/ir/serialize.go`.
- Parameters: new `Attrs["param_attr_args"]` aligned with `param_attrs`, entries `Name(argtext)` for annotations with arguments (`Pattern(regexp="[a-z0-9-]*")`), raw text, string literals unescaped once.
- Class fields: new `Attrs["field_attrs"]` on `class_def`, entries `field|Annotation(argtext)` per field annotation; plus getter map `field_getters` entries `getUsername|username` for methods whose body is `return this.f;`/`return f;` (Lombok `@Getter`/`@Data` on the class or field: synthesise `getF|f`).
- `serialize.go`: add the three keys to the string-slice coercion list; `SchemaVersion` +1 with a Phase 3 comment.
Tests: one table test per form. Corpus and engine unchanged (attributes only). Risks: AST cache wipes once.

#### WP8: guard recogniser extensions (2.5 d)

Files: `internal/engine/{guards.go,guards_test.go}`, twin dirs.
- Java `x.matches("<regex>")` and `Pattern.matches("<regex>", x)` where the regex, after removing `\\.`-style escapes, contains no metacharacter other than escaped literals: treat as equality with a constant (then-branch clean for every kind). This covers WebGoat `SSRFTask2.java:36` (ZS-JAVA-019).
- URL with a fixed origin (ZS-JS-037, KindURL and KindRedirect only): the sink argument is a concatenation or template whose first operand is `window.location.origin`, `location.origin`, `document.location.origin`, or a string literal matching `^https?://[^/?#]+/` followed by the tainted part: clean for URL and redirect kinds (the host is not attacker-controlled). Python and Java analogue only for a literal prefix `^https?://host/`.
Twins: `java/java-guard-matches-literal` (vulnerable: `matches("http://.*")`, safe: `matches("http://ifconfig\\.pro")`); `js/js-url-fixed-origin` (vulnerable: `fetch(req.query.u)`, safe: `fetch(location.origin + "/api?t=" + t)`). Corpus impact: `vuln_url_ssrf.java` unaffected. Risks: path-traversal on a fixed origin (`origin + "/../"`) is still SSRF-adjacent; restricted to URL/redirect kinds, which accept that.

#### WP9: tool and CLI file role (3 d)

Files: `internal/walker/{role.go,content_role.go,content_role_test.go}`, `internal/scanner/sast/sast.go` (only the content-role block at ~291), `internal/pipeline/scanner.go` (only the secrets call site), tests, twins.
- `ContentLooksLikeTool(lang, src []byte, frameworks []string) bool`: true when the file has no high-confidence framework, no inbound request source (no Python source pattern other than `sys.argv`/`input(`, no `req.`/`request.` JS source), and at least two of: shebang line; directory segment in `utils|scripts|tools|bin|cli|examples|hack|devtools`; `argparse|click|typer|optparse|sys.argv` use; `if __name__ == "__main__"`; JS `process.argv` with no `express|koa|fastify|http.createServer`.
- Effect: same path as content test demotion: `Tier = quality`, `Metadata["role"] = "tool"`. Never dropped. Directory alone never demotes.
- Secrets: tool role does **not** demote provider-format secrets (a real key in a script is still a leak); it demotes generic name-only secrets only.
Twins: `python/py-tool-role-bruteforce` (safe: shebang + hardcoded wordlist + `requests.post` to a literal host + `logging.info(password)`; vulnerable control: the same body inside a Flask route with `request.form`, must fire). Corpus impact: none expected (corpus fixtures are not in tool directories; verify). Risks: real CLI tools that process untrusted files (a converter reading user-supplied archives) lose default visibility; quality tier keeps them reachable with `--include-hardening`/quality flag; D5.

#### WP11: aiohttp framework profile (2 d)

Files: new `internal/fwdetect/profiles/aiohttp.yaml`, fwdetect tests, twins, `benchmark/corpus/python/manifest.yaml` (append).
- Detection: `from aiohttp import web` or `import aiohttp` plus `web.Application(` or `app.router.add_` or `@routes.(get|post|put|delete)`.
- Sources: `request.(post|json|text|read|query|match_info|rel_url|cookies|headers|content)`, including `await request.post()`; entry points: `async def h(request)` handlers registered via `app.router.add_*`, `web.get/post`, `RouteTableDef` decorators; class-based `web.View` methods with `self.request`.
- Modeled on `profiles/flask.yaml`; confirm the profile loader needs no Go change (if it does, stop and report).
Twins: `python/py-aiohttp-sqli` (vulnerable: `data = await request.post(); cur.execute("... %s" % data['name'])`; safe: parameterised `execute(q, (data['name'],))`); `python/xf-py-aiohttp-model` (handler calls `Student.create(conn, data['name'])` in another module; mirrors dvpwa's shape without its code). Corpus: one new case. Expected: dvpwa `student.py:45` hit with cross-file on.

### Wave 2 (engine; after I1)

#### WP5: flow-sensitive ordering inside a function (10 d; stronger model; review required)

Files: new `internal/analyzer/taint/{flow.go,flow_test.go,flow_py_test.go,flow_js_test.go,flow_java_test.go}`; `internal/analyzer/taint/taint.go` (wire-up and `Result` fields only); `internal/analyzer/analyzer.go` (copy field); `internal/engine/engine.go` (`isTainted` lookup); twins.

Today taint is one verdict per variable name per file (taint.go:100-127). WP5 adds a position-indexed overlay that only ever makes a verdict cleaner where order proves it, and leaves the name map as the fallback.

```go
// flow.go
type Point struct{ Line, Col int }
type FlowState uint8 // FlowUnknown, FlowClean, FlowSanitized, FlowTainted
type FlowFact struct { State FlowState; Kinds SinkKindSet /* kinds the value is safe for */; Weak bool }
type FlowMap struct { byFunc map[string]*funcFlow } // key: function node location
func BuildFlow(file *ir.IRFile, lang core.Language, ctx *Result, cat *Catalog) *FlowMap
func (m *FlowMap) At(fnKey, name string, use Point) (FlowFact, bool) // ok=false: fall back to the name map
```

- Walk each function body in statement order, copying `extractor.stmt`/`assign` (facts.go:828/875) control structure: per name, a list of (definition point, FlowFact). Straight-line assignment replaces the current fact (kill); assignment inside `if`/loop/`try`/`switch` arm joins with the fact before the construct at the merge point (taint wins, sanitiser kinds intersect); a definition from a catalogue sanitiser call gives `FlowSanitized` with that sanitiser's kinds; a literal or constant-table value gives `FlowClean`; a source or tainted name gives `FlowTainted`.
- `At` returns the fact of the latest definition that dominates `use` in this simple structured sense (same block or enclosing block, earlier position). Anything else (use inside a nested function, a name assigned in a loop that also contains the use before the assignment, `global`/`nonlocal`, closures, `with ... as`, destructuring the builder cannot map, augmented assignment through a call) returns `ok=false`.
- Engine `isTainted` (engine.go ~490-530): when the name map says tainted, consult `At(fnKey, name, sinkPos)`: `FlowClean` means not tainted; `FlowSanitized` with the rule's `sink_kind` in `Kinds` means not tainted; otherwise unchanged. Never turns a clean verdict tainted, except the one case below.
- Name-keyed join fix: when the name map says tainted only because another function's parameter of the same name is tainted, and `At` for this function says `FlowClean`, the finding is suppressed. This flips the Phase 2 precision control `known_gap: {reason: "taint map is name-keyed", ticket: PHASE3}`.
- Use-then-sanitise stays tainted (the sanitiser is after the sink). That is the current behaviour; WP5 adds a twin to lock it.
- `--precision legacy` and languages other than Python, JS, TS, Java: `FlowMap` nil, no behaviour change. Add `TestNilFlowIsByteIdentical` on the engine integration fixtures.
Twins (each language Python, JS, Java): `*-flow-kill-reassign` (safe: `x = request.args['q']; x = "fixed"; execute(x)`; vulnerable: reverse order); `*-flow-sanitize-then-use` (safe: `x = shlex.quote(x); os.system("ls " + x)`; vulnerable: sanitiser of the wrong kind before the sink); `*-flow-branch-one-arm` (vulnerable: sanitise in one arm only); `*-flow-use-then-sanitize` (vulnerable). Plus promote `python/xf-*same-name*` precision control. Corpus impact: none expected; a corpus FN here is a defect in `At`. Effort reflects the code map's 8-12 d estimate. Risks: a wrong dominance answer silently drops a TP; mitigations are the conservative `ok=false` list and the protected-set diff.

#### WP10: closure-captured receivers and NodeGoat DAO resolution (4 d)

Files: `internal/analyzer/taint/{facts.go,facts_js_test.go}`, `internal/xfile/{jsts.go,jsts_test.go}`, twins.
- Step 1 (half a day, before editing): reproduce `js_constructor_dao` in a twin and trace which of the three suspects in the code map fails (`processFunc` parent-scope link at facts.go:728-737, closure degrade in `lookup` 263-285, `typeOfCall` 860). Record the cause in the WP report.
- Fix shape: a nested function's lookup of a free identifier resolves to the enclosing function's `Binding` (including `new X(...)` type) when the enclosing function's final env has exactly one binding for that name; a binding reassigned in the enclosing function after the nested function is defined is not used (unresolved).
- Then check NodeGoat `app/data/user-dao.js:91,104` from `app/routes/session.js` (`const userDAO = new UserDAO(db)` in the `SessionHandler` constructor): expected `cross-file-flow` on ZS-JS-039/060 (`findOne`).
Twins: `javascript/xf-js-closure-receiver-dao` (vulnerable: Frame-like shape written fresh; safe: same with `parseInt(req.query.id)`); `javascript/xf-js-closure-receiver-reassigned` (precision control, `requires_mechanism: false`, stays weak). Corpus impact: none. Risks: misbinding a shadowed name; covered by the reassignment control.

#### WP12: prototype pollution through recursive merge (3 d)

Files: new `internal/engine/protopollute.go` (+ test), `internal/rules/{rules.go,loader.go,validator.go}` (one new filter key), new `internal/rules/data/js/ZS-JS-193.yaml`, `internal/rules/data/ts/ZS-TS-193.yaml`, corpus (append), twins.
- Filter `recursive_merge_unguarded: true` on `kind: assignment`: the LHS is a computed member `target[k]`, the RHS reads `source[k]` (or a recursive call on it), the assignment is inside a `for...in`, `Object.keys(...).forEach`, or `for...of Object.keys(...)` over the source, the enclosing function calls itself (or is called recursively through one name), and no comparison of `k` against `__proto__`, `constructor` or `prototype` (or `hasOwnProperty` guard plus `Object.prototype` check) appears in the function.
- Proof: the rule requires that the function's source-side parameter carries strong taint (`require_real_source: true` against the parameter seed); with cross-file on, a caller passing `req.body` provides it. CWE-1321, `sink_kind: code`, severity high.
Twins: `javascript/xf-js-proto-merge` (vulnerable: route passes `req.body` to `merge({}, body)` in another module; safe: same merge with a `__proto__`/`constructor` key guard); control: merge only ever called with a literal object (silent). Corpus: vulnerable and safe cases. Expected: vulnerable-node `model/merge.js` hit. Risks: lodash-style vendored merges in `node_modules` are skipped by the walker already; first-party deep-merge utilities called with request bodies are real findings.

#### WP13: framework entry points through cross-file base classes (3 d; Phase 2 WP12, unchanged)

Files: `internal/xfile/viewimpl.go`, tests, twins `python/xf-django-cbv-base`, `python/xf-flask-methodview-base`, `java/xf-spring-base-controller` (if the spring profile keys on bases; else skip and record why). Specification as in `PLAN_PHASE2_CODE_LEVEL.md` WP12. Lower priority: no current benchmark case needs it; it guards against recall loss now that cross-file is default (a view subclassing a project base that subclasses `View` must still be an entry point). Corpus impact: none.

### Wave 3 (after I2; touches `taint.go` after WP5)

#### WP6: constant folding for conditional, enum and constant-member arguments; sanitiser-wrapped open (4 d)

Files: `internal/engine/{context.go,context_test.go}`, new `internal/engine/constfold.go`, new `internal/analyzer/taint/constfold.go`, `internal/analyzer/taint/taint.go` (one hunk in `assignmentVerdict`, applied on top of WP5), `internal/analyzer/taint/catalog.go` (one entry), `internal/rules/loader.go` (one field), `internal/rules/data/python/ZS-PY-008.yaml`, `internal/rules/data/js/ZS-JS-051.yaml`, twins.
- `IsConstExpr(lang, node, env) bool` in taint/constfold.go, used by both `fc.isConstant` (context.go:268) and `assignmentVerdict`: literal; conditional/ternary whose two branches are constant (the condition's taint is not propagated into the result); string concatenation of constants; Java `static final` field or enum constant reference (same file or an xfile `ReturnsConstant`/module binding `Const`); JS/TS `const` identifier bound once to a constant, and member chains `A.B.c` where `A` is a `const` object literal (or `Object.freeze` of one) in the same file or resolved through xfile with every member on the path constant.
- Flask `url_for('<literal endpoint>', ...)`: catalogue entry sanitising for kinds redirect and url (internal route, attacker cannot choose host); does not apply when the endpoint argument is non-literal.
- ZS-PY-008: `argument_not_constant` gains an optional `sanitizer_callee` regex (loader field `ArgumentNotConstantSanitizer`), evaluated like engine.go:1194; YAML sets `(?i)(sanitiz|safe_?name|secure_filename|basename)`. Not `require_real_source` (corpus `vuln_path_traversal.py` is a bare parameter).
- ZS-JS-051: no YAML change needed if the folding covers `Route.START.hash`; first trace why the Phase 2 binary labels it `cross-file-flow` (code map caveat 10) and record it; if the cause is not constant folding, stop and report.
Twins: `js/js-redirect-ternary-constants` (safe: `res.redirect(user.isAdmin ? "/benefits" : "/dashboard")`; vulnerable: `res.redirect(cond ? req.query.next : "/")`); `java/java-enum-constant-sink`; `js/js-const-object-member` (WebGoat-like `Route.START.hash`, written fresh); `python/py-redirect-url-for-literal` (safe) vs `redirect(request.args['next'])`; `python/py-008-sanitized-wrapper` (safe: `open(os.path.join(TMP, _sanitize_username(u)))`). Corpus impact: `vuln_location_replace.js`, `vuln_xss_receiver_location_assign.js` must still fire. Expected flips: NodeGoat `session.js:117` (ZS-JS-015), WebGoat `router.js:171` (ZS-JS-051), pygoat ZS-PY-028, pygoat `views.py:296` (ZS-PY-008).
Risks: a "constant" object that is mutated later (`Route.START.hash = req...`); the fold requires no assignment to any member of the object anywhere in the file.

#### WP7b: bean-validation and schema-validation guards (4 d)

Files: `internal/fwdetect/profile.go` (`ParamsSplit` and a new helper), new `internal/analyzer/taint/validation.go` (+ tests), `internal/analyzer/taint/taint.go` (one hunk in the seeding loop, on top of WP5 and WP6), `internal/analyzer/taint/catalog.go` (entries), twins.
- Parameter-level: a Java entry parameter whose `param_attr_args` contains `Pattern(regexp=R)` with R judged safe by the existing `safeClassBody`/`pyPatternSafe` helpers (guards.go:302/339), or `Min`/`Max`/`Digits`/`Positive`/`Negative`, or whose type is an enum: not seeded (clean for all kinds).
- DTO-level: an entry parameter annotated `Valid` (or `Validated`) whose type is a project class (same file, or resolved by xfile) with `field_attrs`: a getter call `p.getF()` or field read `p.f` on that parameter is clean when field f carries a safe `@Pattern`, numeric constraint or enum type. Implemented as `Result.CleanMembers map[string]map[string]bool` (param name to member names), consulted where member reads and getter calls on a tainted name are evaluated.
- `@Size`, `@NotNull`, `@NotBlank`, `@Email`, `@Length` never clear (they bound length or presence, not content).
- Catalogue: Java SQL quote doubling `x.replace("'", "''")` / `replaceAll("'", "''")` sanitises kind sql only when the sink string places the value inside single quotes (check the literal before the concatenation ends in `'`); otherwise no effect. Covers `SqlInjectionLesson8.java:142` (ZS-JAVA-058). JS/TS zod and joi: `schema.parse(x)`, `schema.validate(x).value`, `z.*.parse(x)` with a schema built only from `z.number()`, `z.enum([...])`, `z.string().regex(<safe>)` are sanitisers for all kinds; any other zod schema is not (D6 keeps this narrow).
Twins: `java/java-bean-validation-pattern` (safe: `@Valid UserForm` with `@Pattern(regexp="[a-z0-9-]*")` on `username` reaching `jdbcTemplate.execute("CREATE SCHEMA " + f.getUsername())`; vulnerable: same with only `@Size(max=10)`); `java/java-sql-quote-doubling` (safe inside quotes; vulnerable when concatenated outside quotes); `ts/ts-zod-number-parse`. Expected flip: WebGoat `UserService.java:78` (ZS-JAVA-059, and 037 already narrowed by WP2b). Risks: a `@Pattern` with an unsafe class (`.*`) must not clear; `safeClassBody` decides, the twin includes that control.

### Wave 4 (optional; only if waves 1-3 pass their gates with time left)

#### WP14: two-level fingerprints (4 d; optional)

Files: `internal/findings/{builder.go,builder_test.go}`, new `internal/findings/loosefp.go`. `Metadata["fingerprint_loose"]` = first 16 hex of sha256(`ruleID|relFile|enclosingSym|sinkCallee|sourceKind`), `sourceKind` from a small classifier over `TaintContext.SourceExpr` (`http-param`, `http-body`, `header`, `cookie`, `env`, `argv`, `file`, `unknown`). The strict fingerprint is unchanged (portal exemptions depend on it, and match fingerprint AND repo-relative file). `baseline`/`diff`/`verify` commands stay out of scope. Test: loose fingerprint stable under line moves and snippet whitespace; differs across files. Portal adoption is a separate later change.

#### WP15: final integration (2 d)

`version.go` history line listing every merged WP; README (rule count, flag section, tier and `proof` labels); release notes with the section 8 numbers and the default-tier changes (HTML-020, HTML-003, PY-078, tool role, example keys); run every gate in section 6 with the final binary `zero-strike-bench\phase3\zs-phase3-final.exe`; update `PRECISION_UPLIFT_STATUS_LOG.md` and write `PHASE3_RESULTS_<date>.md` in the portal docs.

## 4. Rule and mechanism coverage (where each noisy item lands)

| Evidence item | WP | Expected effect |
|---|---|---|
| ZS-PY-025/026/073 SSRF in operator tools | WP2a (and WP9) | 3 judged FP removed |
| ZS-PY-008 sanitised wrapper | WP6 | 1 FP removed |
| ZS-SEC-005 header-only | WP3 | 1 FP removed |
| ZS-JAVA-052 generic `.evaluate` | WP2b | 1 FP removed |
| ZS-JS-051 constant route | WP6 (trace first) | 1 FP removed if folding is the cause |
| ZS-HTML-020, ZS-HTML-003, ZS-PY-078 | WP2a, WP2b (demote) | 4 FP out of default tier; 1 TP (HTML-020) out of default tier |
| ZS-JAVA-019 literal `matches` | WP8 | 1 FP removed |
| ZS-JS-037 fixed origin | WP8 | 1 FP removed |
| ZS-JAVA-037/059 `@Pattern` DTO | WP2b + WP7b | 2 FP (1 location) removed |
| ZS-JAVA-058 quote doubling | WP7b | 1 FP removed |
| ZS-JS-015, ZS-PY-028 constants by branch / `url_for` | WP6 | 2 FP removed |
| ZS-PY-022 wordlist logging in tool | WP9 | 1 FP out of default tier |
| ZS-PY-186 seed-only caller, ZS-JAVA-002 dead code | not addressed (reachability) | 2 FP remain; documented |
| Name-keyed taint map | WP5 | Phase 2 precision control flips |
| dvpwa, NodeGoat NoSQL, merge.js recall | WP11, WP10, WP12 | real-app key 6 to 8 or 9 of 10 |

Arithmetic: 20 distinct FP locations; this table addresses 18 (counting `UserService.java:78` once), of which the two dependent on traces (ZS-JS-051, and WP8's JS origin rule matching the real WebGoat expression) are the least certain. Target 14 of 20 leaves room for four misses.

## 5. Waves, merge order, conflict hot spots

| Wave | Packages (parallel) | Integration merge order |
|---|---|---|
| 1 | WP1, WP2a, WP2b, WP3, WP4, WP7a, WP8, WP9, WP11 | I1: WP1, WP2a, WP2b, WP3, WP4, WP7a, WP8, WP11, WP9 |
| 2 | WP5, WP10, WP12, WP13 | I2: WP5, WP10, WP13, WP12 |
| 3 | WP6, then WP7b (WP7b rebases on WP6's taint.go hunk) | I3: WP6, WP7b |
| 4 | WP14 (optional), WP15 | I4: WP14, WP15 |

Dependencies: WP1 first in I1 (every later gate runs cross-file on). WP7a -> WP7b. WP4 -> WP12 (both edit `rules/{rules,loader,validator}.go`; WP12 is wave 2, so it bases on I1). WP5 -> WP6 -> WP7b (each adds one hunk to `taint.go`). WP10 and WP5 do not share files (WP5 creates `flow.go`; WP10 edits `facts.go`). WP8 must merge before WP7b (WP7b calls `safeClassBody` in `guards.go` but does not edit it).

Hot spots (files touched by more than one WP):

| File | WPs | Handling |
|---|---|---|
| `internal/analyzer/taint/taint.go` | WP5, WP6, WP7b | strictly sequential across waves 2-3; WP6 and WP7b each limited to one named hunk |
| `internal/rules/{rules.go,loader.go,validator.go}` | WP4, WP12, WP6 (loader only) | waves 1, 2, 3; each adds fields, none edits another's |
| `internal/analyzer/taint/catalog.go` | WP6, WP7b | same wave, sequential (WP6 then WP7b) |
| `internal/pipeline/scanner.go` | WP1 (line 112), WP9 (secrets call site) | disjoint hunks; WP1 merges first |
| `internal/findings/builder.go` | WP4, WP14 | waves 1 and 4 |
| `internal/version/version.go` | WP1, WP15 | WP1 sets 15; WP15 edits only the comment |
| `benchmark/corpus/*/manifest.yaml` | WP1 (only if a re-baseline is needed), WP2a, WP2b, WP3, WP11, WP12 | append-only; integrator concatenates; bench must pass after each |
| `README.md` | WP1, WP15 | WP15 rebases |

If a wave-2 WP needs a contract change in a wave-1 file, the integrator applies it once and re-broadcasts; builders never fork it locally.

## 6. Gate list (after I1, I2, I3, I4; commands from the scanner root)

1. `CGO_ENABLED=1 go build ./... ; go vet ./...` clean.
2. `CGO_ENABLED=1 go test ./cmd/... ./internal/...`: only the two allowed failures.
3. Corpus bench, cross-file on (the new default): FP 0, FN 0, TP at least 697 plus new cases. Also once with `--cross-file off`: FP 0, FN 0 (the fallback must stay sound).
4. Twin harness: all non-gap cases pass; record `TWIN SUMMARY`; safe-side false alarms non-increasing at every step, at most 4 after I3.
5. `CGO_ENABLED=1 go test ./internal/pipeline/ -run TestScanDeterministic -count=10`.
6. Build `zero-strike-bench\phase3\zs-<step>.exe`; run section 8 steps 1, 2, 5, 6, 7 (suite, diff, Frame, real-app key, determinism). Full Haiku judgement (step 3-4) runs at I3 and again at I4 only if WP14 merged.
Step gates: I1: every 5-repo removal is attributable to a wave-1 WP and none is protected; corpus with cross-file on recorded. I2: Frame at least 32 hits, 0 false alarms; real-app key at least 7/10. I3: all targets in section 1.

## 7. Per-WP corpus impact and risk summary

| WP | Corpus change | Main risk | Mitigation |
|---|---|---|---|
| WP1 | first cross-file-on run | cross-file-only FP; memory | blocking report; `off` fallback; portal env switch |
| WP2a | none | helper SSRF with unresolved caller lost | twin proving resolved-caller recall |
| WP2b | +1 java case | HTML-020 stored-XSS TP hidden | D3; release note |
| WP3 | +secrets cases | split PEM bodies | 3-line window, twin |
| WP4 | none | none (label only) | opt-in list via D2 |
| WP5 | none | wrong dominance drops a TP | conservative `ok=false` list, protected diff |
| WP6 | none | mutated "constant" objects | no-member-assignment condition |
| WP7a/b | none | unsafe `@Pattern` treated safe | `safeClassBody`; control twin |
| WP8 | none | over-broad literal regex | metacharacter check, twin |
| WP9 | none | real CLI tools on untrusted input hidden | quality tier, content corroboration |
| WP10 | none | shadowed binding misresolved | reassignment control |
| WP11 | +1 python case | aiohttp detection on non-aiohttp files | requires import and app/router evidence |
| WP12 | +2 js/ts cases | noisy on internal merges | proof via strong taint only |
| WP13 | none | framework tallies shift | list affected files |
| WP14 | none | portal confusion | strict fingerprint unchanged |

## 8. Haiku test protocol (after I3)

Binaries: Phase 2 `zero-strike-bench\phase1\zs-phase2-final.exe`, Phase 3 `zero-strike-bench\phase3\zs-phase3-final.exe`. Outputs under `zero-strike-bench\phase3\`. Repos: NodeGoat, pygoat, WebGoat, vulpy, vulnerable-node.

1. **Suite.** Phase 3 default (no flag, so cross-file on) into `phase3\on`; Phase 3 `ZS_EXTRA_ARGS="--cross-file off"` into `phase3\off`; Phase 2 `--cross-file on` re-run into `phase3\p2on` for a same-machine timing comparison. Include `--include-hardening` in a second Phase 3 run so demoted findings can be listed. Record totals, seconds, peak RSS.
2. **Diff** (`phase3\diff.py`): key (repo, relative file, start line, rule); lists `added`, `removed`, `demoted` (in default output in Phase 2, present only with hardening/quality in Phase 3), `kept`, and `label_changed`. Flag any protected removal or demotion first: blocking.
3. **Sampling, recorded and unbiased.**
   - Judge **every** added, removed and demoted finding (expected well under 100 in total; if any list exceeds 60, judge all anyway and say so).
   - Kept findings: stratified random sample. Strata = repo x `proof` label (`flow`, `unproven`, `pattern`). Allocation proportional to stratum size, minimum 5 per non-empty stratum (all if fewer), total about 150. Draw with `random.Random(20261210)` over the stratum list sorted by the diff key; write the seed, the sorted population per stratum, and the drawn indices to `phase3\haiku\sample_manifest.json` before any judging.
   - Like-for-like baseline: draw a Phase 2 kept sample with the same strata (Phase 2 findings labelled by WP4's rule applied post hoc from their evidence label and rule filters), same seed, same size, and judge it in the same run. This replaces the unrecorded Phase 2 sample as the comparison point.
   - Reuse: for any sampled finding already judged in Phase 2 (`phase2\haiku\verdict_*.json`), judge it again blind and report the agreement rate; disagreements go to one Sonnet adjudicator who sees both reasons and the code, and its call is final.
4. **Judging.** One Haiku sub-agent per repo, run in parallel, each given only (file, line, rule message, CWE, for cross-file findings the `xfile_from` location) and the checkout, never the scanner verdict or which list the item came from. Verdict TP, FP or UNSURE with one line of reasoning, plus whether the judge treated it as reachable from an external input. Outputs `phase3\haiku\verdict_<repo>.json`. Rate limit stop: the sub-agent writes verdicts incrementally and is resumed from the last written item.
5. **Report.** Precision = weighted TP / (TP + FP) over the stratified kept sample, weights = stratum population / stratum sample; 95% Wilson interval per repo and pooled (bootstrap for the weighted pooled figure, 2,000 resamples, same seed); the same for the Phase 2 baseline sample; per `proof` label precision (input to D2); added at least 80% TP; removed and demoted at least 90% FP among decided with zero protected losses; every added FP and every demoted TP itemised with WP and cause; UNSURE listed for a human. Section 1's 14-of-20 count is computed from the Phase 2 FP location list, not from the sample.
6. **Frame suite.** `ZS_BIN=<phase3> python bench\score.py ts` with no flag (default on) and with `--cross-file off`. Gate: at least 32 hits, 0 safe-side false alarms on default.
7. **Real-app key.** `score_real.py` default: at least 8/10; record which.
8. **Twin harness, corpus, determinism** as in section 6, plus the 5-repo byte comparison (`--workers 1` vs `--workers 0`, `--no-cache`, default flags; drop `ID`, `ScanID`, `StartedAt`, `Duration`).
9. **Time and memory.** Per repo, default vs `--cross-file off`, cold `--no-cache --workers 1`, three runs, median. Gate: at most 2x time and 2x peak RSS.

Report: `docs/PHASE3_RESULTS_<date>.md` in the portal repo, format of the Phase 2 results document, with the sampling manifest path, seeds, and the Phase 2 like-for-like comparison.

## 9. Decisions needed from the owner

- **D1. Portal escape hatch.** Cloud scans pick up the new default automatically. Recommend the `SCANNER_CROSS_FILE` env setting (default true) rather than a workspace UI toggle; a UI toggle can follow if a customer needs it.
- **D2. Unproven tier.** Recommend shipping the `proof` label for all findings and the `unproven_tier` mechanism with an empty opt-in list; populate the list from section 8's per-label precision in a follow-up change.
- **D3. Demotions out of default output:** ZS-HTML-020 (costs one judged stored-XSS TP until a template proof exists), ZS-HTML-003 (one judged FP of 9; tentative), ZS-PY-078. Recommend yes for HTML-020 and PY-078; for HTML-003 recommend labelling its 8 unjudged findings in the section 8 run first and demoting only if most are FP.
- **D4. Published example keys:** recommend quality tier (visible with the flag), not an ignore list, which keeps the current deliberate behaviour reachable.
- **D5. Tool/CLI role:** recommend demote to quality, never drop, with content corroboration required.
- **D6. Validation sanitisers:** recommend the narrow set in WP7b only (safe `@Pattern`, numeric, enum, narrow zod), not `@Size`/`@Email`/any schema.
- **D7. Base:** recommend committing Phases 1-2 to `feat/precision-phase1` before wave 1 (local only); the patch route works but is fragile across 16 builders.
- **D8. WP14 fingerprints:** recommend in scope only as wave 4 and only if waves 1-3 meet their gates.
- **D9. Corpus edits:** new cases are additions only; if WP1's first cross-file-on corpus run shows an FP, recommend fixing the engine, not editing the expectation, unless the owner agrees the case was wrong.

## 10. Risks

- **Rate limits and long builders.** Sixteen builders, several of them multi-day. Each writes its patch at checkpoints and is resumed with `SendMessage` from that state; Haiku judges write verdicts incrementally. The integrator never rebuilds a stopped WP from scratch.
- **Default-on cost.** Memory and time on large customer repos are unmeasured beyond the 5 repos (WebGoat is the largest). The `off` fallback and the portal switch are the mitigation; WP1's measurement is a gate.
- **True-positive loss through precision work.** Every mechanism here can only suppress or demote; the protected set and the "judge every removal and demotion" rule are the guard.
- **Evaluation weakness.** One model judges, on training apps, with no holdout. The like-for-like Phase 2 sample, the agreement rate on re-judged items and the Sonnet adjudication reduce, not remove, this. Numbers must be reported with intervals.
- **Hypotheses not yet traced.** ZS-JS-051's `cross-file-flow` label, the `js_constructor_dao` cause, and whether NodeGoat's DAO shares it. WP6 and WP10 trace first and stop if the cause differs.
- **Portal side effects.** Demoted findings disappear from cloud scans; the parent plan's `resolved_engine_update` treatment is not built, so they will look resolved. Release note required.

## 11. Out of scope

Frame parity, a runtime proof harness, and any solver; a view-to-template proof for HTML `|safe`; reachability (dead code, seed-only callers: ZS-PY-186 `libuser.py:61`, ZS-JAVA-002); full path sensitivity beyond WP5's structured dominance; call-site-sensitive incoming facts; cross-file for Go, PHP, C#, HTML; `baseline`/`diff`/`verify` commands, `--changed-from`, git-history secrets scanning, live secret verification; the blind holdout and metamorphic harness (parent plan Phase 0, still open and recommended next); portal UI for `proof` labels or loose fingerprints; labelling ZS-JAVA-005 and ZS-PY-173 beyond what the stratified sample covers.

Totals: about 59 engineer-days without WP14 (wave 1 about 18 d across 9 builders, about 3 calendar days; wave 2 about 20 d, gated by WP5 at 10 d; wave 3 about 8 d sequential; WP15 2 d), plus 4 d if WP14 runs.
