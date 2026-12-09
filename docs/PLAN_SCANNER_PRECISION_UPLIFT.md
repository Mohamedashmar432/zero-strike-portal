# Plan: precision uplift for the **think**Shield SAST scanner

Date: 9 December 2026. Status: proposed, not approved, nothing built. Authored by the Opus planning agent from a read of `zero-strike-code-scanner` (HEAD 47b288a); the root cause in section 0 was re-checked against the code. Companion: `FRAME_ADOPTION_EXECUTIVE_REPORT.md`.

Goal: fewer false positives and more true positives, measured by vulnerable/safe twin cases and a blind holdout. Speed is not a goal. Constraints: single static Go binary, tree-sitter to IR, no solver, synthetic fixtures only, the JSON report layout contract (`TestReportLayoutContract`, six-space `"Severity"` grep) stays intact, rules stay embedded, fingerprint changes are deliberate.

## 0. Root cause of ZS-JAVA-052, and seven more rules with it

The rule YAML puts `callee_pattern` directly under `match:`. The loader's `matchYAML` (`internal/rules/loader.go:45`) has no such field (it exists only on filters, line 117), and `parseYAML` uses plain `yaml.Unmarshal` (line 206), which ignores unknown keys. The callee restriction is silently dropped, so the rule becomes "any Java call with a tainted argument" and is checked against every call node (`engine.go:89-90`). That explains `log.debug(lang)`, `foo.bar(lang)` and `new URI(lang)` firing while `lang.equals(..)` and `lang.trim()` do not (no tainted argument). Why `System.out.println(lang)` is spared is unconfirmed; the regression test should pin it down.

Nine rule files use the dropped key (verified): ZS-JAVA-052, ZS-JAVA-054, ZS-GO-050, ZS-GO-051, ZS-JS-188, ZS-JS-190, ZS-TS-189, ZS-TS-191, and the retired ZS-CS-049, whose "production false positive" retirement was probably this bug. Effects: Go and Java archive and template rules match any call with a tainted or `.Name`/`.path` argument in functions that merely mention the library; the JS/TS rules match any call carrying `scope`/`filter` keyword arguments.

Cache trap: `HashRuleSet` hashes only YAML bytes, so fixing the loader leaves the hash unchanged. Bump `MatchSemanticsRevision` (`internal/version/version.go`) from 11 to 12 or cached scans keep serving the bad findings. Note also: the repo has 603 rule YAML files, not about 1,000 (the README says 262).

## A. Phases

### Phase 0: build the instrument (about 16 engineer-days)

| Item | Work | Days |
|---|---|---|
| P0-1 | Add `CalleePattern` to `matchYAML`; `convertMatch` prepends a `Filter{CalleePattern}`. Switch `parseYAML` to strict decoding (`KnownFields(true)`). Validator: a call rule with no callee and no callee-limiting filter needs explicit `any_callee: true`. Write a vulnerable/safe regression pair for each of the 8 rules first, then fix. Bump revision to 12. Files: `internal/rules/{loader,validator}.go`, `internal/version/version.go`, tests. | 2 |
| P0-2 | Twin-case harness (section B), new `internal/twin/` and `benchmark/twins/` | 6 |
| P0-3 | Port Frame's 33 cases as an external suite with an Apache NOTICE entry. Never the holdout. | 1.5 |
| P0-4 | Blind holdout in a separate private repo; CI reports totals only | 2 |
| P0-5 | Metamorphic transformer, `internal/twin/metamorphic.go` | 3 |
| P0-6 | `zerostrike-bench --twins <dir>`, per-rule JSON and Markdown, CI gate | 1.5 |

Exit: harness runs in CI; baseline recorded (external suite 12/33 hits and 12 safe-twin false alarms; WebGoat 777 SAST findings, pygoat 121, NodeGoat 11); first blind holdout score recorded unedited; a deliberately fixed known gap breaks the build; after P0-1 WebGoat SAST is 60 or fewer. Risk: strict decoding may expose other dropped keys among the 603 files (budget half a day). Rollback: for external `--rules` directories only, unknown keys warn instead of error.

### Phase 1: quick precision wins (about 42 engineer-days)

- **P1-1 Sanitizers per sink kind, as data (8 d).** Today `taint.languagePatterns.Sanitizers` clears taint for every sink kind, with `PathSafe`/`SQLSafe` hard-coded. Replace with `Result.SafeFor map[string]SinkKindSet` (sql, shell, path, html, url, code, ldap, xpath, nosql, log, redirect, template, deserialization). Numeric casts set all bits; `basename` sets path; `shlex.quote` sets shell; safe loaders set deserialization. Embedded catalogue `internal/rules/data/_taint/<lang>.yaml` (covered by `HashRuleSet`). New top-level rule field `sink_kind`; `engine.go:477` consults `SafeFor[kind]`. Old `honor_*_sanitizers` flags remain as aliases. Files: `internal/analyzer/taint/{taint,patterns,sqlsafe}.go`, new `catalog.go`, `internal/rules/{rules,loader,validator}.go`, `internal/engine/engine.go`.
- **P1-2 Sink argument positions (3 d).** Argument-index filters exist; add `sink_kwargs`. Audit every SQL rule so only the query text is a sink (`execute(q, params)` looks at index 0; `setString` is never a sink).
- **P1-3 Guard catalogue on branch edges (8 d).** New `internal/engine/guards.go`, driven by a `guards:` section of the catalogue. Climb to an enclosing `if` whose condition is a known guard on the tainted identifier, or an earlier early-return guard in the same block. Forms: safe-charset full-match regex; membership in a constant collection (via the existing `fc.consts`); host allow-list for url/redirect; `startsWith('/') && !startsWith('//')` for redirect; equality with a constant; `isdigit`/`isnumeric` as numeric cast. Also: a constant-table lookup takes no taint from its key.
- **P1-4 Constant-returning callees (3 d).** Extend `functionSummary` (`summary.go`) with `returnsConstant` and `returnsNoParam`; only for a single unambiguous same-file definition. Frame's biggest early false-positive cut.
- **P1-5 Evidence labels (3 d).** `Metadata["evidence"]` = `matched` | `data-flow` | `cross-file-flow`; weak parameter-seeded taint stays `matched`. `--fail-on-evidence data-flow` changes the exit code only. Never emit "verified".
- **P1-6 Test-code detection from content (3 d).** Content signals in `walker.ClassifyRole` (test-framework imports, `@Test`, `describe(`/`it(`); tag `role=test`, move to the hidden-by-default quality tier, count them, never drop. Skip vendored and minified code for name-based secret heuristics.
- **P1-7 Hardening vs vulnerability (2 d).** Validator lint: a rule whose positive match is only a `not:` must be `tier: hardening`. Exclude hardening from precision numbers.
- **P1-8 Twin cases for ranked rules (10 d, highly parallel).** Section B.

Exit: at least 120 twin pairs, 0 safe-twin false alarms, at least 95% of markers hit; metamorphic: at least 90% of seeds survive every transform and 100% of constant controls stay clean; existing corpus keeps 0 false positives and recall 0.98 or higher; WebGoat SAST 60 or fewer; surviving findings keep their fingerprints (diff test against the Phase 0 JSON); the external 33 suite must not regress (it will barely move; its cases test cross-file mechanisms). Risk: P1-1 changes the taint result shape; keep old getters as views for one release. Rollback: `--precision=legacy`.

### Phase 2: two-phase cross-file scan (about 70 engineer-days)

| Item | Work | Days |
|---|---|---|
| P2-1 | Summary struct and per-file extraction, `internal/xfile/summary.go` | 8 |
| P2-2 | Two-pass pipeline in `internal/scanner/sast/sast.go`; dependency digest in `internal/cache/{diskcache,meta}.go` | 6 |
| P2-3 | Python resolver | 10 |
| P2-4 | JavaScript/TypeScript resolver | 14 |
| P2-5 | Java resolver | 12 |
| P2-6 | Fixpoint and incoming-parameter seeding | 8 |
| P2-7 | Framework entry points with cross-file base-class resolution (extend `internal/fwdetect/profiles/`) | in resolvers |
| - | Determinism and performance | 4 |
| - | Twin cases | 8 |

Exit: external suite 28/33 or better with at most 1 safe-twin false alarm (today 12 and 12); first blind holdout after Phase 2 recorded as it stands, at least 70% hits and at most 10% safe-twin false alarms; pygoat Python SQL-injection seeds 3/4 or better (today 0/4); byte-identical JSON (ID excluded) across `--workers 1` and `--workers NumCPU`; scan time at most 3 times today's (a guard, not a goal). Risk: memory on large repos; pass 1 keeps only summaries, pass 2 reloads IR from the AST cache. Rollback: `--cross-file=off`; unresolved calls behave as today.

### Phase 3: secrets, fingerprints, NoSQL (about 23 engineer-days)

- **P3-1 Secrets (8 d)**, `internal/scanner/secrets/{scanner,structured}.go`: provider key-format table; ignore list of published example keys; placeholder shapes (`<...>`, `xxx`, `changeme`, `${VAR}`); name words meaning "locates a secret" (`_PATH`, `_FILE`, `_URL`, `_NAME`); provider-format matches keep severity in tests, name-only matches are demoted. Git-history scan behind a flag; live verification deferred.
- **P3-2 Two-level fingerprints, baseline, diff, verify (10 d).** Keep the strict fingerprint (`ruleID|enclosingSymbol|snippet`, `findings/builder.go:258`). Add `Metadata["fingerprint_loose"]` = hash(rule, relative file, enclosing symbol, sink callee, source kind). New commands `baseline`, `diff --baseline`, `verify --fingerprint`.
- **P3-3 NoSQL (5 d).** MongoDB driver and Mongoose sinks by argument position (filter argument of `find`, `findOne`, `update*`, `delete*`); a tainted string under `$where` is CWE-94, not NoSQL injection; a concatenated `$where` string fires without taint and can ship in Phase 1. The NodeGoat DAO cases need Phase 2. Exit: NodeGoat 5/5 NoSQL injections; 0 false alarms on safe secret twins.

Deferred: dependency reachability, IaC, LLM triage, MCP metadata checks, cross-file for Go/PHP/C#, live secret verification.

## B. Twin-case harness

Layout: `benchmark/twins/<lang>/<case-id>/{case.yaml, vulnerable/, safe/}`; external suites under `benchmark/twins/external/<source>/`; the holdout in a separate private repo. All fixtures synthetic.

`case.yaml` fields: `id`, `rules` (rules the case is about), `mechanism` (`rule` | `sanitizer:<id>` | `guard:<id>` | `summary` | `resolver:<form>`), optional `known_gap: {reason, ticket}`, `metamorphic: true`.

Markers: a trailing comment on the sink line, `# zs-expect: CWE-89` or `// zs-expect: CWE-89 ZS-PY-012`. CWE is the key (survives rule renumbering); an optional rule ID pins attribution. A hit is a finding of that CWE on exactly that line (the plus-or-minus-2 tolerance is kept only for the external suite).

Four-way assertion (`internal/twin/run_test.go`, through the same `sast.New` path as the CLI): (1) every marker in `vulnerable/` is hit; (2) `vulnerable/` has no finding of a wanted CWE on an unmarked line; (3) `safe/` has no finding of any wanted CWE; (4) the rule earns its place: rerun `vulnerable/` with the case's mechanism switched off (test-only `engine.Options{DisableRules, DisableCatalogIDs, DisableXFile}`) and at least one marker must be missed, unless `requires_mechanism: false` marks a coverage guard.

Strict known gaps: when `known_gap` is set the harness expects the check to fail; if it passes, the test fails with "known gap fixed: remove known_gap and promote".

Metamorphic transforms: alias, chained assignment, augmented assignment, extra local via concatenation or f-string, same-file identity helper, and renaming the variable to collide with a clean variable in another function (probes the name-keyed taint map). Each must keep the finding; the same transform on a literal source must stay clean.

Blind holdout: written by someone or an agent instance with no access to engine code; CI prints totals only; the first run is recorded and never edited; about 25% rotates each quarter. Fix the engine, never the case.

Migrating the 603 rules: (1) CI gate: a pull request changing `internal/rules/data/**/X.yaml` must have a twin naming rule X; (2) order by real-app volume from our scans: ZS-JAVA-052 (737, WebGoat), ZS-JS-002 (22, mostly pygoat static JS), ZS-PY-016 (19, suspicious Flask-debug flag in a Django app), ZS-PY-020 (14), ZS-PY-141 (14), ZS-PY-173 (12), ZS-JAVA-005 (11), ZS-HTML-003 (9), ZS-JAVA-001 (8), ZS-JS-141 (4), ZS-PY-008 (4); (3) then the 8 affected rules, then every `tainted_argument` rule (SQL and command first), then hardening and config rules with a lighter single-file pair; (4) `benchmark/corpus/<lang>/manifest.yaml` already supplies vulnerable sides and can be converted by script, each still needing a hand-written safe twin.

## C. Cross-file design

Summary (`internal/xfile/summary.go`): per module `ModuleSummary{Path, Module, ContentHash, Imports, Exports, Classes, Funcs}`; per function `FuncSummary{ID, ReturnsSource, ParamToReturn[{Param, SafeFor}], ReturnsConstant, ReturnsType, ParamToSink[{Param, SinkKind, RuleID, Loc}], Calls, EntryPoint}`. Joins are conservative: a sanitizer survives only if every path applies it (intersection); a source survives if any path has it (union); constant only if all paths.

Pipeline in `SASTScanner.Scan`: pass 1 (parallel) builds summaries from cached IR; a read-only `ProjectIndex` is built in sorted order; a monotone fixpoint over resolved call edges with an ordered worklist and a cap of 8 rounds (cap hit falls back to default behaviour with a diagnostic); pass 2 (parallel) matches with a `Resolver` passed to `taint.BuildContext`, consulted by `callTaintedViaSummary`. A parameter whose callers are all resolved takes the join of their argument taint instead of blanket weak seeding (this removes the safe-twin false alarms); any unresolved caller keeps today's weak seeding. A cross-file finding is reported at the sink with `evidence=cross-file-flow`; its fingerprint inputs are unchanged.

Resolution never guesses. Python: `import a.b`, `from a.b import f as g`, relative and star imports (via `__all__`, else public names); module roots are the scan root and `src/`, and a path matching two files stays unresolved; `self.m()` through single inheritance or when exactly one base defines `m`; `obj = Cls(...)` and factories with known return type; known decorators preserve the function, unknown ones leave it unresolved; FastAPI `Depends` marks entry parameters; `getattr`/`importlib`/monkeypatching stay unresolved. JavaScript/TypeScript: ES named/default/namespace imports, `require`, `module.exports`/`exports.x`, anonymous `module.exports = function`; barrels with cycle detection; `tsconfig.json` `baseUrl`/`paths`; extension probe order `.ts .tsx .js .mjs .cjs` then `/index.*`; local workspace packages by `main` only; receivers from `new X()`, `this.dao = new Dao()` and NestJS constructor types; dynamic `require(var)` unresolved. Java: package, single-type and on-demand imports within the project, same package, static calls, receivers from declared types, `extends` chain; an interface resolves only with exactly one implementation (covers Spring `@Autowired`); overloads by arity, same-arity overloads joined conservatively.

Cache: the finding cache is keyed only on each file's own content today (`sast.go:185`), so cross-file needs a key change from day one. Add a `summaries/` cache keyed by content hash plus `SummarySchemaVersion` (new in `cache.Meta`); `cache.Entry` gains `DepsDigest` (sorted hash of the summaries of every module the file resolved into plus incoming parameter facts); a hit requires both SHA256 and `DepsDigest`. Editing a comment in module B does not invalidate A because summaries are abstractions. Any cache error means recompute. Bump `MatchSemanticsRevision`.

`--changed-from <git-ref>` (Phase 3, no such flag exists today): summarize all files, match changed files plus those whose `DepsDigest` changed, mark the report scope partial. Determinism: sorted file list, sorted map iteration, ordered worklist; CI test compares `--workers 1` vs N byte for byte.

## D. Dependencies and model split

```
P0-1 (first, standalone)
P0-2 -> P0-3, P0-4, P0-5, P0-6, P1-8 (wide fan-out)
P0-2 -> P1-1 -> {P1-2, P1-3}
P1-4 (merge after P1-1), P1-5, P1-6, P1-7, P3-1, P3-2 : independent
{P1-1, P1-4} -> P2-1 -> {P2-2, P2-3, P2-4, P2-5 in parallel} -> P2-6 -> P2-7
{P1-1, P2-4} -> P3-3 (the $where concatenation part can go with Phase 1)
```

Stronger model: P1-1, P1-3, P2-1, P2-2, P2-4, P2-6, the holdout (written in isolation from engine code), and review of every change to `taint.go` or `engine.go`. Faster model: P0-1 regression pairs and loader fix, P0-3 porting, P1-2 audit, P1-6, P1-7, P1-8 twin authoring from a template (with a stronger-model spot check), P3-1 data tables, per-language metamorphic templates.

## E. Compatibility and rollout

Counts will drop in the portal: WebGoat by about 92% (777 to about 40) from P0-1 alone, and other Java, Go and archive-handling projects too. Surviving findings keep their fingerprints (`ruleID|enclosingSymbol|snippet`), so false-positive and accepted-risk exemptions carry over. Add a top-level `EngineRevision` to the report (outside the Findings elements, so the six-space grep contract holds); the portal stores it per scan, and when it rises, findings that disappear close as `resolved_engine_update`, excluded from time-to-fix and "fixed by developer" statistics, with a per-project delta. Gates: P0-1 ships unconditionally as a defect fix; Phase 1 on by default with `--precision=legacy` for one minor release; Phase 2 ships as `--cross-file` (off) for one release, then default once the holdout meets its target. Release notes: rule deltas on WebGoat, pygoat and NodeGoat; twin and holdout numbers; the 8 fixed rules; a warning that `"Severity": "high"` counts will fall, which affects CI gates customers tuned to the old noise. Customer message: an accuracy update, fewer false alarms, triage decisions preserved, the portal shows what the update closed; quote twin and holdout figures, not `baseline.md`.

## F. Decisions for the owner

1. Rule-schema strictness. Recommend a hard error for embedded rules, a warning for `--rules`/`--extra-rules` for one release, then an error.
2. Holdout ownership. Recommend a private repo written by someone without engine access, totals only in CI, about 25% rotated quarterly.
3. When cross-file becomes default. Recommend opt-in for one minor release, then default at 70% holdout hits with 10% or fewer safe-twin false alarms.
4. Test code: drop or demote. Recommend tag and demote to the quality tier, never drop.
5. Portal treatment of engine-removed findings. Recommend the `resolved_engine_update` reason keyed on `EngineRevision`.
6. Reuse of Frame material. Recommend porting the 33 cases as an external suite with an Apache NOTICE entry, never as the holdout, and writing our own catalogues instead of copying pack text; needs a licence review, not a legal conclusion.

Totals: Phase 0 about 16 days, Phase 1 about 42, Phase 2 about 70, Phase 3 about 23; roughly 150 engineer-days, parallelisable by the graph in D.
