# Phase 2 code map (Sonnet exploration, 2026-12-09)

Scanner repo: `C:\Users\MohamedAshmar\playground\zero-strike-code-scanner` (Phase 1 uncommitted in the working tree). Line numbers from that tree.

## 1. SAST flow (`internal/scanner/sast/sast.go`, 414 lines)
- `Scan` (114-167): `s.fw = fwdetect.New(paths)` at 121; single-pass worker pool (fileQueue pre-filled, `numWorkers = s.workers` or NumCPU, 136-153); findings appended in resultCh arrival order (160-166).
- `processFile` (169): ReadFile, `contentHash = sha256Hex` (`caching.go:21`), lang + `s.fw.Detect`, finding-cache check at 201 (`findingCache.Get(path)` and `e.SHA256 == contentHash`, then `GetFindings`), `loadOrBuildIR` (377-397; `astCache.GetIR` + `decodeCachedIR` `caching.go:32`, else `buildIR` 402 + `encodeIR`/`SetIR`), sets `irFile.Frameworks`/`FrameworksMedium` (221-222), `s.newAnalyzer().Analyze` (227), `eng.Match(ctx, &engine.MatchContext{...})` (233-242), `findings.BuildFinding`, suppression, test demotion (248-269), `PutRecord` (283).
- IR is local to `processFile`; nothing holds IR across files.
- Cache: finding cache keyed by path, validity = content SHA256 only (no dependency digest: a cross-file result for A goes stale when B changes). `ruleSetHash` built at `internal/pipeline/scanner.go:90-110` (HashRuleSet + extra rules + disabled list + `cfg.Precision`); `openCache` (242) passes it as `Meta.RuleSetHash`; mismatch wipes `findings/` only.
- Embedded HTML scripts (`scanEmbeddedScripts`, 297) re-parsed, not AST-cached.
- CGO: `sast_nocgo.go` is the stub; `caching.go` is the untagged, testable half.

## 2. Existing summaries (`internal/analyzer/taint`)
- `functionSummary` (`summary.go:18-25`): booleans `alwaysTainted`, `passesThroughParam`, `returnsConstant`. `buildSummaries(file, pats)` (35) returns `map[string]functionSummary` keyed by bare function name (+ `defCount`); same names collapse to the later definition. `summarize` (58) reads `return_expr` strings; `passesThroughParam` only when return expr equals a parameter name. No per-parameter flow, no sink summary, no sanitizer summary. `functionName` at 97.
- Same-file resolution only: `callTaintedViaSummary` (`taint.go:576`) handles `x = helper(...)`; `simpleCalleeName` (609) returns "" for attribute callees (so `mod.fn()` is never summarized). `seedCalledHelpers` (`framework.go:62`) taints callee params by name not position; `callsOwnFunction` (130) restricts to bare/self/this receivers.
- Taint state: file-scoped flow-insensitive `map[string]bool` by variable name (`BuildContextWithOptions`, 137-338). Seeding at 190: no framework => every parameter weak; framework => only `fw.entries[].ParamsSplit` params (212-236). `Result` struct 26-92. `Analyze` (`internal/analyzer/analyzer.go:38`) has no hook for external summaries: need a new `taint.Options` field (e.g. `External`).
- NO cross-file mechanism exists. `internal/xfile` does not exist; `graph.CallGraph` (`graph.go:50`) is an empty struct; `symboltable` is per-file; no import resolver (import nodes carry only `Text`; only Python has `root.Attrs["import_aliases"]`, `parser/python/builder.go:40`).
- Spec conflict: spec says extend `internal/fwdetect/profiles/`; the code gives a profile only per-file `Index(root)`. `Entries.isEntry`/`classMatches` (`fwdetect/profile.go:496, 606`) test a class's own `bases` regex, so a base class in another file is invisible; the resolver must pass an inherited-bases map.

## 3. IR (`internal/ir`)
- `IRFile` (`file.go`): Language, Path, Root, Frameworks, FrameworksMedium (framework fields not cached). `IRNode` (`node.go`): NodeID, Kind, Text, Location, Children, Parent, `Attrs map[string]any`. Kinds: module, function_def, class_def, call, assignment, import, return, attribute, decorator...
- Attrs: function_name, parameters []string, param_types, param_attrs, class_name, bases (python/csharp/php only), modifiers, attributes, decorators, callee_src, argument_count, kwarg_name, kwarg_value, lhs, rhs, return_expr, import_aliases (python root).
- Gaps: import nodes have no structured attrs (module/names/alias) except Python alias map; Java has no `bases` or package attr; JS never sets `class_name` and `module.exports`/`export default` not captured; TS sets class_name but not bases; Java and TS set param_types/param_attrs (injection typing hooks). Builders need new Attrs per resolver.
- `ir/serialize.go`: `SchemaVersion = 3` (line 11); `restoreAttrs` (151) must handle new non-string Attrs; bump SchemaVersion on attribute additions (wipes `ir/` cache).

## 4. Framework profiles (`internal/fwdetect`)
- 14 embedded YAML profiles in `profiles/` (django, flask, fastapi, express, fastify, nestjs, nextjs, spring, gin, echo, laravel, php-plain, aspnet-framework, aspnetcore). `Profile` at `profile.go:22`; `entryPoint` (58) uses classBases, classAttrs, methodNames, registration call shape; `Entries`/`ParamsSplit` (413) return strong/weak request-bound params. `Detector.Detect` (`fwdetect.go:130`) is per-file + manifests; seeding at `taint/framework.go:28` (`frameworkSeeding`), per-file only.

## 5. Cache layer
- `cache.Meta` (`meta.go:22`): FormatVersion (const 1), EngineVersion, RuleSetHash, IRSchemaVersion; `Open` wipes by severity (87-100). DiskCache (`diskcache.go`): `diskCacheRecord`, `Get`, `Set`, `PutRecord` (166), `GetFindings` (151); `cache.Entry` (`cache.go:4`) = {FilePath, SHA256, FindingIDs}.
- Dependency digest plan: add `DepDigest` to `Entry`/`diskCacheRecord` (bump FormatVersion); computed in pass 1 as hash of summaries of every file this file resolves to; in `processFile` line 201 add `&& e.DepDigest == digest`; fold cross-file mode into `ruleSetHash` (pipeline/scanner.go:107, like Precision) so `--cross-file=off` never reuses results.
- Pass 1 can store IR through existing `astCache.GetIR/SetIR`; pass 2 re-reads via `decodeCachedIR`. `NoopASTCache` returns false, so with `--no-cache` pass 2 must re-parse; the spec's memory claim only holds with cache on.

## 6. Determinism hazards
- Finding order is nondeterministic: `Scan` appends in arrival order (162-165), nothing sorts afterwards (no sort in internal/pipeline, findings, engine; only `portal_support.go:358` sorts anything). Dedup is first-wins (`findings/deduplicator.go:97`), so `--workers 1` vs NumCPU can legitimately differ. Scanners run concurrently across engines.
- Fix: stable-sort findings by (file, line, col, ruleID) after `Scan`, before dedup; sort pass-1 summary store by path. Finding ID is a fresh uuid, exclude from byte-identity check. Map iteration in `taint.go` (`moduleConstTables`) and in resolver output needs sorted keys. Check `engine/engine.go` for map-ordered emission.

## 7. External suite (Frame's 33 cases)
- `bench/score.py ts` scans `<case>/vulnerable` and `<case>/safe` separately: `cases.json` (9), `holdout/holdout.json` (12), `java/java.json` (12). HIT = any finding from any rule within TOL=2 lines of sink (no CWE check); FP = same test on safe. Phase 1 final: 11 hits of 33 (baseline 12), 11 safe-side FPs (every hit also has a safe-side FP). Spec's "today 12 and 12" matches baseline, not Phase 1 (`java_sanitizer_in_helper` was a noise hit that disappeared).
- 22 missing cases by mechanism:
  - Python: `py_helper_module` (`from db import f`), `py_class_dao` (module-level `Dao()` instance, method called across files), `py_injected_service` (annotated ctor param typed to class), `py_aliased_module_call` (`from services import users as svc; svc.search()`), `py_parameterized_helper` (needs sink+sanitizer summary), `py_helper_returns_dict` (container return), `py_factory_instance`, `py_fastapi_depends` (`Depends(get_repo)`).
  - JS/TS: `js_helper_module` (require helper calling exec), `js_constructor_dao`, `js_router_service_object` (`module.exports = {find}`), `js_default_class_static`, `js_factory_instance`, `js_sanitizer_module` (identity vs shell-escape), `ts_nest_three_layers` (`@Query()`).
  - Java: `java_static_util`, `java_spring_three_layers` (constructor injection), `java_interface_impl`, `java_source_in_helper`, `java_sanitizer_in_helper`, `java_wildcard_import`, `java_three_hops`.
- The 11 current hits are mostly weak-seeded `matched`-level hits that also fire on safe twins (py_three_hops, py_source_in_helper, py_sanitizer_in_helper, ts_class_service, py_decorated_helper, py_star_import, ts_path_alias_import, js_anonymous_module_function, java_dao_servlet, java_inherited_sink, java_overloads). Reaching 28/33 with at most 1 FP means safe twins of sanitizer-in-helper and parameterized-helper must become clean, i.e. weak seeding of every parameter must be replaced by real incoming-parameter seeding.

## 8. Twin harness
- `benchmark/twins/<lang>/<id>/{case.yaml, vulnerable/, safe/}`; harness `internal/twin/twin.go`; strict known gaps. Remaining gaps: `harness-py-gap` (deliberate self-test), `py-summary-pass-through-helper` and `py-summary-same-name-defs` (same-file constant summaries, Phase 1 territory; check whether engine-side hook is needed), `go-atoi-multivalue-sanitizer`, `java-parseint-runtime-exec` (retired rules). No existing twin is designated for Phase 2: its twin work is net-new cross-file pairs. The `mechanism: summary` check rescans `safe/` with legacy precision; a cross-file mechanism may need `mechanism: xfile` and a `--cross-file=off` rescan in `twin.go`.

## 9. Other conflicts / facts
- `pipeline/arch_test.go` allows `analyzer` to import `ir` but not `pipeline`: `internal/xfile` must sit below `taint` (import `ir` and `core` only), `sast` orchestrates.
- Only `--precision` exists (`cmd/zerostrike/scan.go:446`); add `CrossFile` to `pipeline.ScanConfig` (`config.go`) and `sast.Options`.
- `core.EvidenceCrossFile` exists (`core/evidence.go:13`) and `--fail-on-evidence cross-file-flow` is wired, but nothing emits it yet.
- A finding-cache hit returns findings without replaying diagnostics (comment at lines 186-200).
