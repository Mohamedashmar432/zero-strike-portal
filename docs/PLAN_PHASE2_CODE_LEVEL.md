# Phase 2 code-level build plan (Opus): two-pass cross-file scan, scanner `zero-strike-code-scanner`

Date: 9 December 2026. Status: proposed; build starts when the owner answers the decisions in section 9. Base: the Phase 1 working tree on `feat/precision-phase1` (HEAD 47b288a plus the uncommitted Phase 1 diff, `MatchSemanticsRevision` 13). Builders: Sonnet. Testers: Haiku. Companions: `PLAN_SCANNER_PRECISION_UPLIFT.md` (Phase 2 lines 43-57, sections B, C, E), `PLAN_PHASE1_CODE_LEVEL.md`, `PHASE1_RESULTS_2026-12-09.md`, `PHASE2_CODE_MAP.md`.

Goal: more true positives on flows that cross files, with no new false positives. Targets (all measured with `--cross-file=on`):

| Gate | Target | Phase 1 today |
|---|---|---|
| Frame external suite (33 cases, `bench/score.py ts`) | 28/33 hits or better, at most 1 safe-twin false alarm | 11 hits, 11 false alarms |
| Real-app Python SQL injection seeds (vulpy `libuser.py` 12, 25, 53; dvpwa `student.py` 45) | 3/4 | 0/4 |
| JSON determinism | byte-identical across `--workers 1` and `--workers 0` (NumCPU), excluding `ID`, `ScanID`, `StartedAt`, `Duration` | not deterministic |
| Scan time, 5-repo suite, cold `--no-cache` | at most 3x the Phase 1 time | n/a |
| Corpus bench | TP at least 681 plus new corpus cases, FP 0, FN 0 | 681 / 0 / 0 |
| Own twin harness | every non-gap case passes, 0 safe-side false alarms outside gaps | 57 of 58 markers, 4 safe false alarms |
| 5-repo suite | every added and removed finding reviewed (section 8); no protected finding lost | 240 findings |

## 0. What checking the code and the 33 cases changed

1. **Sink coverage, not resolution, is the binding constraint.** I ran the Phase 1 binary over same-file versions of every sink the 22 missing cases end in. Only one of the 22 (`java_source_in_helper`, `new File(...)`, ZS-JAVA-006) ends in a live, matching rule. The rest end in a retired rule or a callee form no rule matches:
   - Python, all 8 missing cases: `conn.execute("..." % x)`. ZS-PY-004 is retired (55% production false positives), ZS-PY-186 was never built.
   - JS `exec(...)` (`js_helper_module`, `js_default_class_static`, `js_sanitizer_module`): ZS-JS-012 retired (20 of 20 production false positives).
   - JS/TS `db.query`, `this.db.query` (`js_constructor_dao`, `js_router_service_object`, `js_factory_instance`, `ts_nest_three_layers`): no rule; JS-021/022/058 match only `pool.query`, `client.query`, `connection.query`, and TS-186 does not list `db`.
   - Java: `Runtime.getRuntime().exec` (JAVA-012 retired), `new ProcessBuilder` (JAVA-011 retired), `c.createStatement().executeUpdate` (JAVA-010 retired), `c.createStatement().execute` (JAVA-037's `callee_matches` regex fails on the `()` in the chain), `resp.getWriter().println` (JAVA-013 matches only `out.println`), `jdbc.queryForList` (no rule). Probe: `PrintWriter out = resp.getWriter(); out.println(v)` fires, the chained form does not.
   A resolver with no sink to reach flips nothing. Phase 2 therefore ships **proof-gated sink rules** (WP3): new rule IDs that carry `require_real_source: true`, so they fire only on a real source in the same file or on taint that the cross-file fixpoint proved strong, never on the blanket weak seeding of every parameter that got their predecessors retired. This is decision D1.
2. **The 11 current hits are not data flows.** ZS-PY-005 (`os.system`) has no taint filter at all; ZS-PY-008 (`open`) is gated only by `argument_not_constant`; ZS-TS-016, ZS-JS-045 and ZS-JAVA-001 fire on weakly seeded helper parameters. Their safe twins fire for the same reason. Clearing them needs three things: a taint gate on ZS-PY-005 (D2), an `argument_not_constant` hook that treats a call to a cross-file constant-returning function as constant, and replacement of weak seeding by real incoming-parameter facts.
3. **Incoming-parameter seeding is what removes the safe-twin false alarms.** Today a file with no framework evidence seeds every parameter of every function as weakly tainted (`taint.go:190-206`). With cross-file on, a parameter whose callers are all resolved takes the join of the facts at those call sites: a helper only ever called with `"admin"` is clean. Any unresolved possible caller keeps today's weak seeding. That single change turns the 11 matched hits into proven hits and their 11 safe twins clean.
4. **The taint map is file-scoped and keyed by variable name**, so seeds cannot be per function. Pass 2 joins the per-function seeds by parameter name within a file (section 2.4). Strong wins over weak wins over clean, so the join never removes taint that any function's parameter would have had.
5. **The real-app seeds:** vulpy's three flows (`mod_user.py` reads `request.form`, calls `libuser.login/create/password_change`) need ZS-PY-186 plus `import libuser` resolution. dvpwa's flow starts at `await request.post()` (aiohttp), which no source pattern knows; it stays out of scope. Target 3/4 = vulpy 3/3.
6. **Phase 1 is uncommitted** (259 changed paths on `feat/precision-phase1`). Worktrees off 47b288a would not contain it. See conventions and D3.
7. **No servlet profile exists** and none is needed: Java request sources are plain patterns (`getParameter(`), so `doGet` bodies already see real sources.
8. **The twin harness** rescans `safe/` with `Precision: "legacy"` for every non-`rule` mechanism (`twin.go:255-265`); `ScanFunc` has no cross-file parameter. WP11b changes the signature.
9. Code-map claims I rely on were re-checked: `sast.go` single-pass pool (114-167) and finding-cache check (201); `taint.Result` (26-92), seeding (190-237), `assignmentVerdict` (469-527), `callTaintedViaSummary` (576-604, attribute callees return ""); engine `isTainted` closure (490-530) and `isDirectSourceExpression` (927); `underCatalogSanitizer` (`context.go:970`), `argument_not_constant` (`context.go:130`); `cache.Entry` {FilePath, SHA256, FindingIDs}, `FormatVersion = 1`; `ir.SchemaVersion = 3` with a hand-maintained `restoreAttrs` key list; `pipeline/scanner.go:104-108` folds `DisabledRules`/`Precision` into `ruleSetHash`; `core.EvidenceCrossFile` exists, nothing emits it; `pipeline/arch_test.go` forbids `ir -> analyzer/engine/pipeline` and `analyzer -> pipeline` only.

## 1. Conventions for every builder

- Base. If D3 is answered "commit": the integrator commits Phase 1 to `feat/precision-phase1` before wave 1 and every worktree branches from that commit. Otherwise the integrator writes `C:\Users\MohamedAshmar\playground\zero-strike-bench\patches\phase1-final.patch` once (`git add -N . && git diff --binary HEAD`), and each builder creates its worktree off 47b288a and runs `git apply --whitespace=nowarn` on it before starting; `go build ./...` must pass before the WP's first edit.
- Worktrees: `C:\Users\MohamedAshmar\playground\zero-strike-bench\wt2\<wp>`, branch `wt2/<wp>`. **No commits, no stash.** At the end `git add -N .` and `git diff --binary > C:\Users\MohamedAshmar\playground\zero-strike-bench\patches\p2-<wp>.patch` (relative to the base). The integrator applies patches in the stated merge order with `git apply --3way`; a conflict goes back to the WP's builder, never resolved by guessing.
- Edit only the files listed for the WP. Anything else: stop and report.
- `internal/version/version.go` is edited only by WP14 (13 to 14). `internal/ir/serialize.go` only by WP2a. `internal/analyzer/taint/taint.go` only by WP10. `internal/engine/engine.go` and `context.go` only by WP10. `internal/scanner/sast/sast.go` only by WP0 (sort) and WP5.
- Commands (PowerShell or bash, from the worktree root): `CGO_ENABLED=1 go build ./... ; go vet ./...` then `CGO_ENABLED=1 go test ./cmd/... ./internal/...`. Allowed pre-existing failures only: `internal/rules TestAllRules_HaveCoverageInBenchmarkCorpus` (count of rules without corpus coverage must stay at 29 or fewer; every new rule in this plan brings a corpus case) and `internal/scanner/sca TestInventoryEqualsParsedDeps`.
- Corpus bench: `CGO_ENABLED=1 go run ./cmd/zerostrike-bench --min-recall 0.98 --max-fp 0` (confirm flag names with `--help`). Required: FP 0, FN 0, TP at least 681 plus the corpus cases this plan adds.
- Fixtures are synthetic, written by us. Never copy Frame case files into the scanner repo (licence, decision 6 of the parent plan). No real credentials. No test-framework imports in twin files (Phase 1 WP3 would demote them).
- `xfile` facts never guess. Every rule in this plan resolves when exactly one target is provable and otherwise leaves the call unresolved; an unresolved call behaves exactly as today.
- Determinism: every map that feeds output is iterated in sorted key order; every slice that crosses a goroutine boundary is written by index, never appended in arrival order.
- Protected true-positive set (losing one is a blocking defect): everything in Phase 1's set (`PLAN_PHASE1_CODE_LEVEL.md` section 1); the 11 current Frame hits (`py_three_hops`, `py_source_in_helper`, `py_sanitizer_in_helper`, `ts_class_service`, `py_decorated_helper`, `py_star_import`, `ts_path_alias_import`, `js_anonymous_module_function`, `java_dao_servlet`, `java_inherited_sink`, `java_overloads`); vulnerable-node `model/db.js` 14, 26, 101; every Phase 1 finding Haiku judged a true positive (`zero-strike-bench\phase1\haiku\verdict_*.json`, verdict TP); every corpus `expect` entry. This holds with `--cross-file=off` and `on`.

## 2. Design

### 2.1 Packages and data flow

```
pass 1 (parallel, per file)  ir -> taint.ExtractFacts -> xfile.FileFacts            (IR dropped after)
index  (serial, sorted)      []FileFacts -> xfile.ProjectIndex
resolve (per language)       ProjectIndex -> xfile.Resolution   (python.go, jsts.go, java.go)
fixpoint (serial)            index + resolution -> summaries, openness, incoming facts
views                        -> map[path]xfile.FileView (+ DepsDigest per file)
pass 2 (parallel, per file)  IR reload -> analyzer(taint with View) -> engine(View) -> findings
```

`internal/xfile` imports only `internal/core` and `internal/ir` (stdlib otherwise). `internal/analyzer/taint` imports `xfile` (extraction lives in taint because it needs the source patterns, catalogue and constant tables). `internal/engine` imports `xfile` for the `FileView` interface. `internal/scanner/sast` orchestrates. `xfile` never imports `taint`; sink-kind sets cross the boundary as raw `uint16` with `taint.SinkKindSet` bit meaning.

Languages with facts: Python, JavaScript, TypeScript, Java. Go, PHP, C#, HTML and embedded HTML scripts get a nil view and behave exactly as today.

### 2.2 The fact lattice

`Level`: `Bottom < Clean < Weak < Strong`. `Fact{Level; Res Level; Except uint16; XFile bool}`: `Level` is raw taint, `Res` the level of a value that went through a sanitizer covering `Except` sink kinds (Phase 1's `Residual`), `XFile` set when a `Weak` or `Strong` contribution crossed a file boundary. Join: `Level = max`, `Res = max`, `Except` = intersection when both sides have `Res >= Weak`, else the side that has one, `XFile = a.XFile || b.XFile` restricted to contributions that survive the max. Conservative rules from the parent plan: a source survives if any path has it (max), a sanitizer only if every path applies it (intersection), constant only if all paths are constant.

### 2.3 Openness (decides "clean" versus "weak as today")

A function F is **open** if any of: (a) no resolved call site targets it and it is not a framework entry; (b) its name appears in any project file of the same language as a value reference (passed, assigned, returned; export lists and import lists excluded); (c) some call site in the project is unresolved, not marked external, and has F's name as its last callee segment; (d) its file is marked `Dynamic`; (e) the fixpoint hit its round cap while F's facts were still changing. An open function's parameters get `OpenDefault`: `Weak` in a file with no high-confidence framework, `Bottom` in a framework file (both are today's behaviour). Strong incoming taint wins regardless of openness, so openness can only cost precision, never recall.

`self`/`cls` (Python) always get `OpenDefault`: no behaviour change for them.

### 2.4 Pass-2 seeding with a name-keyed taint map

For each function node in the file, `view.ParamSeeds(fnKey)` returns one effective `Fact` per parameter (`ok=false` for a function the extractor skipped, which then uses today's rule). Per parameter name the file joins all functions' facts: `Strong` makes it tainted and not weak, reason `cross-file: called with untrusted data from <file>:<line>` (or the framework reason); `Weak` tainted and weak; otherwise a residual if `Res >= Weak`; otherwise not seeded. Framework strong parameters keep their seeding (entries carry `Entry` levels in the facts). `seedCalledHelpers` keeps running.

## 3. Work packages

Effort in engineer-days. Every WP lists files, signatures, algorithm, tests, acceptance and the cases it must flip.

### WP0: determinism and cross-file plumbing (wave 1, 1.5 d)

Files: `internal/pipeline/{config.go,scanner.go}`, `internal/scanner/sast/{sast.go,sast_nocgo.go}` (only the sort and `Options.CrossFile`), `cmd/zerostrike/scan.go`, new `internal/pipeline/determinism_test.go` (cgo), new `internal/findings/order.go` + `order_test.go`.

- `findings.SortStable(fs []core.Finding)`: `sort.SliceStable` by `Location.File` (slash-normalised), `StartLine`, `StartCol`, `EndLine`, `EndCol`, `RuleID`, `Fingerprint`, `Message`. Call it in `pipeline` immediately before `p.dedup.Deduplicate` (`scanner.go:382`), so first-wins dedup is order-independent; also sort diagnostics by (file, line, message).
- `sast.Scan`: replace arrival-order appends with a slice indexed by the file's position in the input list, then flatten in that order (the pipeline sort makes this belt and braces).
- `ScanConfig.CrossFile string` (`""`/`"off"`/`"on"`); `sast.Options.CrossFile bool`. `--precision legacy` forces it off. In `ruleSetHash`, append `"|xfile|on"` when on (same pattern as line 107) so cross-file and plain results never share finding-cache entries.
- Flag `--cross-file on|off`, default `off` (rollout rule E: opt-in for one release). Any other value is a usage error.
- `TestScanDeterministic` (cgo): scan a 12-file fixture tree (Python, JS, Java, with duplicate-producing rules) with `WorkerCount: 1` and `WorkerCount: 8`, `NoCache: true`, marshal both reports after blanking `ID`, `ScanID`, `StartedAt`, `Duration`; require byte equality. Run it 5 times in a loop inside the test.
Acceptance: test passes 10 of 10 runs (`-count=10`); the 5-repo suite totals equal Phase 1's exactly (flag off; nothing else changed).

### WP1: `internal/xfile` types, index, resolver registry, digest (wave 1, 2 d)

Files: new `internal/xfile/{facts.go,fact.go,index.go,resolve.go,view.go,digest.go}` and tests. This WP freezes the contract every wave-2 WP codes against; implement exactly this:

```go
package xfile

type Level uint8
const ( Bottom Level = iota; Clean; Weak; Strong )
type Fact struct { Level, Res Level; Except uint16; XFile bool }
func (a Fact) Join(b Fact) Fact

// Dep is a value's symbolic origin inside one function, produced by extraction.
type Dep struct {
	Const  bool    // literal, constant table lookup, constant helper (Phase 1 rules); other fields empty
	Source bool    // a real source pattern appears outside any sanitizer
	Weak   bool    // references a weak-only local (framework weak entry parameter)
	Params []int   // enclosing function parameter indices, sorted unique, outside sanitizers
	Calls  []int   // FileFacts.Calls indices whose result flows in, outside sanitizers
	San    *SanDep // the part that flows only through catalogue sanitizers
}
type SanDep struct { Kinds uint16; Source, Weak bool; Params, Calls []int }

type CallSite struct {
	Key      string   // node location "sl:sc-el:ec" of the call node
	Func     int      // index of the enclosing FileFacts.Funcs entry, -1 = module level
	Callee   string   // call.Children[0] text, whitespace removed: "self.repo.find", "svc.find", "Shell.run", "run"
	Recv     string   // Callee minus its last ".segment"; "" for a bare call
	RecvCall int      // index of the call that produces the receiver (x().m(), new X().m()), -1 none
	Name     string   // last segment
	New      bool     // `new X(...)` (JS/TS/Java)
	Args     []Dep    // positional, in order
	KwNames  []string // Python keyword arguments, aligned with KwArgs
	KwArgs   []Dep
	Spread   bool     // *args, **kw, ...spread present
	Line     int
}
type Binding struct { Name, TypeExpr string; FromCall, FromParam int } // -1 when absent
type Func struct {
	ID, Key, Name, Class string // ID "<relpath>::<Class.>name" (+ "/<arity>" for Java); Key = node location
	Params, ParamTypes, ParamDefaults []string
	Static, ClassMethod, Variadic bool
	Decorators []string
	Entry      []Level  // per parameter: framework seeding (Strong/Weak) or Bottom
	Ret        Dep
	RetType    string   // set when every return is Cls(...) / new Cls(...) of one class
	Locals     []Binding
	ThisFields []Binding // self.x = ... / this.x = ... in this function
	Line       int
}
type Class struct {
	ID, Key, Name string
	Bases, Implements []string
	Fields    []Binding // declared field types, TS constructor parameter properties, initialisers
	Methods   []int     // Funcs indices
	Interface, CtorFunc bool // CtorFunc: JS constructor function treated as a class
}
type Import struct { Local, Imported, Source, Kind string; Line int } // Imported "" whole module, "*" star/namespace, "default"
type Export struct { Name, Local, From string }                     // Name "=" means module.exports is Local
type FileFacts struct {
	Path string; Lang core.Language; Package string
	Imports []Import; Exports []Export; AllNames []string; HasAll bool
	Classes []Class; Funcs []Func; Calls []CallSite
	ModuleBindings []Binding
	ValueRefs []string // sorted unique
	Dynamic bool
	HighFrameworks []string
	Digest string // set by Finalize
}
func (f *FileFacts) Finalize() // sorts every slice that has no semantic order, computes Digest = sha256 of canonical JSON

type ProjectIndex struct { Root string; Files []*FileFacts /* sorted by Path */; byPath map[string]int }
func NewIndex(root string, files []*FileFacts) *ProjectIndex
func (x *ProjectIndex) File(path string) (*FileFacts, int, bool)

type FuncRef  struct { File, Func int }
type CallRef  struct { File, Call int }
type ClassRef struct { File, Class int }
type Resolution struct {
	Targets       map[CallRef][]FuncRef // len > 1 only for same-arity overload joins
	ArgShift      map[CallRef]int       // parameter index = argument index + shift
	External      map[CallRef]bool      // unresolved and provably not project code
	NewOf         map[CallRef]ClassRef
	Ancestors     map[ClassRef][]ClassRef // project ancestors, nearest first
	ExternalBases map[ClassRef][]string   // base names of the chain that are not project classes
}
func (r *Resolution) Merge(o *Resolution)
func Register(lang core.Language, fn func(*ProjectIndex) *Resolution) // resolvers call this from init()
func ResolveAll(x *ProjectIndex) *Resolution // languages in sorted order

type Summary struct { Const, Src, Weak bool; Params []int; San *SanSummary; XFile bool }
type SanSummary struct { Kinds uint16; Src, Weak bool; Params []int }
func (s Summary) Apply(args []Fact, sameFile bool) Fact

type FileView interface {
	ParamSeeds(fnKey string) ([]Fact, bool)
	Callee(callKey string) (s Summary, shift int, ok bool)
	InheritedBases(classKey string) []string
	InheritedFrameworks() []string
	DepsDigest() string
}
func NodeKey(l core.Location) string // fmt "%d:%d-%d:%d"
```
`Summary.Apply`: `Const` gives `{Level: Clean}`; otherwise raw = join of `Strong` if `Src`, `Weak` if `Weak`, `args[p]` for p in `Params`; the `San` part, evaluated the same way, becomes `Res`/`Except`; `XFile` is set on any Weak/Strong result when `!sameFile` or `s.XFile`. Missing `args[p]` counts as `Weak`.
Tests: lattice laws (join commutative, associative, idempotent), `Apply` table, `Finalize` stable digest under input permutation, `NewIndex` sorting, `Merge` determinism.
Acceptance: package builds with no import other than `core`, `ir`, stdlib; add `{"internal/xfile", "/analyzer"}`, `{"internal/xfile", "/engine"}`, `{"internal/xfile", "/scanner"}` to `TestImportDAG`.

### WP2a/b/c: IR attributes (wave 1; 2 d, 3 d, 2 d)

All three add attributes only; no existing attribute changes meaning. Encoding for list attributes is `[]string` with `|`-separated fields.

**WP2a Python** (`internal/parser/python/builder.go`, `internal/ir/serialize.go`, tests). `import`/`from` nodes: `import_kind` (`import`|`from`|`star`), `import_bindings` entries `local|imported|source`: `import a.b` gives `a||a.b`; `import a.b as c` gives `c||a.b`; `from .x import f as g` gives `g|f|.x`; `from m import *` gives `*|*|m`. Root: `all_names` when the module assigns a literal list/tuple of strings to `__all__` at module level. `function_def`: `param_defaults` aligned with `parameters` (default text or ""). Annotated assignment: `lhs_type`. `serialize.go`: add `import_bindings`, `all_names`, `param_defaults`, `exports`, `implements`, `field_types`, `param_modifiers` to the `coerceStringSlice` key list (covers WP2b/c too); `SchemaVersion` 3 to 4 with a comment naming Phase 2. Round-trip test over a file using every new attribute for each of Python, JS, TS, Java (the JS/TS/Java samples are hand-built IR nodes so this WP does not wait on 2b/2c).
**WP2b JavaScript and TypeScript** (`internal/parser/javascript/builder.go`, `internal/parser/typescript/builder.go`, tests). ES `import` nodes: `import_kind=es`, `import_bindings` (`d|default|s`, `b|a|s`, `ns|*|s`). `require`: on the assignment or declarator node whose value is `require('<literal>')` or `require('<literal>').y`: `import_kind=require` and bindings (`x||s`, destructuring `a|a|s`, `c|b|s`, `x|y|s`). Root `exports` entries `name|local|from`: `export function f` `f|f|`; `export default class X` `default|X|`; anonymous default function/class `default|<default>|` and that function node gets `function_name=<default>`; `export { a as b }` `b|a|`; `export { a } from './x'` `a|a|./x`; `export * from './x'` `*|*|./x`; `module.exports = X` `=|X|`; `module.exports = { a, b: c }` `a|a|`, `b|c|`; `module.exports = function/class` `=|<default>|`; `exports.a = f` / `module.exports.a = f` `a|f|` (function-expression RHS: node named `<exports.a>`). `class_def`: JS gets `class_name`; both get `bases` (extends) and TS `implements`. Methods: `modifiers` includes `static`. Function or arrow assigned to a declarator or member: `function_name` = declarator name or last member segment, plus `assigned_to` = full LHS text (`this.byId`, `UserDAO.prototype.find`). TS constructor parameters: `param_modifiers` aligned with `parameters` (`private readonly`). `class_def` `field_types` entries `name|Type|NewClass` from TS property declarations (`repo: Repo`, `x = new X()`) and JS class fields.
**WP2c Java** (`internal/parser/java/builder.go`, tests). Root `package_name`. Import nodes: `import_kind` (`single`|`ondemand`|`static`|`static-ondemand`), `import_bindings` `Simple|Simple|a.b.Simple` (on-demand: `*|*|a.b`). `class_def` (classes, interfaces, enums): `bases` (extends), `implements`, `is_interface` (bool), `modifiers`. `field_types` `name|Type|NewClass` from field declarations and `new X(...)` initialisers. Local variable declarations already lower to assignments; add `lhs_type`. Methods: `modifiers` (confirm `static` is present; add if not), `param_varargs` bool when the last parameter is `...`.
Tests per WP: one table test per new attribute and form above. Acceptance: all existing parser and engine tests pass unchanged; corpus bench unchanged; `ir/` cache wipes once (schema 4).

### WP3: proof-gated sink rules and the ZS-PY-005 taint gate (wave 1, 4 d; owner decisions D1, D2)

Files: new YAML under `internal/rules/data/`; `python/ZS-PY-005.yaml`; `internal/analyzer/taint/catalog.go` (two JS entries only); corpus entries in `benchmark/corpus/{python,js,ts,java}/manifest.yaml` and fixtures; twin pairs under `benchmark/twins/<lang>/sink-*`; engine integration test `internal/engine/integration_proofgated_test.go`.

Every new rule: `tier` default, `sink_kind` set, `tainted_argument_index` pinned where the API takes the query/command first, `require_real_source: true`, `exclude_bare_parameter: true` where the sink takes a whole query, a comment explaining that the retired predecessor fired on weakly seeded parameters and this rule fires only on a real source or a proven cross-file flow. Builders copy the message, rationale, references and CWE/OWASP blocks from the retired predecessor where one exists. Confirm the rendered callee text of every chained form with a probe test before writing its regex.

| New ID | Sink | Match | Predecessor |
|---|---|---|---|
| ZS-PY-186 | DB-API `execute` | `callee: execute`, `callee_suffix: true`; index 0; `honor_sql_sanitizers` | PY-004 (retired) |
| ZS-JS-191 | `child_process` `exec` | JS-012's match plus `require_real_source` | JS-012 (retired) |
| ZS-JS-192 | SQL `.query` on db-like receivers | `callee: query`, suffix; `callee_pattern: '^(this\.)?(db|database|mysql|pg|sql|conn)\.query$|^this\.(pool|client|connection)\.query$'`; index 0 | none |
| ZS-TS-192 | same for TypeScript | same pattern, TS | none (TS-186 covers dataSource/repository receivers) |
| ZS-JAVA-056 | `Runtime.exec` | `callee: exec`, suffix; `callee_pattern: 'getRuntime\(\)\.exec$|^(runtime|rt)\.exec$'`; index 0 | JAVA-012 (retired) |
| ZS-JAVA-057 | `new ProcessBuilder(...)` | JAVA-011's callee form, any argument | JAVA-011 (retired) |
| ZS-JAVA-058 | JDBC write/execute, chained or named | `callee_pattern: 'createStatement\(\)\.(execute|executeUpdate|executeLargeUpdate)$|(^|\.)\w*([sS]tmt|[sS]tatement)\.(executeUpdate|executeLargeUpdate)$'`; index 0 | JAVA-010 (retired); JAVA-037 and JAVA-001 keep their forms, no overlap |
| ZS-JAVA-059 | Spring `JdbcTemplate` | `callee_pattern: '(^|\.)\w*([jJ]dbc|[tT]emplate)\w*\.(query|queryForList|queryForObject|queryForMap|queryForRowSet|queryForStream|update|execute|batchUpdate)$'`; index 0 | none |
| ZS-JAVA-060 | chained servlet writer XSS | `callee_pattern: 'getWriter\(\)\.(println|print|write|append|format|printf)$'`, any argument, `sink_kind: html` | none (JAVA-013 covers `out.println`) |

ZS-PY-005: add filter `tainted_argument: true`, `tainted_argument_index: 0` (no `require_real_source`, so weak seeding keeps today's recall in helpers). `os.system("clear")` stops firing; that is the intent.
Catalogue: JS/TS `shellEscape` and `shellescape` (the `shell-escape` package) with kind shell. Check that Java `org.apache.commons.text.StringEscapeUtils.escapeHtml4(...)` (fully qualified) is matched by the existing html entry; if not, widen that entry's regex to allow a package prefix.
Twins (same-file, `mechanism: rule`), one pair per new rule: vulnerable = real source to the sink in one file; safe = the parameterised or literal form. Plus one control per new rule, `requires_mechanism: false`: a helper whose only taint is its own weakly seeded parameter must stay silent (proves the proof gate). PY-005: vulnerable `os.system('ping ' + request.args['h'])`, safe `os.system('clear')`.
Acceptance: corpus bench FP 0 FN 0 with the new corpus cases; `TestAllRules_HaveCoverageInBenchmarkCorpus` count not above 29; with `--cross-file=off` (WP3 alone) the 5-repo diff against Phase 1 contains only additions from the ten rule IDs above and removals of ZS-PY-005 findings with a constant argument; each listed in the WP report for the Haiku review (section 8).

### WP11a: cross-file twin cases (wave 1, 4 d, three builders: 11a-py, 11a-js, 11a-java)

Files: `benchmark/twins/{python,javascript,typescript,java}/xf-*/**` only. Each case: `mechanism: xfile` (WP11b adds it; until then the harness fails to load unknown mechanisms, so keep these directories out of the harness root by naming the parent `benchmark/twins/_pending_xfile/` until I2, where the integrator moves them), `known_gap: {reason: "cross-file resolver not built", ticket: WP<n>}`, markers on sink lines. Write our own shapes; do not copy Frame files. At least:

- Python (12): from-import helper (SQL, ZS-PY-186); module alias import (`from pkg import mod as m`); `import pkg.mod` attribute call; relative import; star import with and without `__all__`; module-level DAO instance; constructor-injected annotated field; factory returning `Cls()`; FastAPI `Depends` with annotation; helper returning a dict holding the source; sanitizer helper (`shlex.quote` safe vs identity vulnerable, `os.system`); constant-returning helper with `open()` (ZS-PY-008, safe side proves the `argument_not_constant` hook).
- JS/TS (12): `require` destructuring; namespace `require` of `module.exports = {f}`; `module.exports = function`; `export default class` with static method; constructor-function DAO with `this.m = (...) => {}`; factory returning `new Repo()`; `this.dao = new Dao()` field; TS constructor parameter property; NestJS three layers with `@Query()`; tsconfig `paths` alias; barrel `index.ts` re-export with a cycle (resolves through one, cycle terminates); sanitizer module (`shellEscape` vs identity).
- Java (10): static utility in another package; field `= new Dao()`; Spring constructor injection; `@Autowired` field with on-demand import; interface with exactly one implementation; inherited sink in a base class; same-arity overloads where `Integer.parseInt` clears the safe side; source-returning static helper (`new File`); escaping helper (`StringEscapeUtils.escapeHtml4` vs identity, ZS-JAVA-060); three hops across three packages.
- Precision controls (6, `requires_mechanism: false`, vulnerable side carries a marker that must stay hit with cross-file on and off): unresolved `getattr(mod, name)()` call keeps weak behaviour; dynamic `require(variable)`; interface with two implementations (no resolution, weak finding stays); function passed as a callback (open, weak finding stays); two functions in one file sharing a parameter name, one called with a source and one with a constant (sink in the second fires, documenting the name-keyed join; `known_gap: {reason: "taint map is name-keyed", ticket: PHASE3}` on the safe side's expectation); name collision with an unresolved external call (`rows.find(...)`) keeps the project `find` open.
Acceptance: every case loads with `twin.LoadCases`; each vulnerable side's sink line is a real sink for an existing or WP3 rule (verify with a same-file probe, not with cross-file).

### WP4: fact extraction, `taint.ExtractFacts` (wave 2, 6 d)

Files: new `internal/analyzer/taint/facts.go`, `facts_test.go`, `facts_py_test.go`, `facts_js_test.go`, `facts_java_test.go` (cgo tests use real parsers). Reads WP2 attributes; does not touch `taint.go`.

`func ExtractFacts(file *ir.IRFile, rel string, symbols symboltable.SymbolTable) *xfile.FileFacts`; returns nil for languages other than Python, JS, TS, Java. Uses `patternsFor(lang)` plus `frameworkSeeding(file)` sources and `mediumSources(file)`, `byLang[lang]` catalogue, `moduleConstTables`, `buildSummaries` (for `returnsConstant`).

Algorithm per function F (and once for module-level statements with `Func = -1`):
1. Parameters: `Params`, `ParamTypes` (`param_types`), `ParamDefaults` (`param_defaults`), `Variadic` (Python `*`/`**`, JS rest, Java `param_varargs`). `Entry[i]` = `Strong`/`Weak` when `frameworkSeeding(file).entries[].ParamsSplit(fn)` lists the parameter, else `Bottom`. `Static`/`ClassMethod` from Python decorators `staticmethod`/`classmethod` or `modifiers` containing `static`.
2. Environment `env map[string]Dep`: each parameter i starts as `Dep{Params: [i]}`; a framework strong entry parameter as `Dep{Source: true}`, weak entry as `Dep{Weak: true}`.
3. Walk F's body in source order, not descending into nested function definitions (they are their own `Func`; their free identifiers are looked up in the enclosing function's final `env`).
4. Expression dependency `dep(expr)`: (i) if `expr` is a call to a catalogue sanitizer, strip it as Phase 1 does (`stripSanitizerCalls`): the stripped remainder is computed normally, the removed operand goes into `San` with the matched kinds (nested sanitizers intersect kinds). (ii) Outermost call nodes inside `expr` become `CallSite`s (recursively, their arguments are `dep`s); their argument text is blanked to `()` before source matching, so `find_user(request.args.get("n"))` is not itself a source while `request.args.get("n")` (callee text kept) is. (iii) `Source` when the blanked text matches a source pattern. (iv) identifiers outside call arguments: union of `env[id]`. (v) `Const` when the expression is a literal, a constant-table lookup, or a call to a same-file `returnsConstant` helper with `defCount == 1` (Phase 1 step 2.5).
5. Assignment `lhs = rhs` at F's top-level block: `env[lhs] = dep(rhs)`; inside an `if`/loop/`try`: `env[lhs] = union(env[lhs], dep(rhs))`; augmented: union. Tuple targets split with `lhsNames`. A `Binding` is recorded when the RHS is `Cls(...)`/`new X(...)` (`TypeExpr`), a call (`FromCall`), a parameter (`FromParam`), or the assignment has `lhs_type`. `self.x = ...`/`this.x = ...` also record a `ThisFields` binding.
6. Call sites are recorded when the walk reaches them, with argument deps computed from `env` at that point; `KwNames`/`KwArgs` from Python `keyword_argument` children; `Spread` on `*`, `**`, `...`.
7. `return e`: `Ret = union(Ret, dep(e))`; `Ret.Const` only if every return is const. `RetType` when every return is `Cls(...)`/`new Cls(...)` with one class name.
8. Module level: `ModuleBindings` from module-level assignments (`repo = UserRepo()`, `const repo = createRepo()`), imports and exports copied from WP2 attributes, classes with bases, implements, fields, methods, `CtorFunc` for a JS function containing `this.x = <function>` assignments (those functions become its methods), `ValueRefs` = identifiers that are a project-relevant name used outside callee position (arguments, RHS, return values, object literal values except inside `module.exports = {...}`/`export {...}`), `Dynamic` when the file calls `getattr`/`setattr` with a non-literal name, `importlib.import_module`, `__import__`, `globals()[`, `require(<non-literal>)`, `import(<non-literal>)`, or indexes `module.exports[...]`.
9. `HighFrameworks` = `file.Frameworks`. `Finalize()`.
Union of Deps: `Source`/`Weak` OR, `Params`/`Calls` set union (cap 32 entries; overflow sets `Weak` instead, logged as a diagnostic), `San` merged with kind intersection, `Const` only if both.
Tests: one golden test per Frame-like shape in WP11a (assert the relevant `Func.Ret`, call `Args`, bindings, exports); sanitizer split (`os.system('ls ' + shlex.quote(a) + b)` gives `Params [b]` raw and `San{shell, [a]}`); blanking (`x = make(req.args['q'])` has no `Source`, one call with `Args[0].Source`); branch union; nested function free variable; `Dynamic` detection.
Acceptance: extraction of the 5 repos (driver test behind `ZS_XF_REPOS` env, skipped by default) completes with no panic and under 2 s per 1,000 files.

### WP5: two-pass pipeline, dependency digest, caches (wave 2, 5 d)

Files: `internal/scanner/sast/{sast.go,caching.go,sast_nocgo.go}`, new `internal/scanner/sast/xfile_pass.go`, `internal/cache/{cache.go,diskcache.go,meta.go}`, `internal/analyzer/analyzer.go` (only `Options.XFile` passthrough), tests.

- `cache.Entry.DepsDigest string`, `diskCacheRecord` likewise; `FormatVersion` 1 to 2. New `cache.Meta.SummarySchemaVersion int` (const `xfile.SchemaVersion = 1`, declared in `xfile/facts.go` by this WP); mismatch wipes `summaries/` only. New `SummaryCache` interface `Get(contentHash string) (*xfile.FileFacts, bool)` / `Put(contentHash string, f *xfile.FileFacts) error`, disk form `summaries/<hash[:2]>/<hash>.json`, keyed by content hash (facts depend on file bytes, schema version and engine revision, all covered by `Meta`); `NoopSummaryCache` for `--no-cache`. Any cache error means recompute.
- `Scan` when `CrossFile` is on: pass 1 workers fill `facts[i]` for input index i: read bytes, hash, detect language, `s.fw.Detect`, summary-cache hit or `loadOrBuildIR` + frameworks + `symboltable` + `taint.ExtractFacts` + `Put`; IR dropped. Paths are made relative to `rootPath` with forward slashes. Then `idx := xfile.NewIndex(root, nonNil(facts))`, `res := xfile.ResolveAll(idx)`, `views := xfile.Solve(idx, res)` (WP9). Pass 2 workers: `processFile(ctx, entry, views[rel])`.
- `processFile` gains `view xfile.FileView` (nil when off or language without facts): finding-cache hit now requires `e.SHA256 == contentHash && e.DepsDigest == digest` (`digest = ""` for nil view); IR from `loadOrBuildIR` (AST cache, re-parse under `--no-cache`); when the view reports `InheritedFrameworks`, append them (sorted, deduplicated) to `irFile.Frameworks` before analysis; when it reports `InheritedBases` for a class node key, append them to that node's `Attrs["bases"]` (WP12 fills these; WP5 wires the two calls); analyzer built with `analyzer.Options{..., XFile: view}`; `PutRecord` stores `DepsDigest`.
- Memory: pass 1 holds only facts; pass 2 holds one file's IR per worker, as today.
Tests: `TestCrossFileOffIdentical` (cgo): off mode produces the same findings as before WP5 on a fixture tree; `TestDepsDigestInvalidates`: two-file tree, warm cache, edit the callee's return expression, caller's findings recompute; edit a comment in the callee, caller stays cached; `TestNoCacheTwoPass`; `TestSummaryCacheRoundTrip`; `TestCacheFormatBumpWipes`.
Acceptance: `--cross-file=off` 5-repo totals identical to the pre-WP5 build; with `on`, warm second run of the 5-repo suite is at least 3x faster than cold.

### WP6: Python resolver (wave 2, 8 d)

Files: new `internal/xfile/python.go`, `python_test.go` (tests on hand-built `FileFacts`, plus one cgo test per WP11a Python case once WP4 exists at I2).

- Module table: each `.py` path maps to dotted names relative to the root and, for paths under `src/`, relative to `src/`; `pkg/__init__.py` is module `pkg`. Absolute import `a.b`: candidates = root-relative, `src/`-relative, and importer-directory-relative (script style). Exactly one distinct file resolves; zero means external (`External` for calls through it); more than one means unresolved. Relative imports resolve against the importer's package; beyond the root is unresolved.
- Name lookup in module M (depth 5, cycle set): module-level function, class, module binding, or imported name (re-export chain). Star import binds M's `AllNames` if `HasAll`, else every public (no leading `_`) function, class and module binding.
- Call resolution in function F of file A:
  - `n(...)`: same-module function or class, or import binding. Class: constructor `__init__` with shift 1 and `NewOf`.
  - `X.m(...)`: X a module binding (import) gives member m; X a class gives method m (static: shift 0; classmethod: shift 1; plain method through the class: shift 0).
  - `self.m(...)`/`cls.m(...)` inside class C: m in C, else in the ancestor chain; with several bases, only when exactly one ancestor defines m. Shift 1.
  - `self.f.m(...)`: field type of f from `ThisFields` in C or ancestors: `self.f = <param p>` uses `ParamTypes[p]`; `self.f = Cls(...)` uses Cls; `self.f = g(...)` uses `RetType` of the resolved g. Then method m.
  - `v.m(...)`: v typed by a local binding, annotation (`ParamTypes`, `lhs_type`), `Depends(fn)` default (`ParamDefaults`) with the annotation preferred and `RetType` of fn as fallback, or a module binding. Then method m. Shift 1.
  - `super().m(...)`: nearest ancestor defining m.
  - Type expression to class: plain name through module scope, or dotted `mod.Cls`.
  - Receiver types infer in up to 3 rounds (factory `RetType` may depend on another resolution).
- Decorators: preserving set `staticmethod`, `classmethod`, `property`, `functools.lru_cache`, `lru_cache`, `functools.cache`, `cache`, `functools.wraps`, `abc.abstractmethod`, `abstractmethod`, `typing.overload`, `override`, and any decorator `fwdetect` treats as a route or entry registration. Any other decorator: calls to the function stay unresolved (not external).
- Arity: positional arguments must not exceed parameters minus shift unless variadic; every keyword name must be a parameter; otherwise unresolved.
- External: receiver root bound to an import that resolves outside the project, or a builtin name (`str int float bool len print open dict list set tuple range enumerate zip map filter sorted isinstance super type repr format`).
- Ancestors: bases resolved to project classes, nearest first; unresolved base names go to `ExternalBases`.
Flips (with WP3, WP4, WP9, WP10): Frame `py_helper_module`, `py_class_dao`, `py_injected_service`, `py_aliased_module_call`, `py_parameterized_helper`, `py_helper_returns_dict`, `py_factory_instance`, `py_fastapi_depends`; keeps and cleans the safe side of `py_three_hops`, `py_source_in_helper`, `py_sanitizer_in_helper`, `py_decorated_helper`, `py_star_import`; vulpy `libuser.py` 12, 25, 53. All WP11a Python cases.

### WP7: JavaScript/TypeScript resolver (wave 2, 12 d; largest, stronger model recommended)

Files: new `internal/xfile/jsts.go`, `jsts_module.go`, `tsconfig.go`, tests.

- Module table over `.js .jsx .mjs .cjs .ts .tsx` (not `.d.ts`). Relative specifier: exact file if it has an extension, else probe `.ts .tsx .js .mjs .cjs`, then `/index` with the same order. Bare specifier: nearest `tsconfig.json`/`jsconfig.json` at or above the importer inside the root (strip `//` and `/* */` comments, trailing commas) with `compilerOptions.baseUrl` and `paths` (patterns with at most one `*`, first matching target that exists); then local workspace packages (a `package.json` under the root whose `name` equals the specifier) via its `main` only; otherwise external. The JSON files are read once in pass 1 by WP5's driver: WP7 adds `xfile.ConfigFiles map[string][]byte` to `ProjectIndex` (populated by WP5 from `tsconfig.json`, `jsconfig.json`, `package.json` under the root; coordinate the field name in the WP5 and WP7 reports).
- Module object: `Export{Name: "="}` makes module.exports equal to the local; named exports and `exports.a`; ES default; CJS module imported by ES default gets module.exports (interop). Barrels: `export * from` and `export {a} from` followed to depth 8 with a visited set; a cycle ends that branch unresolved.
- Bindings: ES default, named, namespace; `require` whole module, destructured, member.
- Classes: ES classes with `extends` chain; static methods; constructor functions (`CtorFunc`) with `this.m = function/arrow` methods and module-level `X.prototype.m = function`; interfaces (TS) resolve to a class only when exactly one project class `implements` them.
- Receiver types: `new X(...)` (`NewOf`), factory `RetType`, TS annotations, TS constructor parameter properties and property declarations (`field_types`), `this.x = new X()`/`this.x = param` (typed) in any method, module-level bindings (`const repo = createRepo()`). NestJS injection is type-based: a parameter property typed `UserService` resolves to that class with no instantiation needed.
- Calls: bare `f()`; `ns.f()` and `obj.f()` where obj is a module object or object literal export; `Cls.s()` static; `inst.m()` via type; `this.m()` and `super.m()` up the chain; `this.f.m()` via field type; `x().m()` via `RecvCall` result type.
- External: receiver root bound to an import resolving outside the project, or a global (`console JSON Math Object Array Promise Date Number String Boolean Symbol RegExp Error Map Set document window process Buffer require module exports`).
- Dynamic: `require`/`import` with a non-literal, computed member export, `obj[expr](...)`: file `Dynamic` (from WP4) or call unresolved.
Flips: `js_helper_module`, `js_constructor_dao`, `js_router_service_object`, `js_default_class_static`, `js_factory_instance`, `js_sanitizer_module`, `ts_nest_three_layers`; keeps and cleans `ts_class_service`, `ts_path_alias_import`, `js_anonymous_module_function`; vulnerable-node `db.js` 14, 26, 101 become `cross-file-flow` if their route calls resolve (stay `matched` otherwise; never lost). All WP11a JS/TS cases.

### WP8: Java resolver (wave 2, 9 d)

Files: new `internal/xfile/java.go`, tests.

- Index: `package_name`; classes, interfaces and enums by FQN (`pkg.Outer.Inner` for nested); per file single-type, on-demand and static imports.
- Simple type name resolution, in order: nested or same-file type; single-type import; same package; on-demand imports (project packages only; a name found in two on-demand packages is unresolved); `java.lang` and everything else external.
- Typed names: fields (`field_types`, an initialiser's concrete class preferred over the declared interface), parameters (`param_types`), locals (`lhs_type`, or `var x = new X()`).
- Calls: unqualified `m(...)` in the current class, then up the `extends` chain, then static imports; `this.m`, `super.m`; `x.m()` through x's type and its ancestors; `Type.m()` static; declared interface types resolve to the single project class implementing them (directly or through `extends`); abstract or concrete class types resolve up, never down.
- Overloads: candidates by name and arity (varargs: arguments at least parameters minus 1). One candidate: resolve. Several with the same arity: pick by argument static type when trivially known (string literal or string concatenation means `String`; integer literal or `Integer.parseInt(...)`/`Integer.valueOf(...)` means `int`/`Integer`); otherwise return all as a join.
- Spring: constructor and `@Autowired` field injection are type-based, covered by field and parameter types; no bean graph.
- External: types and receivers not resolving to project classes.
Flips: `java_static_util`, `java_spring_three_layers`, `java_interface_impl`, `java_source_in_helper`, `java_sanitizer_in_helper`, `java_wildcard_import`, `java_three_hops`; keeps and cleans `java_dao_servlet`, `java_inherited_sink`, `java_overloads`. All WP11a Java cases.

### WP9: fixpoint, openness, views (wave 2, 6 d)

Files: new `internal/xfile/{solve.go,summary.go,open.go,viewimpl.go}`, tests on hand-built facts.

`func Solve(x *ProjectIndex, r *Resolution) map[string]FileView` (keyed by relative path; files with no facts absent). Diagnostics returned through `func (x *ProjectIndex) Diagnostics() []string`, surfaced by WP5 as `info` diagnostics.

1. **Return summaries, bottom-up.** `sum[F]` starts as `Bottom` (no summary). Round loop (max 8) over functions in (file, func) order: `sum[F] = compose(F.Ret)`, where `compose(dep)` maps `Params` to themselves, `Source`/`Weak`/`Const` through, and each call c in `Calls` to: resolved targets T (with shift s): join over T of `sum[T]` with each `sum[T].Params` p replaced by `compose(c.Args[p-s])` (keyword arguments by name, missing argument means `Weak`), `San` parts intersecting kinds; a target with no summary yet contributes nothing this round; unresolved: join of `compose` over all its `Args`/`KwArgs` (today's propagation through unknown calls). `XFile` set when T is in another file or `sum[T].XFile`. Stop when no summary changes. Cap hit: every function whose summary changed in the last round is marked `capped`; calls to it count as unresolved and it is open. One `info` diagnostic names the count.
2. **Openness** per 2.3, using `r.Targets`, `r.External`, `ValueRefs`, `Dynamic`, `capped`.
3. **Incoming facts, top-down.** `in[F][i]` starts at `Bottom`. Round loop (max 8) over call sites in (file, call) order: evaluate each argument `Fact` in the caller's environment (`param p` = `eff(caller, p)`, where `eff = join(in[caller][p], open ? OpenDefault : Bottom, Entry[p] as a Fact)`; `Source` = `Strong`; `Weak` = `Weak`; `Const` = `Clean`; calls via `sum[T].Apply(args)` or the unresolved join; sanitised part to `Res`/`Except`). Module-level call sites have no parameters. For each target T: `in[T][i+shift] = join(...)`; `XFile` when caller and callee files differ. Stop when no fact changes. Cap hit: functions changed in the last round become open.
4. **Views.** `ParamSeeds(fnKey)` = `eff(F, i)` per parameter, with `Bottom` mapped to `Clean` for closed functions and `self`/`cls` always `OpenDefault`. `Callee(callKey)`: for a call with exactly one target (or an overload join, summaries joined), `(sum[T], shift, true)`; unresolved or capped: `ok=false`. `DepsDigest()` = sha256 over canonical JSON of: this file's `ParamSeeds` for all functions (sorted by key), and for every resolved call in the file its `(callKey, summary, shift)`, and `InheritedBases`/`InheritedFrameworks`. Editing a comment in another file changes none of these, so it does not invalidate this file.
Tests: chain of three files; diamond; recursion (`f` calls `g` calls `f`) converges; a synthetic 10-function cycle whose summary keeps growing hits the cap and falls back with one diagnostic; sanitizer composition (identity of sanitiser output stays residual; wrong kind stays raw for that kind); openness each of (a) to (e); determinism (shuffle input order, same views and digests).

### WP10: taint and engine consume the view; evidence `cross-file-flow` (wave 2, 6 d; stronger model; review required)

Files: `internal/analyzer/taint/{taint.go,summary.go}`, new `internal/analyzer/taint/xfile_hooks.go`; `internal/analyzer/analyzer.go` (copy new result fields); `internal/engine/{engine.go,context.go}`; `internal/findings/builder.go`; tests with fake views (no resolver needed).

- `taint.Options.XFile xfile.FileView`. New `Result.XFile map[string]bool` (tainted variables whose taint came through a view fact), copied to `AnalysisResult.XFileVars`; `AnalysisResult.XFile` holds the view for the engine.
- **Seeding** (taint.go 190-237): when `o.XFile != nil`, replace the two branches with the per-name join of 2.4. Functions with `ok=false` use today's rule for their branch. Strong seeded names get `XFile[p] = fact.XFile`.
- **Calls in assignments** (`assignmentVerdict`, non-legacy): before the source check, strip xfile sanitizer helpers: an outermost call in the RHS whose `Callee(key)` summary has no raw part (`!Src && !Weak && len(Params)==0`) and either `Const` or a `San` part is blanked like a catalogue sanitizer, contributing its kinds (`Const` = all kinds). After the Phase 1 constant step, a resolved call with `Const` gives `false`. In `callTaintedViaSummary`, attribute callees are no longer skipped when the view resolves the call: compute argument facts from the current maps (`argFact(node)`: inline source = `Strong`; tainted identifier = `Strong` or `Weak` per `weak`; residual = `Res`; otherwise `Clean`), `Apply`, and return tainted when `Level >= Weak`, with weakness and `XFile` from the fact. Weakness and `XFile` propagate through `ref` like `weak` does today (`XFile[name] = XFile[rf]`).
- **Engine `isTainted`** (engine.go 490-530): (1) `underCatalogSanitizer` also accepts an enclosing call between `a` and the sink that the view resolves with a summary in which the argument position containing `a` reaches the return only through `San` covering the rule's kind, or not at all (`Const`, or position not in `Params`). (2) A call node `a` that the view resolves is tainted when `Apply` over its arguments gives `Level >= Weak` (with `RequireRealSource` requiring `Strong`); this is what makes `new File("/srv/" + Params.path(req))` fire. (3) The `argument_not_constant` filter (`context.go:130`) treats an argument that is a resolved call with a `Const` summary as constant. Set `MatchResult.CrossFile = true` when the deciding identifier is in `XFileVars` or the deciding node was a resolved call with an `XFile` fact.
- **Evidence** (`builder.go:88-93`): a finding that would be `data-flow` and has `CrossFile` becomes `cross-file-flow`; `Metadata["xfile_from"] = "<file>:<line>"` of the first cross-file contribution when known. Weak cross-file taint stays `matched`. Fingerprint inputs unchanged.
- Legacy mode or nil view: every new branch is skipped; add `TestNilViewIsByteIdentical` comparing Result and match output on the engine integration fixtures with and without a nil view.
Tests (fake views): seeding join table (strong+clean, weak+clean, open+clean, residual); sanitizer helper inline and in assignment; constant helper with `open()`; resolved attribute call `x = svc.get()`; source-returning inline call with `require_real_source`; evidence labels (`matched`, `data-flow`, `cross-file-flow`); the `TestReportLayoutContract` trio still passes.

### WP11b: twin harness `mechanism: xfile` (wave 2, 1 d)

Files: `internal/twin/{twin.go,twin_test.go,eval_test.go}`.
`type ScanOptions struct{ Disabled []string; Precision, CrossFile string }`; `type ScanFunc func(dir string, o ScanOptions) ([]core.Finding, error)`. All cases scan with `CrossFile: "on"` (Phase 1 cases must keep passing that way). `mechanism: xfile` is proven when `vulnerable/` rescanned with `CrossFile: "off"` misses at least one marker, or `safe/` rescanned with `CrossFile: "off"` has at least one wanted-CWE finding. The `TWIN SUMMARY` line gains `xfile=<n>`. Phase 1 gaps `py-summary-pass-through-helper` and `py-summary-same-name-defs` may flip to passing; if the harness reports "known gap fixed", promote them in this WP.
Tests: eval tests for both xfile proof routes and the failure message.

### WP12: framework entry points through cross-file base classes (wave 3, 3 d)

Files: `internal/xfile/viewimpl.go` (fill `InheritedBases`, `InheritedFrameworks`), tests; twin cases `benchmark/twins/python/xf-django-cbv-base`, `xf-flask-methodview-base`, `benchmark/twins/java/xf-spring-base-controller` (if the spring profile keys on bases; otherwise skip and record why).
- `InheritedBases(classKey)`: `r.ExternalBases` of the class's ancestor chain, in order, deduplicated; WP5 appends them to the class node's `bases`, so `fwdetect` `classMatches` sees `View`, `MethodView`, `APIView` written in another file.
- `InheritedFrameworks()`: the union of `HighFrameworks` of the files defining project ancestors of any class in this file, filtered to frameworks whose profile has a `class_bases` entry matching one of the inherited base names. Sorted.
Acceptance: the new twins pass; pygoat and the other 4 repos show no change in framework tallies except files whose classes inherit from a project base (list them in the report).

### WP13: Frame closure (wave 3, serial, one builder, 5 d budget)

After I2, run the Frame suite. For each case still missed or still a safe false alarm: write the smallest synthetic twin reproducing it in `benchmark/twins/**/xf-*` first, then fix the resolver, extraction or hook. Each fix is its own patch. Stop at 28 hits with at most 1 false alarm or at the budget, whichever is first, and report the remainder with causes. Never edit a Frame case.

### WP14: final integration (wave 3, 2 d)

`MatchSemanticsRevision = 14`, history line "Phase 2 cross-file (opt-in --cross-file=on): two-pass summaries, Python/JS/TS/Java resolvers, incoming-parameter seeding, cross-file sanitizer/constant/source summaries, cross-file-flow evidence; proof-gated sink rules ZS-PY-186, ZS-JS-191/192, ZS-TS-192, ZS-JAVA-056..060; ZS-PY-005 taint gate; deterministic finding order". README rule count; `docs/` page for the flag; release notes with the section 8 numbers. Run every gate in section 4 with the final binary.

## 4. Waves, merge order, checks

| Wave | Packages (parallel unless noted) | Integration merge order |
|---|---|---|
| 1 | WP0, WP1, WP2a, WP2b, WP2c, WP3, WP11a (3 builders) | I1: WP0, WP1, WP2a, WP2b, WP2c, WP3, WP11a |
| 2 | WP4, WP5, WP6, WP7, WP8, WP9, WP10, WP11b | I2: WP9, WP4, WP10, WP6, WP7, WP8, WP5, WP11b; then move `_pending_xfile/*` into place |
| 3 | WP12 and WP13 (WP13 serial after WP12 merges), then WP14 | I3: WP12, WP13 patches in order, WP14 |

Dependency graph: WP1 -> {WP4, WP5, WP6, WP7, WP8, WP9, WP10}; WP2a/b/c -> WP4; WP0 -> {WP5, WP11b}; WP3 -> Frame gates only (independent code); {WP4..WP11b} -> WP12 -> WP13 -> WP14. Wave-2 builders code against the WP1 contract with hand-built facts and fake views; nothing in wave 2 waits on another wave-2 package. A contract change found in wave 2 is raised to the integrator, applied once to WP1's files, and re-broadcast; builders never fork the contract locally.

Checks after every merge step (I1, I2, I3), with exact commands from the scanner root:
1. `CGO_ENABLED=1 go build ./... ; go vet ./...` clean.
2. `CGO_ENABLED=1 go test ./cmd/... ./internal/...`: only the two allowed failures; coverage-missing count at most 29.
3. `CGO_ENABLED=1 go run ./cmd/zerostrike-bench --min-recall 0.98 --max-fp 0`: FP 0, FN 0, TP at least 681 plus new corpus cases.
4. `CGO_ENABLED=1 go test ./internal/twin/ -v -run TestTwins`: record `TWIN SUMMARY`.
5. `CGO_ENABLED=1 go test ./internal/pipeline/ -run TestScanDeterministic -count=10`.
6. Build `go build -o C:\Users\MohamedAshmar\playground\zero-strike-bench\phase2\zs-<step>.exe ./cmd/zerostrike` and run section 8 steps 1-4 (Frame, real-app key, 5-repo suite on and off, determinism script).
Gates by step: I1 (cross-file not yet functional): 5-repo totals with `off` = Phase 1 totals plus WP3 additions minus constant ZS-PY-005 removals, each itemised; Frame unchanged except additions on vulnerable sides from WP3 rules firing on same-file sources (none expected in the 33). I2: Frame at least 24 hits, at most 2 false alarms; vulpy 3/3; determinism and time gates pass. I3: all targets in the table at the top.

## 5. Frame cases: what each language realistically delivers

| Language | Today hit (kept, safe side cleaned) | Missing now | Realistic flips | At risk, and why |
|---|---|---|---|---|
| Python | 5 | 8 | 7 | `py_fastapi_depends`: needs the FastAPI profile to see `request.query_params` with `request: Request` and the `Depends` annotation path; a miss leaves the sink weak and silent under ZS-PY-186. |
| JS/TS | 3 | 7 | 5 to 6 | `js_constructor_dao` (methods defined as `this.byId = (...) => {}` inside a constructor function reached through `new` in another constructor), `ts_nest_three_layers` (three typed hops plus ZS-TS-192 on `this.db`). |
| Java | 3 | 7 | 6 to 7 | `java_sanitizer_in_helper` depends on the chained-writer rule and the escaper being matched with its package prefix. |
| Total | 11 | 22 | 18 to 20 | Expected 29 to 31 hits; floor 26 if every at-risk case misses. |

Safe-side false alarms: expected 0. The two most fragile are `py_source_in_helper` (needs the `argument_not_constant` hook) and `java_overloads` (needs `Integer.parseInt` to clean the argument at the call site and the same-arity join to carry a clean fact into both overloads).
Without D1 (no proof-gated sink rules) the ceiling is 12 hits (11 kept plus `java_source_in_helper`), with the safe-side false alarms removed; vulpy stays 0/3.

## 6. Risks and guards

- **Memory on large repos.** Pass 1 keeps only `FileFacts` (calls and deps, no IR); dependency sets are capped at 32 entries (overflow degrades to `Weak`, never drops taint). Pass 2 holds one IR per worker as today. With `--no-cache` every file is parsed twice; that is the main time cost and is inside the 3x guard. Guard: WP5's driver logs peak facts size; the I2 run records process peak memory on WebGoat (largest) and fails the gate above 2x Phase 1.
- **Determinism.** Facts sorted by path; resolvers iterate sorted; fixpoint worklists in (file, index) order; views and digests from canonical JSON; findings stable-sorted before dedup. `TestScanDeterministic -count=10` and the section 8 byte comparison are hard gates.
- **Cache staleness.** A finding-cache hit needs the content hash and `DepsDigest`; the digest covers exactly what pass 2 reads from the view. `FormatVersion` and `SchemaVersion` bumps wipe old entries once; the cross-file mode is folded into `ruleSetHash`; revision 14 forces a full re-match. Any cache error recomputes.
- **Summary explosion and cycles.** Summaries are in terms of the function's own parameters, so their size is bounded by arity; dependency sets are capped; both fixpoints are monotone over finite lattices and capped at 8 rounds, after which the still-changing functions fall back to today's behaviour with one diagnostic.
- **True-positive loss.** The only way Phase 2 removes a finding is a closed function whose resolved callers all pass clean values. Wrong resolution is the danger; resolvers resolve only on exactly one provable target, any unresolved same-name call reopens the function, unknown decorators and dynamic files reopen, and strong taint always wins. Every removal in the 5 repos is reviewed (section 8).
- **New noise from WP3 rules.** Proof-gated rules fire only on real or proven taint; their additions are listed and Haiku-judged per repo before release.
- **Name-keyed taint map.** Two functions in one file sharing a parameter name join their seeds; a strong seed can make a sibling's sink fire as `data-flow`. Documented by a twin with a Phase 3 ticket; true per-function taint scopes are out of scope.

## 7. Deliberately out of scope

Per-function (scope-qualified) taint maps; container element tracking beyond "a returned dict holding a source taints the dict"; aiohttp sources (dvpwa); cross-file for Go, PHP, C#, HTML; `--changed-from` (Phase 3); a bean graph for Spring; JS prototype mutation beyond `X.prototype.m = function`; higher-order flows through callbacks (callbacks make the function open, today's behaviour); call-site-sensitive incoming facts (incoming facts are joined over all callers, return summaries are applied per call site); making `--cross-file=on` the default (parent plan decision 3); the blind holdout and metamorphic harness (Phase 0 items still open); portal changes.

## 8. Haiku test protocol (after I3)

Binaries: baseline `C:\Users\MohamedAshmar\playground\zero-strike-bench\baseline-2026-12-09\zerostrike-baseline.exe`, Phase 1 `...\phase1\zs-phase1-final.exe`, Phase 2 `...\phase2\zs-phase2-final.exe`. Outputs under `C:\Users\MohamedAshmar\playground\zero-strike-bench\phase2\`. Before step 1 the integrator adds `ZS_EXTRA_ARGS` (space-separated, appended to the scan command) to `bench/suite.py`, `bench/score.py` and `bench/score_real.py`.

1. **5-repo suite.** `ZS_BIN=<phase2> ZS_EXTRA_ARGS="--cross-file=on" python bench\suite.py phase2\on` and again with `--cross-file=off` into `phase2\off`. Record totals and seconds against `phase1\raw\suite_summary.json` and `baseline-2026-12-09\suite_summary.json`. Time gate: `on` seconds per repo at most 3x Phase 1.
2. **Diff.** A script (`phase2\diff.py`) keys findings by (relative file, start line, rule ID) and writes, per repo and per mode, `added_vs_p1.json`, `removed_vs_p1.json` and `label_changed.json` (evidence label changes, e.g. `matched` to `cross-file-flow`). It flags any protected finding (section 1) that is removed: one is a blocking defect, reported before any sampling.
3. **Haiku judgement.** For each repo and mode, Haiku sub-agents (one per repo, run in parallel) read the code at each finding (sink file plus, for cross-file findings, the file named in `Metadata.xfile_from`) and answer TP, FP or unsure with one line of reasoning, without being told whether the finding was added or removed. Sample: all added and all removed findings when a list has 30 or fewer, else 30 drawn with a fixed seed (`random.Random(20261209)`), always including every finding from WP3's ten rule IDs. Also judge 15 kept findings per repo whose label became `cross-file-flow`. Outputs `phase2\haiku\verdict_<repo>_<mode>.json`. Pass criteria: removed findings at least 90% FP among decided ones and zero protected losses; added findings at least 80% TP among decided ones; any added FP is listed with its rule and cause for a WP13-style fix or a release-note entry; unsure items listed for a human.
4. **Frame suite.** `ZS_BIN=<phase2> ZS_EXTRA_ARGS="--cross-file=on" python bench\score.py ts` (and with `off`, to show the switch). Gate: at least 28 hits, at most 1 safe-side false alarm with `on`. Record per-case hit, false alarm, and the rule and evidence label of the hit.
5. **Real-app key.** `score_real.py` with `on`: vulpy `libuser.py` 12, 25, 53 hit; total key at least 6/10 (3 previous plus vulpy 3).
6. **Twin harness.** `CGO_ENABLED=1 go test ./internal/twin/ -v -run TestTwins`; record the `TWIN SUMMARY` line (pairs, markers, hits, safe false alarms, xfile count, gaps). Gate: all non-gap cases pass.
7. **Determinism.** For each of the 5 repos: scan with `--workers 1` and `--workers 0`, `--cross-file=on --no-cache`; normalise (drop `ID`, `ScanID`, `StartedAt`, `Duration`), compare bytes. Gate: identical for all five.
8. **Corpus.** `zerostrike-bench` FP 0, FN 0.
Report: `docs/PHASE2_RESULTS_<date>.md` in the portal repo in the Phase 1 results format (measured table, Haiku table, known remaining false positives, not improved, open items).

## 9. Decisions needed from the owner

- **D1. Proof-gated sink rules (WP3).** Release ZS-PY-186, ZS-JS-191, ZS-JS-192, ZS-TS-192, ZS-JAVA-056 to 060 as new rule IDs carrying `require_real_source`. Three of them revisit retired predecessors (ZS-PY-004, ZS-JS-012, ZS-JAVA-010/011/012) in a narrower form that cannot fire on the weak parameter seeding behind those retirements. Recommend yes: without them Phase 2 reaches about 12/33 and 0/3 on vulpy, whatever the resolvers do. Ship behind the Haiku review in section 8; if you decline, WP3 ships them with `lifecycle: retired` and the targets in this plan change to "12/33, 0 false alarms".
- **D2. Taint gate on ZS-PY-005 (`os.system`).** Removes findings on constant commands; needed for the safe twins of three Frame cases. Recommend yes.
- **D3. Base for the worktrees.** Recommend committing Phase 1 to `feat/precision-phase1` before wave 1 (one commit, no push); otherwise every builder applies the snapshot patch (section 1), which works but is slower and more fragile.
- **D4. Default of `--cross-file`.** Recommend `off` for this release, as the parent plan says, with all targets measured `on`; switch the default after the blind holdout meets 70% hits with 10% or fewer safe-side false alarms.

Totals: about 81 engineer-days across 17 packages; wave 1 is 7 builders (about 4 calendar days), wave 2 is 8 builders (about 12 calendar days, gated by WP7), wave 3 about 10 days.
