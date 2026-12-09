# What to take from Frame to make the **think**Shield scan engine precise

Date: 9 December 2026. Internal. Follows `COMPETITOR_FRAME_VS_THINKSHIELD.md`. Source: three read-only sweeps of the Frame 1.4.0 repository (taint engine, non-taint features, benchmark method). Nothing here was run beyond the earlier benchmark; code claims are from reading.

## The finding that shapes everything

Frame's precision does not come from its solver. Reading its pipeline, the Z3 check on taint findings is a narrow dead-path filter (it removes a finding only when the branch conditions on the path contradict each other), and the `solver-verified` label is applied to every taint finding that has a source and a sink, whether or not the solver did any work on it. Do not copy the label and do not buy the solver. The precision comes from five ordinary mechanisms, all of which a Go scanner can build:

1. Sources are entry points only, and a call matches a sink only when its receiver's type is known. A guessed receiver gets propagation rules, never a source, sink or sanitizer.
2. Sanitizers are specific to a sink kind. `shlex.quote` neutralises shell injection and nothing else; `int()` neutralises nearly everything; `os.path.basename` neutralises filesystem sinks. A value stays tainted for every kind it has not been sanitized for.
3. Branch guards are understood on the branch they protect: safe-charset regexes, membership in a constant collection, host allow-lists, `startsWith('/') && !startsWith('//')`, constant equality, early-return guards.
4. Cross-file function summaries record what a callee does with taint: which parameters reach its return value, which sink kinds each path sanitizes, whether the callee reads attacker data itself. Summaries join conservatively, so a sanitizer survives only if every path applies it.
5. Parameterised queries are handled by sink argument position: only the query text is a sink, bound parameters are not.

This matches what we measured: the twin cases we failed were sanitizer-in-helper, source-in-helper, aliased imports and factories, which are mechanisms 2, 4 and the resolver, not proof.

## What to copy, ranked by precision gained per unit of effort

**Tier 1, do first (weeks, no new architecture).**

1. The twin-case test method. Every rule ships a vulnerable app and a safe twin that differs only in the fix; the line carries an inline `expect: CWE-n` marker; the test fails on a missed marker, on any extra finding of that CWE in the vulnerable app, and on any finding in the twin. Frame also requires that a framework rule earns its place by failing without it. This replaces our self-graded 100% baseline and is the instrument for everything below. Frame's rule that a new source, sink or sanitizer must be paired with the nearest safe idiom is the cheapest false-positive control in the repository.
2. Strict known-gap tests. A known miss is pinned as an expected failure; the day it is fixed the test passes unexpectedly and fails the build until someone promotes it. This stops the gap list from rotting.
3. Metamorphic tests. Rewrite each seed flow without changing meaning (alias, chained assignment, augmented assignment, extra local) and assert the finding survives, and that the same rewrite of a constant stays clean. This caught a whole class of silent misses in Frame.
4. Sink-kind-specific sanitizer sets and sink argument positions in our rule schema, with `int`/`float`/`bool` coercion, `basename`, escapers and safe loaders as data. Fixes the safe-twin false alarms that cost us 12 of 12.
5. A guard catalogue applied on branch edges (the five forms above), plus the "constant table lookup takes no taint from the key" rule.
6. Constant-returning callees yield clean results. Frame's single biggest early false-positive cut (429 to 216 on BenchmarkJava) was this.
7. Evidence labels we actually earn: `matched` (pattern only), `data-flow` (source reaches sink inside the file), `cross-file-flow` (through a summary). A CI gate that fails only on flow-backed findings. Never label something verified that no check verified.
8. Test-code detection from program content (test-framework import, `@Test`, `describe/it`), not file names; tag and demote, never silently drop. Skip vendored and minified code for name-based secret heuristics.
9. Hardening versus vulnerability separation: only explicit off-switches are reported, a missing option never is, and they stay out of precision numbers. We have a tier flag already; make it the reporting rule.
10. Fix ZS-JAVA-052 under this regime: a regression pair first, then the fix.

**Tier 2, the real gap (a quarter).**

11. Two-phase cross-file scan: build per-function summaries for the whole repository, then match rules using them. Start with Python and JavaScript/TypeScript, then Java. Resolution must be conservative and "never guess": an import-resolved function, a method whose receiver type is evident in the file, a single-implementation interface, aliased and star imports, tsconfig paths, barrel re-exports. Anything ambiguous stays unresolved and falls back to default propagation. This is the largest piece of work and the source of most of the 33-case gap.
12. Framework knowledge as data: entry-point definitions per framework (decorators, annotations, base classes), request types, identity and auth-gate proxies, activated by import, dependency or annotation detection. Cross-file class-base resolution matters because a missed base class silently hides every handler.
13. NoSQL and MongoDB operator-injection sinks, keyed by operator position (a `$where` key is code injection, not NoSQL injection).
14. Secrets precision: provider-format table with published example values on an ignore list, placeholder and not-a-secret shapes, name-descriptor words (`_PATH`, `_FILE`) meaning "locates a secret", provider-format matches keep severity in tests while name-only matches drop. Add git-history scanning and optional live verification against fixed provider hosts.
15. Stable two-level fingerprints, baselines, `diff` and `verify` so a pull request shows what it introduced and a fix can be confirmed. We have content fingerprints; add the loose key and the commands.

**Tier 3, later or buy.**

16. Dependency reachability at `imported` and `called` levels, using a vulnerable-function dataset. Frame's advisory dataset (mined from fix commits) is the valuable asset; it is published under CC-BY-4.0 and could be used with attribution, subject to checking upstream OSV and CVE terms and the dataset card. Positive evidence only: an unused package stays "installed", never "unreachable".
17. IaC policy checks (Kubernetes Pod Security Standards, Dockerfile, Terraform, CloudFormation) with three-valued results (violated, satisfied, undecided). A three-valued evaluator is cheap; HCL evaluation and network-reachability proof are not.
18. LLM triage that can only remove findings, at confidence 0.75 or higher, failing safe, with LLM findings kept in a separate tier. Optional and costly; consistent with the portal's existing AI features.
19. MCP tool-metadata checks (hidden Unicode, bidi, zero-width characters in tool descriptions) and AI-app sinks. Cheap and differentiating.

**Do not copy.** The separation-logic solver and Z3 dependency, the unconditional `solver-verified` label, C/C++ memory proofs and exploit confirmation, and the engine-tool-driven business-logic hunt. They are expensive and not where our precision gap is.

## Where Frame is weak, so we do not over-credit it

Its symbolic core on the Endor corpus has precision about 0.59 and recall about 0.55; the headline 0.85 needs its LLM triage layer. A Haiku-judged sample of its output (mixed symbolic and LLM tiers, model-labelled, indicative only) shows ReDoS, hardcoded credentials and prototype pollution as the noisiest classes by false-positive count. Its 98% precision is on four deliberately vulnerable apps, labelled by its author. Its blind scores before fixes were 7 of 14 and 1 of 10; the 14/14 and 10/10 are regression checks. Its holdout is not gated in CI. JavaScript parameters are not sources by default, so library-style code is missed. It does not support PHP, Go, Kotlin or Swift symbolically, and some scans took minutes to hours before optimisation. For us: copy the method (blind first, record the first run, then fix the engine and not the case), and expect our own first blind score to be poor.

## Licence

Frame's code is Apache 2.0; its packs are Apache 2.0 and its datasets CC-BY-4.0. Porting ideas and re-implementing in Go creates no obligation. Copying code or pack text verbatim needs Apache attribution and a NOTICE entry; reusing the advisory dataset needs CC-BY credit and a check of upstream OSV and CVE terms. This is a flag for review, not a legal conclusion.

## Decision requested

Approve the plan scope: Tier 1 in full, Tier 2 items 11 to 15, Tier 3 deferred. Success is measured by twin-case false alarms falling to zero and cross-file hits rising from 12 of 33 toward 33 of 33, on a holdout we keep blind.
