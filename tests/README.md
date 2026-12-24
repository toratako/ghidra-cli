# Tests

## Run

```bash
cargo xtask test --no-fail-fast
cargo test -p xtask
cargo xtask gen-tree --check
cargo fmt --all -- --check
cargo xtask fmt-java --check
cargo clippy --workspace -- -D warnings
python -m unittest discover -s .github/actions/install-ghidra -v
python -m unittest discover -s .github/scripts -v
```

Ghidra-dependent tests must fail if Ghidra is unavailable. `require_ghidra!()`
checks `ghidra-cli doctor` once per test executable and retains failures with their
diagnostics; never turn a failed prerequisite into a skip. The parent test
process must keep its Ghidra/JDK configuration fixed. Tests of doctor itself or
changed child environments invoke doctor directly.
Set `GHIDRA_INSTALL_DIR` to the installation or `GHIDRA_JAR` to an official
standalone JAR, and provide a suitable full JDK;
see [runtime installation](../docs/runtime.md#installation).

`cargo xtask test` shares a fresh temporary fixture across suites for one
invocation; plain `cargo test` limits reuse to each test executable. Use the runner
when selecting several Ghidra suites:

```bash
cargo xtask test --test comment_tests --test type_tests
```

At the workspace root, the root package's tests run unless packages are selected
explicitly. `cargo test -p xtask` checks the developer tasks without Ghidra; see
[task commands and implementation](../xtask/README.md).

For a targeted run:

```bash
cargo test --lib --bin ghidra-cli
cargo test --test daemon_tests
# These suites do not require Ghidra or a JDK installation:
cargo test --test e2e --test output_format_integration --test routing_tests --test harness_tests
```

Doctor success belongs to `command_tests` in CI's `readonly-integration` job;
missing-installation failures and project-file preservation belong to
`output_format_integration`. Successful project deletion requires Ghidra's lock
API and belongs to `project_tests`.

CI unit coverage runs both `--lib` and `--bin ghidra-cli`, the `xtask`
tests, and the generated command tree check on Linux, Windows, and macOS 26 ARM64.
See [the test workflow](../.github/workflows/test.yml) for suite groupings.

The [lint workflow](../.github/workflows/lint.yml) checks Java formatting on Linux,
Windows, and macOS 26 ARM64 with a full JDK 21 and no Ghidra installation.
See [developer tasks](../xtask/README.md) for formatter prerequisites and commands.

CI builds, tests, lint, and publishing use `--locked` so Cargo cannot silently
resolve a different dependency set. For `xtask test`, CI locks both Cargo
processes with `cargo run --locked --quiet --package xtask -- test --locked ...`;
the local `cargo xtask` alias remains unchanged.

[Dependabot](../.github/dependabot.yml) proposes Cargo updates weekly.
[Dependency audits](../.github/workflows/audit.yml) run on every PR, dependency
and audit/release-workflow pushes to `main`/`master`, and daily against the default
branch. Tagged releases call the same audit before building or publishing
artifacts. Known vulnerabilities and audit errors fail the job; informational
warnings remain in the logs for review. No advisories are ignored.

The shared [install action](../.github/actions/install-ghidra/action.yml) selects
the JDK and Ghidra distribution together. Test and release jobs use Ghidra 12.2
with JDK 25 on all three platforms. The Linux compatibility job also checks
bridge startup, types, and scripts on Ghidra 12.1.4 with JDK 21.
The action sets `GHIDRA_INSTALL_DIR` and caches the installation, including
macOS native tools, by release, OS, architecture, and installer sources.
Archive extraction tests run on all three native platforms to verify timestamps,
Unix executable permissions, and checksum failure before extraction.

The [upstream release check](../.github/workflows/ghidra-release.yml) fails
weekly if the latest stable Ghidra tag differs from the primary pin. Review the
upstream requirements and update the version, JDK, asset filename, and official
SHA-256 together in the [release manifest](../.github/actions/install-ghidra/release.json).
Keep the compatibility entry on the oldest supported minor series.

The `standalone-jar` CI job runs `standalone_jar_tests` on Linux, Windows, and
macOS. The suite builds the official default JAR from the selected distribution
(or copies an explicitly selected JAR), relocates it outside that distribution,
and selects it through `GHIDRA_JAR` for child CLI commands. Native components
must be built before producing the JAR; the shared install action handles this
for macOS. This coverage supplements the existing directory-runtime jobs.
Run it locally with `cargo test --test standalone_jar_tests -- --nocapture`;
no separate prebuilt JAR is needed when `GHIDRA_INSTALL_DIR` is configured.

Markdown-only changes skip Ghidra setup and integration jobs; unit/CLI tests,
the command tree check, and lint still run. Other changes run every suite on
Linux, Windows, and macOS 26 ARM64. Infrastructure tests run in two parallel groups
per OS: `daemon_tests`, and the project/bootstrap/reliability/fixture suites.

The [release workflow](../.github/workflows/release.yml) runs unit/CLI tests and
five integration groups independently on each OS: read-only, mutation, daemon,
project/bootstrap, and standalone JAR. It also runs documentation tests and checks
the selected integration targets against Cargo metadata to catch missing or
duplicated suites. All groups and the dependency audit must pass before release
builds start. Pull requests changing the release workflow or its scripts run
these checks; artifact builds and publication require a `v*` tag push.

Suite roots own fixture lifetimes and serial locks; domain modules remain in the
original test executables. `routing_tests.rs` owns the recorded bridge's TCP worker,
request log, and temporary files. [routing/recorded.rs](routing/recorded.rs) handles
program selection, response envelopes, and injected failures;
[routing/responses.rs](routing/responses.rs) dispatches command result fixtures
from [routing/responses/](routing/responses/), shared with assertions without
depending on the test modules.
`output_format_integration.rs` keeps presentation tests alongside
the configuration, installation, project, and validation modules in `output/`.
Filter a domain with, for example,
`cargo test --test daemon_tests program_session::`.

## Coverage and fixtures

Independent fixture sources live in [fixtures/](fixtures/README.md), grouped by
domain. Test modules retain their execution and assertions; fixture files are
read-only inputs, with generated or modified copies kept in temporary storage.

| Suite/source | Scope |
|---|---|
| `daemon_tests` | Lifecycle/jobs, program sessions/persistence, deletion, and output contracts |
| `reliability_tests`, `project_tests` | Restart/stale-state recovery and project management |
| `project/archive.rs` | GAR content/persistence, native Ghidra interoperability, read-only snapshot inspection, collision and save-failure protection, and invalid archive cleanup |
| `readonly_tests` | Functions/instructions, program metadata, relationships, search, batch queries, and response schemas |
| `memory_tests` | Pointer decoding, original file bytes versus edits, mapping intervals/reverse lookup, source identity, cancellation and reopen persistence |
| `vtable_tests` | Explicit Itanium/MSVC and LLVM relative32 layouts, compiler-produced C++ tables, null/unreadable slots, thunk targets, endian/Thumb, cancellation and DB invariance |
| `virtual_callers_tests` | Native x86-32/x86-64/AArch64 indirect calls, scoped/whole-program searches, table values/types/offset evidence, unrelated tables, branch merges, thunks, incomplete scans and read-only cancellation/timeout recovery |
| `address_table_tests` | Native address-table detection, indexed tables, candidate-start bounds, alignment, queries, overlays, cancellation and DB invariance |
| `function_candidates_tests` | CALL-backed unowned entry candidates, effective overrides and stale references, body/fallthrough/delay-slot exclusions, distinct evidence, destination bounds, queries, cancellation and DB invariance across x86, Thumb and MIPS |
| `memory_block_tests` | Block initialization/attributes, exact space-aware targets, overlays, native move/delete analysis effects, mapped-memory protection and rollback |
| `data_tests` | Applied data values, interior components, exact scalars, bounded aggregate expansion, and whole-object reference counts including operands, overlays and sparse arrays |
| `stack_purge_tests` | Explicit stack metadata, caller decompilation, thunk ownership and saved/reopened edits |
| `thunk_tests` | Direct/final thunk ownership, retarget/clear persistence, saved signature/storage restoration, class parameters, external targets and rollback |
| `function_body_tests` | Disjoint body replacement, space-aware boundaries, native annotation/reference losses and rollback |
| `call_signature_tests` | Caller/site ownership, shared override types, direct/indirect decompiler effects, stale cleanup and saved/rolled-back edits |
| `listing_flow_tests` | Independent flow/fallthrough edits, native reference/decompiler effects, delay slots and atomic persistence |
| `export_coverage_tests` | Export artifacts, C declaration limits, initialized binary ranges and XML sidecars |
| `address_tests` | Strict address syntax, exact-name collisions, rejected mutations, and address output round trips |
| `comment_tests`, `symbol_tests`, `patch_tests`, `tag_tests`, `type_tests`, `script_tests` | Domain mutations and scripts |
| `xref_tests`, `equate_tests`, `bookmark_tests`, `namespace_tests` | Operand/source-safe reference edits, exact constant associations, bookmark identity, guarded namespace hierarchy edits/deletion, and primary mutations |
| `fixture_tests` | Relocated analyzed projects, durable edits, isolated copies, and temporary program cleanup after assertion failures |
| `command_tests` | Doctor and config persistence |
| `bootstrap_tests` | Named imports across startup routes, durable import failure checkpoints, doctor runtime lifecycle |
| `standalone_jar_tests` | Relocated official default JAR, doctor, imports, bridge operations, and project lifecycle |
| `e2e`, `output_format_integration`, `harness_tests` | Version/output behavior and test infrastructure |
| `routing_tests` | Recorded bridge requests: management/jobs, batch targets, list pagination, and client file paths without Ghidra |
| `src/ghidra/bridge/sources.rs` | Embedded Java inventory, package/path consistency, acyclic package imports, and source publication |

For narrower regression work, these modules cover the non-obvious boundaries:

| Source | Scope |
|---|---|
| [daemon/program_session.rs](daemon/program_session.rs), [daemon/deletion.rs](daemon/deletion.rs) | Live versus saved state, program switching, recursive counts excluding type archives, deletion without wrong-target changes |
| [daemon/job_results.rs](daemon/job_results.rs), [daemon/jobs.rs](daemon/jobs.rs) | Dropped responses, result/error/cancellation recovery, duplicate IDs, restart loss, bounded snapshots, and responsive controls |
| [daemon/protocol.rs](daemon/protocol.rs), [daemon/request_admission.rs](daemon/request_admission.rs) | LF/UTF-8 framing, strict JSON and duplicate-member rejection before admission, exact numeric and Unicode input, and unchanged saved state after rejected mutations |
| [daemon/transaction.rs](daemon/transaction.rs) | Late-error/cancellation rollback, pending edits after save failure, foreign/leaked transactions, preview isolation; test-owned Java failure probes, no production hooks |
| [daemon/decompiler.rs](daemon/decompiler.rs) | Native process reuse by effective predicate setting, default restoration across callers, invalidation after save/rollback, cancellation/timeout recovery, monitor isolation and release |
| [readonly/decompile.rs](readonly/decompile.rs) | Warning-comment provenance, API-message extraction, entry block permissions, external/unmapped functions, and unchanged function-list scope |
| [readonly/decompile_addresses.rs](readonly/decompile_addresses.rs) | C line alignment, call-site versus callee addresses, wrapped lines, disjoint instruction locations, overlay spaces, and annotated C output |
| [readonly/decompile_details.rs](readonly/decompile_details.rs), [readonly/function_details.rs](readonly/function_details.rs) | Recovered jump tables, decompiler block counts, disjoint body ranges, calling conventions, and saved signature/storage/frame reads including automatic parameters and direct/final thunk owners |
| [readonly/cfg.rs](readonly/cfg.rs), [readonly/high_pcode.rs](readonly/high_pcode.rs) | Instruction CFG branches, disjoint bodies, call boundaries and delay slots; High IR identities, def/use slots, phi predecessor order, special operands and bounded references |
| [readonly/bookmarks.rs](readonly/bookmarks.rs), [readonly/memory_info.rs](readonly/memory_info.rs), [readonly/program_metadata.rs](readonly/program_metadata.rs) | Bookmark preservation, address classification, relocation evidence, and original executable hashes |
| [daemon/analysis.rs](daemon/analysis.rs) | Native option types/defaults/choices, settings-only edits versus full reanalysis, rollback and reopen persistence |
| [daemon/analysis_modes.rs](daemon/analysis_modes.rs) | Full/range/pending work, empty-range rejection, analysis beyond the seed range, completion flags, queue loss on reopen/cancellation and partial-change persistence |
| [daemon/context.rs](daemon/context.rs) | ARM/Thumb and IT decoding, stored/default/effective masks, overlay defaults, context conflict rollback and reopen persistence |
| [daemon/rebase.rs](daemon/rebase.rs) | Default-space/MMIO movement, stationary overlays/other spaces, metadata and byte preservation, wrap rejection, word/segmented addresses, post-mutation error/cancellation rollback and reopen persistence |
| [routing/program_analysis.rs](routing/program_analysis.rs), [routing/analysis.rs](routing/analysis.rs) | Standalone/batch context, rebase and analysis-mode routing, target selection, list metadata and nested edit receipts |
| [bootstrap/imports.rs](bootstrap/imports.rs), [bootstrap/analysis.rs](bootstrap/analysis.rs) | Import names, collisions, loader diagnostics on success/failure, Unicode truncation and durable failure checkpoints; analysis settings and completion flags across startup routes |
| [readonly/functions.rs](readonly/functions.rs), [readonly/decompile_cli.rs](readonly/decompile_cli.rs), [readonly/disassembly.rs](readonly/disassembly.rs) | Function-list schemas and filters, decompiler targets/timeouts, and whole-body/ranged disassembly with query and output options |
| [listing/define_data.rs](listing/define_data.rs) (in `type_tests`) | Data definition conflicts and forced replacement of function entries |
| [patch/define_code.rs](patch/define_code.rs) | Bounded code definitions, rollback/persistence, Thumb context and MIPS delay slots |
| [patch/memory_write.rs](patch/memory_write.rs) | Preserved component settings and instructions, pointer references across widths/byte orders, string storage, shared memory, overlays and delay slots |
| [symbols/targets.rs](symbols/targets.rs), [symbols/deletion.rs](symbols/deletion.rs) | Exact mutation targets and namespace revalidation; thunk/dynamic symbols and transactional deletion |
| [scripts/source.rs](scripts/source.rs), [scripts/artifacts.rs](scripts/artifacts.rs) | Java source/package resolution; stdin bundle release and ownership failures; artifact validation and failure diagnostics |
| [types/](types/) | Field layouts/settings, union ordinals and packing, enum aliases, signed-char semantics, immutable types and alias-safe deletion; return edits preserving inferred/explicit parameters and ABI storage, compiler-specific calling convention validation |
| [types/definitions.rs](types/definitions.rs), [types/resize.rs](types/resize.rs), [types/bitfields.rs](types/bitfields.rs) | Clone identity/settings/dependencies, category moves and provenance; resize propagation and truncation rollback; endian-aware bitfield placement, shared-byte edits and saved layouts |
| [types/dormant.rs](types/dormant.rs), [daemon/dormant_preview.rs](daemon/dormant_preview.rs) | Dormant thunk-owned ABI/type preservation across size edits and C replacement; rollback previews, cancellation and save recovery |
| [types/definitions.rs](types/definitions.rs), [daemon/transaction.rs](daemon/transaction.rs) | Type descriptions: update/clear/no-op, saved definition identity/layout/uses, invalid-target protection, and pending edits/receipts after save failure |
| [types/archives.rs](types/archives.rs) | Native GDT dependency cycles/sharing, source identity and ABI conflicts, guarded selection, saved rollback, read-only inspection and no-clobber export |
| [types/variables.rs](types/variables.rs) | Fresh decompiler candidates versus saved definitions, exact/guarded selection, name-only type preservation and automatic-parameter rejection |
| [types/storage.rs](types/storage.rs), [daemon/transaction.rs](daemon/transaction.rs) | Partial/complete custom ABIs, native byte order and float/register/stack widths across x86 and ARM, hidden inputs, overlap rejection, saved layouts, post-update rollback/cancellation and save-failure receipts |
| [readonly/structure_inference.rs](readonly/structure_inference.rs) | Native structure candidates and access budgets, integer/partial roots, preservation of types/signatures/classes, and cancellation recovery |
| [types/uses.rs](types/uses.rs) | Registered type identity and wrapper paths; unmapped/external signatures, ABI and thunk provenance, read-only scans and cancellation recovery |
| [types/semantic_uses.rs](types/semantic_uses.rs) | Fresh decompiler variable identity and field access evidence; function scope, native scan failures, limits and query composition |
| [readonly/calls.rs](readonly/calls.rs), [readonly/relationships.rs](readonly/relationships.rs) | Call resolution through thunks/pointers, undefined endpoints and reference evidence; real graph nodes/edges |
| [readonly/query.rs](readonly/query.rs) | Server pages versus full rows, Unicode/Turkish locale, tags/comments, bounds beyond Java `int` |
| [readonly/strings.rs](readonly/strings.rs), [readonly/search.rs](readonly/search.rs) | Code-point versus occupied-byte lengths, defined strings versus encoded text, overlaps and encoding errors |
| [readonly/constants.rs](readonly/constants.rs) | Scalar signedness/widths, exact 64-bit boundaries, overlays, address/data exclusion and cancellation |
| [readonly/search_limits.rs](readonly/search_limits.rs), [readonly/byte_regex.rs](readonly/byte_regex.rs) | Search pagination/cancellation, native byte regex semantics and initialized-memory boundaries |

Keep paired checks where one layer cannot prove the other: routing tests record
standalone/batch requests and client query processing; real bridge tests exercise
OSGi loading and native behavior. Persistence tests inspect saved databases or
reopen projects rather than relying only on live responses. Project deletion tests
hold an external Ghidra owner and retry after lock release. Batch tests verify
that save/transaction failures and timeouts stop later commands, including nested
batches.

Java fault probes locate the bridge classloader through `ghidracli.script.ScriptCommands`.
When reflecting into other bridge packages, preserve runtime construction of
qualified class names: constant reflective names can make bnd infer an OSGi import
of the bridge's private bundle. Update these probes alongside package moves.

The GAR snapshot probe models the native cleanup scratch file's lifetime with
latches when inspection acquires a write lock, holding it through traversal.
It shares the native interoperability test's JVM and checks real missing-data
errors separately. The native archive helper holds Ghidra's source lock without
opening databases; the external-link helper reads its source project read-only.
Both avoid launching cleanup in test setup.

Batch restart coverage lives in `tests/routing/batch.rs` (selected ranges,
target preservation, nested/continued execution, and lost replies) and
`tests/types/signatures.rs` (44 saved edits followed by a rejected signature,
correction at line 45, and persisted results without replay).

`common::test_project()` gives each test executable a fresh project. Read-only
suites reuse a bridge to amortize JVM startup; lifecycle/mutation suites may
create and drop harnesses. Follow the owning suite's pattern and use `#[serial]`
for shared-state tests. Never share projects across suites/runs or assume fixed
function addresses; look them up by name.

`fixture_binary()` compiles [sample_binary.rs](fixtures/sample_binary.rs) with
`rustc` once per runner invocation. The host-native binary (`.exe` on Windows)
retains function symbols and exercises exports, but strips debug information to
avoid standard-library DWARF analysis. No binary fixture or manual build is needed.
The first suite needing analysis uses the one-shot importer and waits for save/exit;
each suite receives an isolated copy. Setup starts no bridge; suite harnesses own startup.
Fixture symbols can have platform prefixes; use the common fixture lookup helpers
and preserve the discovered name when checking renames or rollback.
CLI import/analysis tests still use new projects and real commands. Setup/import
failures fail the tests; see [publication and lifecycle boundaries](common/README.md#lifecycle-boundaries).

With `-- --nocapture`, `[test setup]` lines report doctor, fixture compilation,
analysis, copy, and bridge startup times. Harness teardown reports shutdown time;
the runner reports total elapsed time after Cargo exits.

See [common helpers and a test example](common/README.md) when adding tests.
Cleanup is best effort; forced termination can leave processes/projects behind.
For slow startup, run `ghidra-cli doctor`; inspect the owning project/process
before cleaning stale discovery files.
CLI import/analysis tests currently have a 300s budget that can be tight under load.
Reducing parallel suites can reduce pressure.

## Cross-platform changes

Use `tempfile` for test artifacts; never assume `/tmp` exists. Follow the shared
[path/lifecycle helpers](../src/ghidra/README.md#cross-platform-paths).
Validate path/lifecycle changes on Linux and Windows, including separators,
case/alias variants, spaces, apostrophes, and backslashes. Cross-compilation or
Wine does not replace native Windows CI.
