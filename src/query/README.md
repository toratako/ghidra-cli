# Query execution

`Query::from_options` parses the query before connecting to Ghidra. A default
`Query` returns its input unchanged, so results always carry one.
`QueryPlan` then resolves the configured limit and splits the work into bridge
fetch arguments and a residual Rust query. `app::result::CommandResult` carries that
same residual query and effective page to standalone or batch output; output
does not rebuild them. The page is recorded before consuming a pushed offset,
so metadata describes the original selection.

The plan records each command adapter's fetch support: contains/paging, limit
only, or neither. A limit is sent only if the adapter forwards it and the
remaining row selection does not need a full fetch. Commands without fetch
limits retain their cap in Rust. Default caps use the same residual query as
explicit queries. Only row and graph commands with query options receive the
configured default; single values and their nested arrays are never paginated.

## Conservative list queries

| List | Server filter field |
|---|---|
| `function list` | `name` |
| `symbol list` | `name` |
| `type list` | `name` |
| `string list` | `value` |
| `find string PATTERN` | `value` (in addition to the positional pattern) |
| `comment list` | `text` |

Only a single `field~value` expression on the listed field with an ASCII value
is pushed down. Non-ASCII filter values remain in Rust because JDK and Rust
Unicode lowercase behavior can differ.
The bridge receives the literal value, never the filter DSL. Java `ListQuery`
applies locale-independent lowercase contains, then skips matching rows, then
caps returned rows, before constructing their JSON. Function tag/untagged
predicates and the `find string` pattern also run before offset. Rows keep the
handler's existing iterator order; comments at the same address but with different
types are distinct rows.

Server paging is enabled only without Rust sort/count and with either no filter
or the supported contains filter. Other filters, including `=`, `^`, `$`, regex,
numeric comparisons, compound expressions and other fields, remain wholly in
Rust. They require an uncapped fetch. A supported contains filter can still
reduce the transferred rows for sort/count, but its offset and limit stay in Rust.
Lists outside the table retain client-side offset and must fetch without a cap
when a client filter/sort/count/offset is requested.

The remaining pipeline is filter -> sort -> offset/limit -> count or fields.
The application renders the resulting JSON value. A pushed filter is checked
again in Rust; a pushed offset is removed
from the residual query. Projection never erases keys needed for sorting.
Sort groups missing/null values together, followed in ascending order by
booleans, numbers, strings, arrays, and objects. Address fields sort by address
space and then numerically, before any text that is not an address. A column
whose text values are all decimal or `0x` integers, such as IDs and constants,
also sorts numerically. Arrays and objects retain their
input order within their group unless a later sort key distinguishes them.

When omitted, the limit defaults to `default_limit`, including with no query
options, with projection only, or after filtering, sorting or offset.
CLI pagination uses `--skip N`; the bridge arguments and page metadata retain
`offset`. `--fields a,b` includes fields and `--exclude-fields a,b` excludes them;
these projection options are mutually exclusive. Projection leaves the
per-field descending prefix in `--sort=-size,name` independent.
Explicit `--limit 0` is unlimited. `--count` ignores the
configured limit but honors explicit offset/limit: it counts the selected page,
not a separate total. The wire envelope's `count` is the number of returned rows.

`graph calls` applies the residual query to its `nodes`, retaining the graph
object with `nodes`, `edges`, `node_count`, and `edge_count`. Edges remain in
bridge order and include all calls from the selected nodes, even when their
destinations are outside the selected page. Node IDs are matched before field
projection; counts reflect the returned nodes and edges. `--count` returns the
selected node count. An empty selection retains an empty graph object.
Standalone and batch queries share this processing and the same result envelope,
including when no query options are supplied.

`find bytes`, `find text`, and `find string` use this same limit contract,
without a separate fixed result cap. `find string` visits defined strings only;
its pattern and a pushed `value~...` filter are independent AND predicates.
It shares `StringQueries` with `string list`, including row fields
`address`, `value`, `char_length` (Unicode code points) and `byte_length`
(occupied Ghidra data bytes, potentially including terminators/padding).
`find constant` matches numeric Scalar operands before applying the same
limit-only fetch plan as `find instruction`. Its value/range and optional width
predicates run in Java; query filters, sorts, counts and offsets request all
matches for residual selection in Rust.
`find bytes --regex` applies its native Ghidra regex before the fetch cap;
residual selection still requests all matches.

`find function-candidates` uses limit-only fetching over reference destinations
in address order. Bounds select candidate starts, independently of their call
sites. Each admitted destination is inspected fully before counting distinct
call sites and retaining up to five evidence records; `evidence_omitted` counts
the remaining sites. Scope, effective ranges and `scan` remain context after row
projection or counting. A limit can stop before unvisited destinations;
`scan.complete` describes traversal of the eligible database references, not
exhaustive discovery of functions in the binary.

`type uses` and `type field uses` also use limit-only fetching. The former's
`--kind` selects database declarations or decompiler variables before matching;
field uses resolves one component before scanning. Row filters, sorting, offsets
and counts require an uncapped fetch. Results keep their target, scope and `scan`
as context independently of the displayed page. There is no total count of
unvisited declarations when a database scan stops at its limit.

Semantic searches inspect each selected internal function on the program lane,
without a database-reference prefilter. A pushed limit finishes inspection of
the current function, retains at most the requested rows, and stops before the
next function. `omitted_uses` counts known rows withheld from inspected functions,
not matches in unvisited functions. Failed native decompilations are retained in
`failed_functions`; unexpected exceptions and cancellation fail the request.
Field identity/access uncertainty remains in `unresolved`. `scan.complete` is
false for any of these gaps, even when the function iterator was exhausted;
`stop_reason` is null when uncertainty alone made the search incomplete.
Native warnings remain associated with their functions in `scan.warnings`;
successful decompilation does not prove that the recovered types or control flow
are exhaustive. An entry with no listing instruction is a failed inspection,
even if Ghidra could synthesize a bad-instruction HighFunction there.

`find virtual-callers` uses the same decompiler scan and limit-only fetch plan.
`--within` selects one caller body; omission selects all internal function bodies.
Filtering, sorting, offsets and counts fetch all candidates before residual
selection. Target/table/slot evidence, scope and scan diagnostics remain context.
`omitted_calls` counts only known candidates withheld within visited functions.
An empty selected-slot match needs no decompilation: `stop_reason` is
`target_not_in_table`, and the functions remain counted as unvisited. Unreadable
slots instead keep the search incomplete with `table_read_failed`. Neither a
completed traversal nor type/offset evidence proves runtime call reachability.

`disassemble`, with or without `--end`, and `function disassemble` also use
this contract: no independent instruction-count window caps the input before
filtering, sorting, offsetting, or counting. Plain limits are pushed to Java.
`listing define-code` returns a mutation receipt: `--end` bounds instruction creation,
and `default_limit` does not apply. Use `disassemble` for subsequent reads.

## Boundaries and validation

- Paging and predicates run on the existing Ghidra program lane using the active
  `ProgramSession`. Iterator loops check its current cancellation monitor.
- This reduces JSON generation and transfer, not necessarily database scans.
  Offset still scans from the start; rare matches may require a complete scan.
  There is no snapshot across separate page requests; intervening edits can
  shift their boundaries.
- There is no query-specific capability negotiation, restart or old-server
  fallback. CLI and bridge must be updated together; see
  [upgrade instructions](../../docs/runtime.md#upgrading).
- Planner tests compare pushed and full-fetch results; routing tests check wire
  arguments and standalone/batch equivalence. `tests/readonly/query.rs` covers
  list/search paging, including Unicode samples under a Turkish JVM locale.
  Repeat these cross-runtime checks on toolchain upgrades: samples do not prove
  identical Rust/JDK casing tables. `strings.rs` covers code-point/occupied-byte
  lengths and both search predicates; `search_limits.rs` covers uncapped
  selection, batch output, and cancellation followed by a fresh request.

Deferred features and their reasons are in the
[server-side query plan](../../docs/PLAN.md#1-server-side-query-and-streaming).
