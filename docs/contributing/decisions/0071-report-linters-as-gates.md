---
status: accepted
date: 2026-12-04
---

# 0071 Promote the report-only structural and layer linters into gates

Builds on [0064](0064-code-design-rules.md) (design rules and structural checks) and [0066](0066-one-core-thin-adapters.md) (one core with thin adapters).

## Context

Decision [0064](0064-code-design-rules.md) adopted `dupl`, `funlen`, `nestif` and `depguard` layer checks as reports until the codebase met them, with limits chosen from measurement so no gate forces a split by line count. Decision [0066](0066-one-core-thin-adapters.md) added the import-layer and core-package I/O rules in `.golangci-layers.yml` via `scripts/lint-layers.sh`.

A measurement of the `docs/isolated-sessions` branch at commit `f238205fc` with `golangci-lint v2.14.0` on Linux and `GOOS=darwin GOARCH=arm64` (counting production code outside `_test.go` and `internal/.*test/`) gave these numbers:

- **`dupl` (threshold sweep 100–250 tokens):** on Linux, production findings dropped from 20 at 100 tokens to 10 at 125, 4 at 150, 4 at 175 and 0 at 200. At 150 tokens, there were zero platform-file false positives and only two production duplicate pairs: the 35-line sandbox layer converters in `internal/client/policy_convert.go` and the 34-line locked trust-file helpers in `internal/client/granttrust.go` and `internal/client/trust_context.go`.
- **`funlen` (statements only, `lines: -1`):** across 9,888 Linux and 9,604 Darwin production functions, the median was 9 statements, p90 was 26, p99 was 53 and the maximum was 158 (Darwin-only files peaked at 18). Only five functions exceeded 90 statements: four linear shell-script emitters in `internal/client/account_script.go` and `internal/client/account_script_setup.go` (93–158 statements) and the Bubble Tea message switch `(*Model).update` in `internal/tui/model.go` (121 statements). The longest other logic function had 88 statements (`newMicroVMWalled`).
- **`nestif`:** across 3,622 Linux and 3,488 Darwin production functions, the median was 1, p90 was 3, p99 was 8 and the maximum was 15 (`launchSessionProcessContext`, with Darwin-only files peaking at 1). Zero functions reached 16; three reached 14.
- **`gocognit`:** already gated at 30 with zero findings and zero `//nolint` directives across 7,528 Linux and 7,295 Darwin production functions (median 6, p90 17, p99 27, maximum 30, with 18 Linux and 17 Darwin functions sitting at 30). Lowering the gate to 25 would trip 147 functions.
- **`cyclop`:** across 9,453 Linux and 9,179 Darwin production functions, the median was 5, p90 was 12, p99 was 21 and the maximum was 53; 1,463 Linux and 1,412 Darwin functions exceeded the default limit of 10. Six of the top twelve scorers were flat dispatch `switch` tables.
- **`scripts/lint-layers.sh`:** zero findings on both Linux and Darwin.

Without active gates, fixes made during review round 3 can quietly reintroduce copy-paste, deep nesting, oversized functions or cross-layer imports.

## Options

1. Keep `dupl`, `funlen`, `nestif` and `scripts/lint-layers.sh` as non-failing reports until after review round 3.
2. Enable all linters, including `cyclop`, at aggressive default limits now and silence existing code with `//nolint` directives.
3. Promote `dupl`, `funlen`, `nestif` and `scripts/lint-layers.sh --strict` into active gates now at limits set just above today's measured maxima, remove the two production `dupl` pairs rather than silencing them, keep `cyclop` report-only, and tighten the limits after review round 3.

## Decision

Option 3.

- **Rule: limits stop growth, never force a split by line count.** Every limit below sits above today's normal maximum so new work cannot grow past it, without pushing contributors to break coherent functions or files apart just to satisfy a counter. `funlen` therefore disables its line check (`lines: -1`) and measures statements only.
- **`.golangci.yml` gates:**
  - `dupl` at `threshold: 150`. Both production duplicate pairs (`internal/client/policy_convert.go` and `granttrust.go` / `trust_context.go`) are deduplicated in code rather than silenced with `//nolint:dupl`.
  - `funlen` at `lines: -1` and `statements: 90`. One path exclusion covers `^internal/client/account_script(_setup)?\.go$` because those builders emit linear POSIX shell-script text, and `(*Model).update` in `internal/tui/model.go` carries one `//nolint:funlen` comment because it is a flat Bubble Tea message-type dispatch table (`gocognit <= 30`). No other production function carries an exception.
  - `nestif` at `min-complexity: 16` with zero `//nolint` directives.
  - `gocognit` stays at `min-complexity: 30`.
  - Test code (`_test.go` and `internal/.*test/`) is excluded from `dupl`, `funlen` and `nestif`, because table tests and integration fixtures repeat setup and run long end-to-end flows by design.
- **Import-layer gate:** `just lint` and CI's `lint` job now run `scripts/lint-layers.sh --strict`, failing on any `depguard` or `forbidigo` layer finding on Linux and Darwin. `just lint-layers` stays available as a report-only helper.
- **`cyclop` stays report-only (off in `.golangci.yml`).** `gocognit` at 30 already penalises nested and tangled control flow, whereas `cyclop` scores every `case` in a flat dispatch `switch` equally and flags idiomatic Go routers and formatters. Adding it as a gate would add friction without catching structural defects that `gocognit` and `nestif` miss.
- **Tightening after review round 3:** these limits cap growth during review round 3. Once round 3 closes, a follow-up task will re-measure the codebase and tighten the limits (such as lowering `nestif` toward 14).

## Consequences

- Good, because review round 3 fixes cannot introduce new 150-token production duplicates, deeper nesting, longer functions or layer violations.
- Good, because the two existing production duplications are removed instead of frozen behind `//nolint` comments.
- Good, because `cyclop` stays out of the gate, so flat dispatch tables stay clear instead of being artificially split.
- Bad, because `just lint` runs one extra `golangci-lint` pass for `.golangci-layers.yml`, adding a few seconds to local and CI lint runs.
- This record replaces no accepted record; it carries out the graduation step planned in [0064](0064-code-design-rules.md) and [0066](0066-one-core-thin-adapters.md).
