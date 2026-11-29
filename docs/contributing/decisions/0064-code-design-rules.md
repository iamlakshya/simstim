---
status: accepted
date: 2026-11-29
---

# 0064 Design rules for the code, checked by linters and by adversarial review before release

Builds on [0053](0053-rebuild-with-open-source-parts.md) (reuse first) and [0033](0033-one-command-grammar.md) (the command grammar).

## Context

The branch for isolated sessions adds about 230,000 lines of Go in 1,165 files, written by many hands at speed. [Style](../style.md) holds the project's rules, such as errors with a "Try:" line and the 500-line file cap, but no rules of design: how packages, files, functions and interfaces are shaped, and how the code behaves as hosts and sessions grow.

The owner wants the code scalable, well structured and well designed, following SOLID, DRY and KISS, with researched rules for how files should be.

A measure of the branch's code, without tests, on 2026-11-29:

- 747 files: the median has 193 lines, and 112 files have between 400 and 500. Many files sit just below the cap, which suggests files split by size rather than by concern.
- 6,509 functions: the median has 12 lines, 24% have more than 24, 219 more than 60, and 12 more than 120 (the longest 198).
- `gocognit` at 30 is the only structural linter. Nothing checks duplicate code, function length, nesting or the direction of imports.

## Options

1. Keep the rules as they are, and fix design problems when someone finds one.
2. Write design rules from first principles.
3. Adopt the Go community's published guidance, say what SOLID, DRY and KISS mean in Go, add the checks that linters can make, and review the whole branch against the rules before it merges.

## Decision

Option 3.

- **The rules** are [code design](../code-design.md): packages with one purpose, files of one concern split by meaning and not by line count, short functions (an aim of 24 lines, from [Chowdhury, Uddin and Holmes, 2022](https://www.cs.ubc.ca/~rtholmes/papers/msr_2022_chowdhury.pdf)), small interfaces where they are used, one source of truth for each fact, the simplest design that works, and bounds on everything that grows with hosts and sessions. They follow Effective Go, Go Code Review Comments, the Google and Uber Go style guides, and SOLID Go Design.
- **The checks.** golangci-lint adds `dupl` for duplicate code, `funlen` for function length, `nestif` for deep nesting, and `depguard` rules for the layers of the import graph. Each starts as a report. It becomes a gate when the code meets it, with limits set from the measure above, so that a gate never forces a split by count.
- **The review.** Before the branch merges, it gets several rounds of adversarial review against the rules, by reviewers of two model families: the workers and Codex. Each part of the code gets one reviewer of each family, working apart. Each finding goes to a reviewer of the other family, who tries to refute it. A finding that stands becomes a fix task. Rounds go on until one round finds no finding that matters. Only then does the branch merge.

## Consequences

- Good, because a design rule now has a source and a reason, and a reviewer can point to it.
- Good, because two model families, each checking the other, find more and invent less than one reviewer alone.
- Good, because the file cap stops being a reason to split a file by count.
- Bad, because the review of 230,000 lines takes time and model use before the merge.
- Bad, because new linters flag existing code, and the fixes touch many files at once.
- This record replaces no accepted record. [Style](../style.md) keeps its rules; [code design](../code-design.md) adds to them.
