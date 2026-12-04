# Code design

How the Go code is structured, so that it stays easy to change as it grows. [Style](style.md) holds the project's rules; this page holds the design rules that reviews check, and why. [Decision 0064](decisions/0064-code-design-rules.md) adopts it.

The rules follow the Go team's own guidance first: [Effective Go](https://go.dev/doc/effective_go), [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments), the [Google Go style guide and its best practices](https://google.github.io/styleguide/go/best-practices), and the [Uber Go style guide](https://github.com/uber-go/guide/blob/master/style.md). Where a principle such as SOLID comes from another language, this page says what it means in Go ([SOLID Go Design](https://dave.cheney.net/2016/08/20/solid-go-design)). [How well-run Go repositories are laid out](../research/go-project-structure.md) studies thirteen of them, and [an API that other tools can wrap](../research/api-architecture.md) finds the coupling in ours; [decision 0066](decisions/0066-one-core-thin-adapters.md) sets the layers.

## Packages

- **One purpose for each package.** A package is a unit of change: describe it in one sentence, in its package comment. This is the single responsibility principle in Go.
- **Name it for what it provides.** No `util`, `common`, `helpers`, `misc` or `types` packages.
- **Keep the import graph wide and flat.** Low-level packages, such as `internal/api`, `internal/proto` and `internal/paths`, import nothing of ours that is above them. Decisions 0064, 0066 and 0071 write these layers into `depguard` and `forbidigo` rules (`.golangci-layers.yml`, enforced by `just lint` via `scripts/lint-layers.sh --strict` and available as a report via `just lint-layers`). A cycle that "needs" an import is a sign that the code is in the wrong package.
- **Split a package when users need only part of it**, and merge two packages when every user imports both.

## Files

There is no rule of one type to one file in Go ([Google](https://google.github.io/styleguide/go/best-practices)), and research has found no file size that reliably means fewer defects: studies disagree even on the shape of the link between size and defects ([Syer et al., 2014](https://swag.uwaterloo.ca/assets/other/papers/syer-tse-2014.pdf)). Google's test is the useful one: files focused enough that a maintainer can tell which file holds a thing, and small enough to find it there once open. So:

- **A file holds one concern**, named so that a maintainer can tell which file holds a thing: `pull_bundle.go`, not `pull2.go`, `helpers.go` or `misc.go`.
- **Split by concern, never by line count.** The 500-line cap of `just check-size` is a backstop. A file near it is a prompt to ask whether it holds two concerns, not to move its last functions into a new file.
- **Keep a type's methods together**, in rough call order, after the type ([Uber](https://github.com/uber-go/guide/blob/master/style.md)).
- **Tests sit beside the code** in `<file>_test.go`, and a test file follows the same rules.

## Functions

- **Short, and doing one thing.** Aim for 24 lines or fewer: in a study of about 785,000 methods, methods of that size needed less maintenance, and splitting longer ones reduced it ([Chowdhury, Uddin and Holmes, MSR 2022](https://www.cs.ubc.ca/~rtholmes/papers/msr_2022_chowdhury.pdf)). That study was of Java, so treat 24 as an aim. A longer function needs a reason, such as a table or one linear sequence of steps. Split by meaning, not by counting lines ([Go Code Review Comments](https://go.dev/wiki/CodeReviewComments)).
- **Shallow.** Return early, and keep the main path at the left margin. `gocognit` fails above 30, `nestif` fails at 16 or above, and `funlen` caps production functions at 90 statements (`lines: -1`, [decision 0071](decisions/0071-report-linters-as-gates.md)). Limits stop growth and never force a split by line count.
- **Context first**, as the first parameter, and never stored in a struct.
- **Every goroutine has an owner** that can stop it and wait for it. No goroutine without a known end ([Uber](https://github.com/uber-go/guide/blob/master/style.md)).
- **Handle an error once**: return it with context, or handle it. Never log it and return it, and never drop it. A function that falls back to a default when it cannot read a setting says so to the user.

## Interfaces and dependencies

- **Small interfaces, defined where they are used.** A function asks for the least it needs, such as an `io.Reader`, not a `*os.File` (interface segregation). Return concrete types.
- **No interface before a second implementation or a test needs it.**
- **Depend on abstractions at the edges.** Code that talks to SSH, systemd, the file system or a network takes it as a parameter or a small interface, so that a test can replace it. A package-level variable that a test swaps is a last resort, and is named for it.
- **Extend by composition**, such as an embedded type or a wrapper, not by adding cases to a switch in many places (open/closed). An `Agent` is data in `internal/agents`, so a new agent changes the table, not the code.

## DRY, without abstracting too early

- **One source of truth for a fact**: a digest, a limit, a path, an error code or a flag's meaning lives in one place, and every user reads it there. Two copies of a fact are a bug waiting to happen.
- **One implementation of a behaviour.** Before writing a parser, a validator, a retry or a walk, search for the one that exists, and extend it.
- **Duplicate code is a finding when it is the same knowledge**, not when two pieces of code only look alike. Three similar lines are often clearer than a helper with flags. `dupl` fails on duplicate production blocks of 150 tokens or more ([decision 0071](decisions/0071-report-linters-as-gates.md)).

## KISS

- **The simplest design that meets the need today.** No option, layer or plug-in point that no caller uses.
- **Prefer the standard library and a maintained library** to new code ([decision 0053](decisions/0053-rebuild-with-open-source-parts.md)).
- **Clear before clever**: plain loops and names over generics, reflection or channels when those add nothing.

## Scale

The client works with many hosts and the host with many sessions. Code must not get slower, larger or less safe as their number grows.

- **Bounded by design.** Every queue, buffer, read and wait has a limit or a deadline. Reads from a host or a session have a size cap. Channels are unbuffered or of size one unless a comment says why ([Uber](https://github.com/uber-go/guide/blob/master/style.md)).
- **No work that grows with every session on a hot path.** A loop over all sessions, hosts or files inside another such loop, or on every keystroke or frame, is a finding.
- **Shared state has one owner.** A map or file that more than one goroutine or process uses is guarded by one lock, or owned by one goroutine. Files that more than one process writes are written atomically, under a lock.
- **Resources are released on every path**: files, sockets, processes, temporary folders and sessions, also on error and cancel.
- **No mutable globals** apart from test hooks, and no work in `init` ([Uber](https://github.com/uber-go/guide/blob/master/style.md)).

## How reviews use this page

A reviewer reads the code against each section and reports a finding with its file and line, the rule it breaks, why it matters, and the smallest fix. A finding that is only taste is not a finding. Linters check what they can: `gocognit`, `dupl`, `funlen`, `nestif`, the import-layer rules and the file cap (decisions [0064](decisions/0064-code-design-rules.md), [0066](decisions/0066-one-core-thin-adapters.md) and [0071](decisions/0071-report-linters-as-gates.md)).
