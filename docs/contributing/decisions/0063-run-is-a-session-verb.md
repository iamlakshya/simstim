---
status: accepted
date: 2026-11-28
---

# 0063 `run <agent>` is a session verb, and it picks the host as every new session does

Replaces two parts of [0061](0061-one-command-local-feel-sessions.md): **The command** and **The host**. The rest of 0061 stands: one session per folder, a self-contained session, a session that feels local, and changes that come home through a reviewed pull.

## Context

[0061](0061-one-command-local-feel-sessions.md) made each agent a command at the top level: `simstim claude`, `simstim codex` and seven more, with `--on <host>` and a `default_host` key in `config.toml`. Built, this breaks the grammar of [0033](0033-one-command-grammar.md) in four ways:

- **A third shape.** The top level holds session verbs, and nouns with verbs under them (rule G1 of [the CLI study](../../research/cli-dx.md#8-the-grammar-we-propose)). Agent names are neither. The root help listed nine product names, and every new agent in the table added a command.
- **The object as a command.** The agent is what the command acts on, so it is the argument (rule G4).
- **A second flag for one meaning.** `--host <host>` already names the host to act on, for `ls`, `agents install`, `agents login` and `setup` ([CLI spec 10.2](../cli-spec.md#102-flags-that-more-than-one-command-uses)). `--on` gave the same meaning a second name (rule G7).
- **A second default host.** [The isolation spec, 14.10.1 and 18.2](../isolation-spec.md#182-picking-a-host-h19) picks the host of every new session in one order, through `client.ResolveHost`, with the default that `host default` saves. A `default_host` key would be a second default, with its own rules.

It also made agent names unusable as commands, and needed a list of reserved names, such as `shell`.

None of this has reached a release, so no old form needs a warned alias (rule G14).

## Options

1. Keep one command for each agent, and rename `--on` to `--host`.
2. Fold the behaviour into `new`: `new --agent claude` with no host mirrors the current folder.
3. A noun and a verb: `agents run claude`.
4. A session verb at the top level: `run <agent> [<argument>…]`.

## Decision

Option 4.

**The command.** `simstim run [flags] <agent> [<argument>…]`. Run in a folder on the laptop, it starts the agent in a session for that folder and attaches at once, as 0061 describes. The agent is any kind in the agent table, `shell` included. Flags of this tool go before the agent's name: `--host <host>`, `--new`, `--wall <level>` and `--sync`. Every word after the name passes to the agent unchanged, as `docker run` treats the words after an image, and the command exits with the agent's exit code. So `simstim run --help` is this command's help, and `simstim run claude --help` is Claude Code's.

**The host.** `run` picks its host as every new session does ([isolation spec 18.2](../isolation-spec.md#182-picking-a-host-h19)): `--host`, then a rule, then `SIMSTIM_DEFAULT_HOST`, then the default that `host default` saves, then the only host that is not shared. On a Mac with no host yet, it offers `host add --local`. Until H12 builds `client.ResolveHost`, `run` reads 0061's `default_host`. H12 then removes that key, which no release has shipped.

**Why a verb, and why `run`.**

- Starting an agent on this folder makes a session, so it is a session verb, at the top level with `new` and `attach` (rule G1).
- `new` keeps one meaning: it always makes a session. `run` also attaches to the folder's session when there is one, which rule G6 asks of a forgiving verb. Folding it into `new` would give `new` two meanings (rule G2).
- `agents run claude` puts the most used command three words deep, under a noun that is about the agent table, not about sessions.
- Docker Sandboxes starts an agent by name with `sbx run claude` ([the CLI study](../../research/cli-dx.md)), and `docker run` passes the words after the image through. Users of either find `run` where they expect it.

## Consequences

- Good, because the top level keeps two shapes, and a new agent in the table adds no command.
- Good, because `--host` and the default host mean the same on `run` as everywhere else.
- Good, because an agent name never clashes with a command, so no names need to be reserved.
- Bad, because `simstim run claude` is one word longer than `simstim claude`.
- Bad, because the agent's flags must come after its name. A flag of the agent before it, such as `simstim run -p hi claude`, fails with exit code 2 and a "Try:" line with the right order.
- Bad, because the docs, the generated reference, the help and the tutorial change before the feature ships.
