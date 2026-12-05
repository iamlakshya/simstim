# Use with coding agents

Use this guide when you want a coding agent — such as Claude Code, Codex, Gemini CLI or Aider — to inspect your remote `simstim` sessions, read their screens and check exit codes without guessing commands or hanging on prompts.

![A coding agent reads AGENTS.md at your repository root, runs local read-only CLI commands with --json and --help, and fetches Markdown docs from llms.txt when it needs reference details.](../images/agents-docs-flow.svg)

Paste a short read-only snippet into your project's `AGENTS.md` file, and point the agent at the Markdown copy of these docs (`llms.txt`).

## Add the snippet to `AGENTS.md`

Copy these lines into the `AGENTS.md` at the root of your project. Make the file if it does not exist.

```markdown
## Remote sessions

This project runs coding agents in simstim sessions on remote hosts.

- List the sessions: `simstim ls --json`
- List the hosts: `simstim host ls --json`
- Describe one: `simstim show <host>/<session> --json`
- Read its screen: `simstim show <host>/<session> --screen`
- In scripts, pass `--no-input`.
- Exit codes: `simstim help exit-codes`
- Help for a command: `simstim <command> --help`
- Docs for agents: https://simstim.astrel.sh/llms.txt
```

## Check what an agent sees locally

Every command in that snippet starts, stops and deletes no session. Try the local ones yourself to see the exact machine-readable output an agent gets with zero network traffic:

<!-- test: help (prints exit codes and checks local config) -->
```sh
simstim config check --json
simstim help exit-codes
```

Real output from the current build (`config check --json` and `help exit-codes` excerpt):

```json
{
  "v": 1,
  "ok": true,
  "files": [
    {
      "path": "~/.config/simstim/config.toml",
      "exists": false
    },
    {
      "path": "~/.config/simstim/hosts.toml",
      "exists": true
    }
  ],
  "findings": [],
  "layers": [
    "built-in",
    "all"
  ]
}
```

```text
Code  Kind          Meaning
0                   Done.
1     failed        The command could not do its job.
2     usage         The command line or a config file is wrong.
3     not_found     A named thing does not exist.
4     needs_answer  The command needs an answer, and input is off.
5     refused       A policy, wall floor or host check refuses the action.
124   timeout       A wait ran out of time.
130   cancelled     The user or a signal cancelled.
```

`host ls` reads only your own config and connects to no host (and `simstim config check` checks your config files locally). `ls` connects to each host. It leaves a stopped host made by `host create` or `host add --local` as it is. A host you added with a [provider script](../../examples/providers/README.md) and [`wake_on_attach`](../reference/config.md#hoststoml) set starts through its script when it does not answer, as it does when you attach. A cloud host costs money while it runs. To inspect a walled session's live network policy and held requests without changing anything, an agent can also run `simstim policy ls --in <host>/<session> --json`.

## Where each agent reads it

`AGENTS.md` is plain Markdown at the root of a repository. [More than 20 tools](https://agents.md/) read it. Some read it only after a setting.

| Agent | What it reads |
| --- | --- |
| Codex | `AGENTS.md` in each folder from the project's root down to the folder it works in ([Codex](https://developers.openai.com/codex/guides/agents-md)) |
| Claude Code | `AGENTS.md` when the folder and its parents have no `CLAUDE.md`. If the project has a `CLAUDE.md`, add the line `@AGENTS.md` to it, and Claude Code reads both ([Claude Code](https://code.claude.com/docs/en/memory)) |
| Gemini CLI | `GEMINI.md`, unless you set it. Name `AGENTS.md` in `context.fileName` in `.gemini/settings.json`, or add the line `@./AGENTS.md` to `GEMINI.md` ([Gemini CLI](https://geminicli.com/docs/cli/gemini-md/#customize-the-context-file-name)) |
| Aider | Only the files that you give it. Add the line `read: AGENTS.md` to `.aider.conf.yml` ([Aider](https://aider.chat/docs/usage/conventions.html#always-load-conventions)) |
| Cursor, Zed and others | `AGENTS.md` |

For Gemini CLI, this `.gemini/settings.json` reads both files:

```json
{
  "context": {
    "fileName": ["AGENTS.md", "GEMINI.md"]
  }
}
```

## The docs in Markdown

The docs site publishes a copy of its pages for agents, as [llmstxt.org](https://llmstxt.org/) proposes:

- **`llms.txt`**, at the root of the site, lists every page with a one-line summary. The pages about how the project is built are under "Optional", so an agent can skip them.
- **A Markdown copy of each page.** Its address is the page's address without the trailing slash, plus `.md`. The copy of `/how-to/add-a-host/` is `/how-to/add-a-host.md`, and the copy of `/` is `/index.md`. Its links go to the other copies.
- **A link to the copy** in the head of each page: `<link rel="alternate" type="text/markdown">`.

Each version of the docs has its own `llms.txt`, such as `/v1.2/llms.txt`.

`simstim <command> --help` prints the command's description, usage, examples and flags. Its page in the [reference](../reference/cli/_index.md) shows the same, in another layout. An agent that has the client can read the help with no network.

## Next steps

- Connect an AI assistant directly over the Model Context Protocol in [MCP server](mcp.md).
- Automate sessions from scripts using `--no-input` and `--json` in [use in scripts](scripting.md).
- Use the child-process JSON-RPC server in [stdio JSON-RPC API](stdio-api.md).
