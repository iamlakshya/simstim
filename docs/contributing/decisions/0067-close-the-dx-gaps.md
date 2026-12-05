---
status: accepted
date: 2026-11-29
---

# 0067 Close the gaps in the daily loop that other tools do better

Builds on [0061](0061-one-command-local-feel-sessions.md) and [0063](0063-run-is-a-session-verb.md). Keeps principles 2 (unchanged bytes while attached), 4 (nothing listens, nothing phones home) and 5 (no stored secrets of our own).

## Context

The owner uses the tool every day and wants it to be the best of its kind. [The research](../../research/dx-comparison.md) compared it with 12 tools. It is ahead on unchanged bytes with replay, nothing listening, any agent on any host, secrets outside the wall, its machine output, and the reviewed pull. Others are ahead at the edges of the daily loop: what comes back from a session, repository setup, notifications, the editor and ports. Two gaps surprised: setup hooks run only on unwalled sessions, and ports forward on their own only under `run`.

## Decision

Build the 18 proposals of the research, in the order of its ranking, each in the form that keeps the principles:

- **Setup in walled sessions** runs the repository's setup script inside the wall, as the sandbox user, under the session's egress policy. That is safer than today, where hooks run on the host.
- **Notifications** come from `events --follow --notify`, over the existing SSH stream. While attached, a notice stays an OSC 777 notification and draws nothing.
- **Going to the next session** is a command (`attach --next`), never a key while attached: a third intercepted key would break principle 2.
- **Phones** use SSH, or the agent's own remote feature that the user chooses. A vendor's relay is the agent's feature, not ours: it needs explicit allow rules and a warning in the docs.
- **A one-step Claude sign-in and `secret set`** keep secrets in the user's own keychain, never in our files and never on a host. This does not break principle 5, because the tool stores nothing of its own. Signing in on a host needs its own record, as 0059 did.
- **Upgrade** downloads a verified release only when the user asks ([0017](0017-release-signatures.md)). The tool never checks for updates by itself.
- **Diagnostics** print a block that the user can paste. Nothing is uploaded.

The features that the research saw but would break a principle are not built: public preview URLs, predictive local echo, switching sessions while attached, a web client or relay of ours, and telemetry.

## Consequences

- Good, because the daily loop closes its gaps without giving up what the tool does better.
- Good, because each proposal is small: 13 are days of work, 4 are one or two weeks, and one is longer.
- Bad, because the work adds commands and flags, which the grammar of 0033 must fit (verbs at the top only for sessions, one meaning for each flag).
- Bad, because running setup inside microVMs needs the image's tools, so a repository whose setup needs more must name an image.
