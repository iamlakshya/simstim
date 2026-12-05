---
status: accepted
date: 2026-11-28
---

# 0060 Full network by default: the session is the boundary

Replaces the default preset of [isolation spec 8.3](../isolation-spec.md#83-configtoml) (`balanced`) and the default list of refused ranges of [7.2](../isolation-spec.md#72-network). Keeps [0057](0057-model-gateway-route.md) as it is.

## Context

Walls are on by default ([P2.10](../isolation-plan.md)). Each walled session also started with the `balanced` network preset: its agent's own hosts, package registries and code hosts, and nothing else. Agents then failed on ordinary work, such as fetching a page, calling an API, cloning from a smaller git host or reaching a service on the owner's own network. Each failure needed a grant.

The owner wants each sandbox to have full network access by default. A sandbox is bounded by its own session and runtime: it cannot see the host, other sessions or what they do.

## Options

1. Keep `balanced` as the default, and grant hosts as agents ask for them.
2. Make `open` the default: every public host on any port. Keep the private network refused.
3. Make full network the default: every public host on any port and the local network. Still refuse the paths out of the session's own boundary.

## Decision

Option 3. The session, not the network, is the boundary.

A new walled session gets the `open` preset with the local network allowed. These stay refused in every preset, because they would let a session reach past its own session and runtime:

- the host's loopback addresses (`127.0.0.0/8`, `::1`) and every address of the host's own interfaces, so that a session cannot reach the host's services or another session through the host
- link-local addresses and cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), which hand out the host's own credentials
- the unspecified, multicast and broadcast ranges, and the range that the egress process uses for synthetic DNS
- direct connections to model API hosts, which still go through the model gateway so that keys and logins stay outside the sandbox ([0057](0057-model-gateway-route.md))

Sessions stay apart as they are built: each sandbox has its own filesystem view, home, process, IPC and network namespaces, and nothing listens on the host's network. A user who wants less sets `sandbox.preset = "balanced"` or `"locked"` in any layer, or `network.lan = false` to refuse the local network.

## Consequences

- Good, because agents work on ordinary tasks without grants, and the boundary that matters, one session from the host and from other sessions, is unchanged.
- Good, because the stricter presets stay one setting away, and a repository's own file may still tighten them (spec 18.2).
- Bad, because an agent that is tricked can now send data to any host, and reach devices on the owner's local network. The docs must say so plainly, and name the setting that narrows it.
- Bad, because the refused list of the host's own addresses must follow the host's interfaces as they change.
