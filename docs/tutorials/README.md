# Tutorials

Learn by doing, start to finish. Each tutorial walks through one complete workflow with diagrams, real output from the current build, and terminal recordings.

Start with **Getting started** if you are new, then follow the rest in order or jump to the workflow you need.

| Tutorial | Time | What you will do |
| --- | --- | --- |
| [Getting started](getting-started.md) | 5 min | Install the client, connect a Linux host, start a walled session, detach, come back, run a command and clean up |
| [Run a sandboxed agent with keys through the gateway](sandboxed-agent.md) | 10 min | Wire a Claude or ChatGPT subscription outside the sandbox so no real token enters the wall, verify the gateway policy, and run an agent |
| [Move files in and out, and pull work back](files-and-pull.md) | 10 min | Seed a local git repository into a sandbox, copy files both ways with `cp`, pull commits home as a verified git bundle and inspect the diff |
| [Use simstim run from a git folder](claude-as-local.md) | 5 min | Run Claude Code from any project folder as if it were local, re-attach automatically, forward dev servers to `127.0.0.1` and pull on detach |
| [Use a Mac as a host](mac-as-a-host.md) | 10 min | Turn an Apple silicon Mac into a local Linux host in one command with `host add --local`, check its pinned Lima VM and run walled sessions |
| [Your first cloud host](first-cloud-host.md) | 20 min | Rent a small Linux VPS, create a regular user, connect it, get phone alerts while your laptop is shut and pull the branch home |
