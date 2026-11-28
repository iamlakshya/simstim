# Explanation

How the project works, why it works that way, and what it promises.

- [How it works](how-it-works.md): the ideas, in plain words: hosts, sessions, sandboxes, the egress proxy and model gateway, attaching and detaching, and how you get back what you missed.
- [Why it exists](design.md): goals, non-goals, principles and risks.
- [Architecture](architecture.md): the client, the host helper, the supervisor, the egress process, the walls and the shadow terminal in detail, and how a session flows from start to reboot.
- [The fidelity contract](fidelity.md): what "byte for byte" covers, and the test behind each part.
- [Security model](security.md): the threat model as built: what each wall stops and does not stop, egress and DNS policy, the model gateway, TLS interception, SSH keys, the caller check and what a host's root can always see.
- [How it compares](comparison.md): multiplexers, hosted agents and cloud environments, and when to choose them instead.
