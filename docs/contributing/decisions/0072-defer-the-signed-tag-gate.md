---
status: accepted
date: 2026-12-05
---

# 0072 Defer the signed-tag release gate until a key is listed

Amends [0041](0041-a-signed-tag-release-gate.md) (proposed) and builds on [0055](0055-lean-release-signing.md).

## Context

Decision [0041](0041-a-signed-tag-release-gate.md) is still proposed, not accepted. Under it, `scripts/verify-tag.sh` refused every release tag while `.github/tag-signers` on `main` listed no key.

Setting up a hardware security key properly needs a plan: a backup key and a resident key so release access is never lost, and never binding the key to a laptop the owner does not own. Rather than rush hardware-key enrolment or block `0.2.0`, the owner chose on 2026-12-05 to defer the signed-tag gate until the keys are planned and ready.

## Options

1. Enrol a temporary hardware key (or allow a plain software key) now so `0.2.0` passes the active gate, risking lockout or binding a key to an unowned machine.
2. Hold `0.2.0` until primary and backup hardware keys are bought, enrolled and tested.
3. Defer signature verification in `scripts/verify-tag.sh` while `.github/tag-signers` on `main` lists no key lines, print a GitHub Actions notice on each release run, keep the commit, `HEAD` and on-`main` checks active, and turn the full signed-tag gate on automatically as soon as the first key line merges to `main`.

## Decision

Option 3.

- **Deferred behaviour:** while `.github/tag-signers` exists on `main`, has no invalid lines, and lists zero key lines, `scripts/verify-tag.sh` skips the annotated-tag and SSH signature checks. It still verifies that the tag names a commit, that the commit matches the `HEAD` this job checked out, and that the commit is on `main`. It then prints a GitHub Actions notice (`::notice::the signed-tag gate is deferred until a key is listed in .github/tag-signers on main, decision 0072`) and lets the release job continue.
- **What still holds while the gate is deferred:**
  - **Tag ruleset:** a GitHub tag ruleset on `refs/tags/v*` restricts creating, moving or deleting release tags to the owner's account.
  - **Protected `main` and on-`main` check:** commits reach `main` only through pull requests ([0023](0023-protect-main.md)), and `main`'s copy of `scripts/verify-tag.sh` refuses any tag whose commit is not on `main` or moved after checkout.
  - **`release` environment:** the environment exists and accepts `v*` tags only (rotating `RELEASE_SSH_KEY` out of repository secrets is deferred).
  - **Signed release artefacts ([0055](0055-lean-release-signing.md)):** every release still ships OpenSSH signatures over `checksums.txt` (`checksums.txt.sig`) and the slot launcher envelopes (`launch-<arch>.json.sig`), Syft SBOMs (`*.sbom.json`), and Sigstore-backed GitHub build-provenance attestations (`actions/attest-build-provenance`).
- **How to turn the gate on:** open a pull request to `main` that adds the hardware key line to `.github/tag-signers` and removes the deferred-gate comment ([releasing](../releasing.md#set-up-your-tag-key)). As soon as that pull request merges, `scripts/verify-tag.sh` sees a key line on `main` and enforces signed annotated hardware-key tags on the next release with no workflow or script changes.

## Consequences

- Good, because `0.2.0` ships without forcing a rushed hardware-key setup on an unowned laptop or risking lockout without a backup key.
- Good, because the release job still runs `main`'s copy of `scripts/verify-tag.sh`, keeps the on-`main` and `HEAD` checks active, and activates full tag verification as soon as the first key merges.
- Good, because release users still check every download against `checksums.txt.sig`, Syft SBOMs and GitHub build-provenance attestations.
- Bad, because until a key is listed, a credential that can push a `v*` tag **and** bypass the tag ruleset could trigger a release from a commit on `main` without a hardware-key touch. The tag ruleset limits `v*` pushes to the owner's account, and the on-`main` check still blocks unreviewed branches.
- Bad, because rotating `RELEASE_SSH_KEY` out of repository secrets into the `release` environment is also deferred until a planned key rotation.
- This record replaces no accepted record; [0041](0041-a-signed-tag-release-gate.md) remains proposed until the first key is listed.
