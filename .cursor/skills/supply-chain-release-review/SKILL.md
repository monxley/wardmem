---
name: supply-chain-release-review
description: Use when reviewing dependency resolution, CI, artifact provenance, signing, or release and update paths for supply-chain trust failures.
license: MIT
---

# Supply-chain and release review

Read-only defensive review of build, dependency, and release trust handoffs. Use [references/SUPPLY-CHAIN-AND-RELEASE.md](references/SUPPLY-CHAIN-AND-RELEASE.md) as the domain checklist.

## Rules

- Read source, lockfiles, workflow files, and release configuration only. Do not publish packages, mutate registries, or run untrusted install or release scripts.
- Do not write exploits or CI attack procedures. Record who can influence an input, which build consumes it, and what execution or release boundary follows.
- Treat CI configuration as authorization code: identify the triggering event, whose code runs, which secrets exist, and what the job may publish or mutate.
- Ignore references in the checklist to files that are not included in this skill directory.

## Attribution

Adapted from Cloudflare `skills/security-audit/SUPPLY-CHAIN-AND-RELEASE.md` at [cloudflare/security-audit-skill@ff8913ca900023b4b50b7d0db54fb9c321d7d29f](https://github.com/cloudflare/security-audit-skill/commit/ff8913ca900023b4b50b7d0db54fb9c321d7d29f). Licensed under MIT; see `LICENSE`.
