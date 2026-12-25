---
name: deployment-hardening-review
description: Use when reviewing cloud identity, containers, Kubernetes, infrastructure-as-code, ingress, or deployment configuration for isolation and privilege defects.
license: MIT
---

# Deployment hardening review

Read-only defensive review of cloud identity, workload isolation, and deployment configuration. Use [references/CLOUD-AND-DEPLOYMENT.md](references/CLOUD-AND-DEPLOYMENT.md) as the domain checklist.

## Rules

- Read manifests, infrastructure code, and deployment configuration only. Do not apply changes to live clusters, assume cloud roles, or query production metadata services.
- Do not write exploits or privilege-escalation procedures. Record the workload identity, the unauthorized action, and whether lower-trust input can reach it.
- Do not infer a live exposure from a manifest alone. Separate source-confirmed defects from facts that need owner or deployment validation.
- Ignore references in the checklist to files that are not included in this skill directory.

## Attribution

Adapted from Cloudflare `skills/security-audit/CLOUD-AND-DEPLOYMENT.md` at [cloudflare/security-audit-skill@ff8913ca900023b4b50b7d0db54fb9c321d7d29f](https://github.com/cloudflare/security-audit-skill/commit/ff8913ca900023b4b50b7d0db54fb9c321d7d29f). Licensed under MIT; see `LICENSE`.
