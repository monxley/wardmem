---
name: web-protocol-auth-review
description: Use when reviewing HTTP parsing, caching, sessions, OAuth, JWT, cookies, or other web authentication and protocol boundaries.
license: MIT
---

# Web protocol and authentication review

Read-only defensive review of HTTP and identity boundaries. Use [references/WEB-PROTOCOL-AND-AUTH.md](references/WEB-PROTOCOL-AND-AUTH.md) as the domain checklist.

## Rules

- Read source, configuration, and documentation only. Do not send crafted requests to live services, steal credentials, or bypass authentication.
- Do not write exploits or request-smuggling payloads. Record the two interpretations of a request, the missing credential binding, or the accepted invalid identity.
- For every credential, find signature or secret verification and the bindings required for its role: issuer, audience, origin, session, principal, resource, expiry, and one-time state.
- Ignore references in the checklist to files that are not included in this skill directory.

## Attribution

Adapted from Cloudflare `skills/security-audit/WEB-PROTOCOL-AND-AUTH.md` at [cloudflare/security-audit-skill@ff8913ca900023b4b50b7d0db54fb9c321d7d29f](https://github.com/cloudflare/security-audit-skill/commit/ff8913ca900023b4b50b7d0db54fb9c321d7d29f). Licensed under MIT; see `LICENSE`.
