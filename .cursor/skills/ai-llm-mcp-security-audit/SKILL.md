---
name: ai-llm-mcp-security-audit
description: Use when reviewing LLM, RAG, agent, memory, or MCP code for prompt-injection, tool-authority, context-isolation, and output-handling defects.
license: MIT
---

# AI, LLM, and MCP security audit

Read-only defensive review of model-facing trust boundaries. Use [references/AI-AND-LLM.md](references/AI-AND-LLM.md) as the domain checklist.

## Rules

- Read source, configuration, and documentation only. Do not execute the target, call live model or MCP endpoints, or send untrusted content to production systems.
- Do not write exploits, payloads, or attack procedures. Record the missing control, the affected principal, and the code path.
- Treat model output, retrieved documents, memory, tool descriptions, and MCP responses as untrusted input.
- Report a finding only when a deterministic boundary fails: content reaches another principal, invokes authority the requester lacks, discloses data they cannot read, or drives a sink they cannot reach directly.
- Ignore references in the checklist to files that are not included in this skill directory.

## Attribution

Adapted from Cloudflare `skills/security-audit/AI-AND-LLM.md` at [cloudflare/security-audit-skill@ff8913ca900023b4b50b7d0db54fb9c321d7d29f](https://github.com/cloudflare/security-audit-skill/commit/ff8913ca900023b4b50b7d0db54fb9c321d7d29f). Licensed under MIT; see `LICENSE`.
