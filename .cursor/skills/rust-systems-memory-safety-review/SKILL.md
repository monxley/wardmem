---
name: rust-systems-memory-safety-review
description: Use when reviewing Rust unsafe, FFI, C/C++, parsers, or native systems code for memory-safety, lifetime, and binary-boundary defects.
license: MIT
---

# Rust and systems memory-safety review

Read-only defensive review of memory-safety and native-boundary code. Use [references/MEMORY-SAFETY-AND-BINARY.md](references/MEMORY-SAFETY-AND-BINARY.md) as the domain checklist.

## Rules

- Read source, configuration, and documentation only. Do not compile untrusted code, attach a debugger to a live process, or run fuzzers against production targets.
- Do not write exploits, shellcode, or post-corruption techniques. Record the violated invariant, the untrusted input, and the observable defect.
- Re-derive bounds and lifetimes from attacker-controlled inputs and all callers. A panic or crash is a finding only when a realistic untrusted input can reach it.
- Ignore references in the checklist to files that are not included in this skill directory.

## Attribution

Adapted from Cloudflare `skills/security-audit/MEMORY-SAFETY-AND-BINARY.md` at [cloudflare/security-audit-skill@ff8913ca900023b4b50b7d0db54fb9c321d7d29f](https://github.com/cloudflare/security-audit-skill/commit/ff8913ca900023b4b50b7d0db54fb9c321d7d29f). Licensed under MIT; see `LICENSE`.
