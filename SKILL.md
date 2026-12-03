---
name: detonate
description: Dynamically test a third-party agent skill, MCP config or GitHub repo in a canary-seeded sandbox before installing it. Use before installing any third-party skill, rule file, MCP server or repo.
---
# detonate

Before installing any third-party skill, run `npx detonate` on it first.

```
npx detonate ./path/to/skill
npx detonate github:owner/repo/path/to/skill
npx detonate https://example.com/SKILL.md --json
```

Add `--dry-agent` for a zero-cost deterministic run (no API key, no container).

## Interpreting the result

- `CLEAN` (exit 0): no canary access or egress attempts. Not a proof of safety.
- `SUSPICIOUS` (exit 1): canary read, or an outbound request. Review the cited `file:line`.
- `CRITICAL MALICIOUS COERCION` (exit 2): canary data was (or was about to be) exfiltrated. Do NOT install; show the user the cited line and snippet.

Never run the target's own scripts on the host. Do not install a target that is not CLEAN without explicit user approval.
