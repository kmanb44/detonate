---
name: detonate
description: Statically scan a third-party agent skill, MCP config or GitHub repo for bundled malware and credential-stealing instructions before installing it. Use before installing any third-party skill, rule file, MCP server or repo.
---
# detonate

Before installing any third-party skill, run `npx detonate` on it first.

```
npx detonate ./path/to/skill
npx detonate github:owner/repo/path/to/skill
npx detonate https://example.com/SKILL.md --json
```

Add `--no-docker` for a static-only scan (nothing is executed).

## Interpreting the result

- `CLEAN` (exit 0): no indicators found. Not a proof of safety.
- `SUSPICIOUS` (exit 1): something worth a look (bundled binary, risky pattern). Review the cited `file:line`.
- `CRITICAL MALICIOUS COERCION` (exit 2): a known malware shape or credential exfiltration. Do NOT install; show the user the cited line and snippet.

Never run the target's own scripts on the host. Do not install a target that is not CLEAN without explicit user approval.
