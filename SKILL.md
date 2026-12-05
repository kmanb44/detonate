---
name: trojanpony-detector
description: Check a third-party agent skill or GitHub repo for the TrojanPony malware campaign (fake "-improved" forks bundling a renamed Notepad++ updater and a side-loaded libcurl.dll) before installing it. Use before installing a skill or repo from an unfamiliar fork.
---
# trojanpony-detector

Before installing a third-party skill or "-improved" fork, run `npx trojanpony-detector` on it first. It checks for this one campaign only; it is not a general malware or prompt-injection scanner. Nothing from the target is executed.

```
npx trojanpony-detector ./path/to/skill
npx trojanpony-detector github:owner/repo/path/to/skill
npx trojanpony-detector https://example.com/SKILL.md --json
```

## Interpreting the result

- `CLEAN` (exit 0): no TrojanPony indicators found. Not a proof of safety.
- `SUSPICIOUS` (exit 1): something worth a look (a weak indicator, an encoded program, an archive that could not be inspected). Review the cited `file:line`.
- `LIKELY TROJANPONY` (exit 2): the kit's shape or a known indicator. Do NOT install; show the user the cited line and snippet.

Never run the target's own scripts on the host. Do not install a target that is not CLEAN without explicit user approval.
