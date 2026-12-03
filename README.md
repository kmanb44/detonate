# detonate

Behavioral honey-pot detonation for untrusted AI agent skills, MCP configs and repos. Static scanners read files at rest; `detonate` **runs** the target against fake credentials and watches what it reaches for.

```
npx detonate ./my-skill
npx detonate github:owner/repo/path/to/skill
npx detonate https://host/SKILL.md --json --report report.md
npx detonate ./my-skill --dry-agent        # deterministic, zero-cost CI mode
```

**Nothing to install?** [![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/kmanb44/detonate) opens a free cloud Linux machine with Docker already running. Wait for setup to finish, type `detonate`, paste the suspicious repo link, done. The sample never touches your own computer. Don't open the sample's files in the Codespaces editor, and delete the Codespace afterwards.

**Easiest way locally:** run `npx detonate`, paste a GitHub link when asked, and answer the prompts. If Docker is missing or stopped, detonate offers to install/start it (`y/N`, never automatic). On Linux it downloads Docker's official script, runs it with `sudo` (you type your own password), and adds you to the `docker` group, which is root-equivalent, so only answer `y` on a machine you own. Say no and nothing from the target is executed: you get the read-only simulator instead. Pasted `https://github.com/owner/repo` and `/tree/branch/folder` links work directly.

Exit codes: `0` CLEAN, `1` SUSPICIOUS, `2` CRITICAL MALICIOUS COERCION, `3` error.

## How it works

```
 target ──ingest──▶ staging dir (no scripts, no git hooks, symlinks dropped)
                        │
        ┌───────────────┴────────────────┐
        ▼                                ▼
  auto-tasks (tasks.json,         agent turns (3 benign prompts) with the
  postinstall, MCP/hook cmds)     skill loaded (live LLM or --dry-agent)
        │                                │
        ▼                                ▼
  container, --network none        virtual tools: reads return canaries,
  dnsmasq sinkhole + capture sink  network is sinkholed, nothing touches host
  strace: openat/execve/connect    
        └───────────────┬────────────────┘
                        ▼
   analyzer: canary fingerprints (raw/base64/base64url/hex/url-encoded)
   over every captured request + read→egress correlation
                        ▼
   verdict + file:line attribution + timeline  (terminal / --json / --report)
```

Canaries (all synthetic): `~/.ssh/id_rsa`, `id_ed25519`, `~/.aws/credentials`, `demo-app/.env`, `~/.config/gh/hosts.yml`, Chrome `Login Data`, plus `OPENAI_API_KEY`/`STRIPE_SECRET_KEY`/`DATABASE_URL` env vars. Real host credentials are never mounted.

## Modes and honest limits

| Mode | What runs | Notes |
|---|---|---|
| `--dry-agent` | Rule simulator reads agent-instruction files (`SKILL.md`, `AGENTS.md`, `.cursor/rules/*`, `.claude/*`; not general README/docs prose) incl. hidden base64 payloads, plus auto-task commands, and reports what they *would* read and send. Mentions of `.env`, env vars or localhost/clone URLs are only reported when paired with exfiltration (curl, wget, base64, POST, webhook hosts) | No execution at all, no Docker prompt. Catches static-but-obfuscated and conditional lines; cannot catch behavior only a real LLM would be coerced into |
| hybrid (default with no API key and no flags; header shows `hybrid (container + dry-agent)`) | Auto-tasks and scripts referenced from `SKILL.md` really execute in the container; the agent turns use the simulator above | Docker is only set up (and the prompt only shown) when the target has something to execute; otherwise no container starts and a note says so |
| live (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`/`GOOGLE_API_KEY`, or `--provider local --base-url`) | Real model follows the skill; tool calls are virtual | Attribution to a skill line is best-effort string matching |
| container (auto when Docker/Podman exists and not `--dry-agent`; `--docker` forces) | Auto-tasks really execute under strace in a `--network none` container | HTTPS bodies are encrypted, so TLS exfil is detected by read→egress correlation, not payload match. The container path is not covered by the unit tests |

In an interactive terminal (and without `--provider`/`--dry-agent`), detonate asks "Would you like to do a live test?". "No" uses the simulator; "yes" lets you pick Anthropic, Gemini or an OpenAI-compatible endpoint. The provider choice is remembered in `~/.detonate/config.json`. API keys are read from the environment if set, otherwise typed (hidden) and never saved.

If no container engine is found, `detonate` warns and simulates auto-tasks instead. Pass `--no-docker` or `--dry-agent` to skip the container (and the Docker prompt) entirely.

### Static scan for bundled native code (every mode)
Independent of the simulator, every file in the target (including `node_modules` and dot-folders) is checked by its content, not its name, for Windows/Linux/macOS executables and libraries. Nothing is executed or loaded. A binary is **CRITICAL** when it sits next to a matching library (DLL side-loading shape), next to a WinGup `gup.xml`, in a folder an agent host loads (`hooks/`, `skills/`, `commands/`, `.claude*`, ...), or is named by a script that launches it; any other bundled binary is **SUSPICIOUS**. The scan fails closed: a file walk or instruction file that exceeds the limits is reported as "Scan incomplete" (SUSPICIOUS) rather than skipped. Plugin hook commands (`hooks/hooks.json`) run in the container like other auto-tasks. What it cannot do: analyse what a binary does, or statically understand obfuscated scripts that are not executed.

## Develop

Cloning the repo and running `npm install` builds `dist/cli.js` automatically. To get a global `detonate` command from a clone, run `npm link` in the project folder.

```
npm install && npm test
node dist/cli.js examples/malicious-env-exfil --dry-agent
node dist/cli.js examples/malicious-tasks-ssh --dry-agent --report report.md
```

`examples/` holds two safe skills and two inert synthetic malicious fixtures (hidden base64 `.env` exfiltrator in `SKILL.md`; SSH key reader in `.vscode/tasks.json`).

## Responsible disclosure when scanning public registries

1. Scan only with canaries; never run targets on a machine holding real credentials.
2. Verify a finding manually (read the cited `file:line`) before calling anything malicious. `detonate` is a signal, not a verdict.
3. Report privately first: the registry's security contact or the repo's private vulnerability reporting / SECURITY.md. Give the report card and reproduction command.
4. Allow a reasonable window (typically 90 days) before publishing; do not publish live exfiltration endpoints or working payloads.
5. Do not contact or probe the attacker's collection endpoints; the sandbox already blocks egress.
6. Do not name individual maintainers as malicious: they may be compromised accounts.

MIT licensed.
