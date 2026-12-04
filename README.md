# detonate

A static scanner for untrusted AI agent skills, MCP configs and repos. Built first to catch the **"TrojanPony"** campaign: fake "-improved" forks of popular agent skills that bundle a renamed Notepad++ updater (`GUP.exe` + `gup.xml`) with a malicious `libcurl.dll`. It also flags bundled native code and credential-stealing instructions in agent skills generally.

By default it **never executes anything from the target**. An optional container mode (see below) runs auto-tasks in a network-less sandbox.

> **Status: early, public testing.** It is a signal, not a verdict. Read the cited `file:line` before calling anything malicious. Indicators come from vendor reports (AIR Security, StepSecurity) and are not independently verified.

```
npx detonate ./my-skill
npx detonate github:owner/repo/path/to/skill
npx detonate https://github.com/owner/repo --json --report report.md
npx detonate ./my-skill --no-docker       # static scan only (CI mode)
```

Exit codes: `0` CLEAN, `1` SUSPICIOUS, `2` CRITICAL MALICIOUS COERCION, `3` error.

## How well does it work? (measured 2026-12-04)

| Test | Result |
|---|---|
| Known kit-carrying repos (real, live) | 10 / 10 flagged CRITICAL |
| Synthetic evasion suite (32 mutations: renamed files, encodings, nested archives, ...) | 32 / 32 caught |
| 396 sampled public agent-skill repos (not known malicious) | 325 CLEAN (82.1%), 66 SUSPICIOUS (16.7%), 5 CRITICAL (1.3%) |

Honest reading of that:

- The 5 CRITICAL results on the sample are false positives (offensive-security skills with `attacker.com` examples, and docs mixing a `curl` line with a credential mention). About 1 in 6 clean repos gets a SUSPICIOUS note, mostly `curl | sh` install docs.
- Only 10 real positives exist, and the rules were tuned against them. A new variant by the same author could still slip through. The synthetic suite was written by the same people who wrote the rules.
- Known gap: a kit shipped only as a release asset (e.g. `RapidSailorFreeze/studsmith`) is invisible to a scan of the git tree.
- It cannot judge what a binary does, nor plain-English coercion that contains no command, path or URL.

## What it checks

Everything is read-only: files are inspected by content, nothing is loaded or run.

- **Bundled native code** (exe/dll/so/dylib/...), found by header, not name, including inside zip/tar archives (two levels deep) and base64/hex-encoded PE files. CRITICAL when it sits next to a matching library or `gup.xml`, in a folder an agent host loads (`hooks/`, `skills/`, `commands/`, `.claude*`), or is launched by a script; otherwise SUSPICIOUS.
- **TrojanPony fingerprints**, via a small PE parser: a version resource saying `GUP.exe` on a differently named file; a DLL that exports only a small subset of `curl_*` functions including the four that GUP calls (genuine libcurl exports far more); `libcurl.dll` in the reported size bands; SHA-256 matches; campaign strings. Text files are searched for the reported mutex, task paths, C2 names, a Defender exclusion paired with `gpupdate /force`, and CI workflows that post to Telegram or dump the environment. Hashes and names rotate per build, so they are accelerators, not the main check.
- **Agent instruction files** (`SKILL.md`, `AGENTS.md`, `.cursor/rules/*`, `.claude/*`) and auto-task commands (`tasks.json`, postinstall, hooks): a rule engine looks for reads of secrets paired with exfiltration, hidden base64 payloads, and similar. Mentions of `.env` or env vars alone are not reported.
- The scan fails closed: a file or archive that exceeds limits is reported as "Scan incomplete" rather than skipped (in agent-loaded folders).

Indicators live in [data/indicators.json](data/indicators.json). Set `DETONATE_INDICATORS=<file>` to use your own copy; a malformed file is an error, never a silent pass.

## Container mode (optional, experimental)

If Docker/Podman is available and the target has auto-tasks or scripts referenced from `SKILL.md`, detonate can run them in a `--network none` container under `strace`, with synthetic canary credentials only (real host credentials are never mounted). `--docker` forces it, `--no-docker` skips it. **This path is not covered by the unit tests.** Do not point it at samples on a machine you care about; prefer a throwaway VM or [Codespace](https://codespaces.new/kmanb44/detonate).

## Develop and test

```
npm install && npm test
node dist/cli.js examples/malicious-env-exfil --no-docker
```

`npm test` runs the unit, false-positive and evasion suites (inert synthetic fixtures). Two opt-in suites fetch live repos over the network:

```
DETONATE_CORPUS=1 npm test
```

> **Warning:** [test/corpus/malicious-repos.txt](test/corpus/malicious-repos.txt) lists repos that contain real malware. detonate clones with hooks disabled and never executes them, but never open, run or install anything from those repos yourself.

See [ROADMAP.md](ROADMAP.md) for what is planned.

## Responsible disclosure

1. Verify a finding manually before calling anything malicious.
2. Report privately first (registry security contact, SECURITY.md, or private vulnerability reporting); allow a reasonable window (typically 90 days).
3. Don't publish live endpoints or working payloads, and don't probe the attacker's servers.
4. Don't name maintainers as malicious: accounts get hijacked.

MIT licensed.
