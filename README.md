# trojanpony-detector

A quick triage check: **should I look harder at this repo before I install it?** It looks for one thing, the **"TrojanPony"** campaign: fake "-improved" forks of popular agent skills that bundle a renamed Notepad++ updater (`GUP.exe` + `gup.xml`) with a malicious `libcurl.dll`.

It is a hint, not a security product. It is **not** a general malware, prompt-injection or credential-theft scanner, and `CLEAN` says nothing about anything other than this campaign. It **never executes anything** from the target. For GitHub targets it also downloads the latest releases' assets (the kit is sometimes only there) and reads them as bytes.

> **Status: early, public testing.** Read the cited `file:line` before calling anything malicious. Indicators come from vendor reports (AIR Security, StepSecurity) and are not independently verified.

```
npx trojanpony-detector ./my-skill
npx trojanpony-detector github:owner/repo/path/to/skill
npx trojanpony-detector https://github.com/owner/repo --json --report report.md
npx trojanpony-detector owner/repo --no-releases    # git tree only, no release downloads
```

Exit codes: `0` CLEAN, `1` SUSPICIOUS, `2` LIKELY TROJANPONY, `3` error.

## How well does it work?

| Test | Result (v0.3.0, 2026-12-05) |
|---|---|
| Synthetic evasion suite (32 mutations of the kit: renamed files, encodings, nested archives, ...) | 32 / 32 flagged |
| Known kit-carrying repos (real, live) | 10 / 10 flagged LIKELY TROJANPONY; 2 PromptReel lures flagged via their README; the release-asset-only repo (studsmith) is flagged by scanning its release zips |
| 400 sampled public agent-skill repos (git tree; not verified clean) | 392 CLEAN, 3 SUSPICIOUS, 0 LIKELY TROJANPONY, 5 could not be cloned. The 3 are security-research repos: a base64 PE in a test fixture, a base64 PE in a pentest wiki page, and a red-team skill documenting a Defender exclusion |
| 84 Windows projects that ship .exe/.dll (WinMerge, Notepad++ plugins, OpenRGB, ...), with release assets | 84 CLEAN, 0 flagged, 3 could not be cloned. Release assets were fully scanned for 52 of the 84; for the other 32 some assets were too large or in a format it cannot open (the report says so) |
| Hand-picked clean repos that ship .exe/.dll (git-for-windows/build-extra, WinMerge, Chocolatey, UPX, SumatraPDF, x64dbg, Notepad++, WinGup, curl) | none LIKELY. Two false positives were found this way and fixed (a git basic-auth `base64` in a workflow; a libcurl size match). Notepad++ and WinGup show SUSPICIOUS because they really do bundle the Notepad++ updater |

About 480 clean repos were scanned in total with no `LIKELY` result, so the false-positive rate for `LIKELY` is probably under about 1% on repos like these (the "rule of three": zero hits in about 480 gives roughly 3/480 at 95% confidence). That is a loose bound from a convenience sample, not a measurement of the whole of GitHub.

- The rules were tuned against about 10 real positives. A new variant by the same author could still slip through, and the synthetic suite was written by the same people who wrote the rules.
- Release assets: only the latest 5 releases, assets up to 100 MB each (300 MB total); `7z`/`rar`/`xz`/`bz2` archives are not opened (a note says how many were skipped). Unauthenticated GitHub API calls are rate limited (60/hour): set `GITHUB_TOKEN` to scan many repos. If the API call fails you get a note, not a silent `CLEAN`.
- It cannot judge what an arbitrary binary does. By design it will not flag a bundled exe that has no library partner and no fingerprint, so a kit rebuilt without the DLL would be missed.
- A write-up that quotes the indicators will match them, including [data/indicators.json](data/indicators.json) in this repo.

## What it checks

Everything is read-only: files are inspected by content, nothing is loaded or run.

- **Bundled native code** (exe/dll/so/dylib/...), found by header, not name, including inside zip/tar archives (two levels deep) and base64/hex-encoded PE files. A lone exe or DLL is **not** reported, wherever it sits and whatever launches it. What is reported: **SUSPICIOUS** for a program next to a curl-shaped library (named `*curl*`, or exporting only `curl_*` functions), since real apps ship that too, a bundled unmodified `GUP.exe`, an encoded program, or an archive in an agent-loaded folder that cannot be listed; **LIKELY TROJANPONY** for `gup.xml` next to a program not named `gup.exe`, or any fingerprint below (including a renamed GUP.exe).
- **Release assets** (GitHub targets): zips and tarballs are unpacked safely (only native entries, sanitised paths) so the fingerprints below apply inside them.
- **TrojanPony fingerprints**, via a small PE parser: a version resource saying `GUP.exe` on a differently named file; a DLL that exports only a small subset of `curl_*` functions including the four that GUP calls (genuine libcurl exports far more); `libcurl.dll` in the reported size bands; SHA-256 matches; campaign strings. Text files are searched for the reported mutex, task paths, C2 names, a Defender exclusion paired with `gpupdate /force`, and CI workflows that post to Telegram or dump the environment. Hashes and names rotate per build, so they are accelerators, not the main check.
- The scan fails closed: a walk that is cut short or an archive that cannot be listed is reported rather than skipped.

Deliberately **not** checked (removed in v0.2.0): agent instruction files (`SKILL.md`, `AGENTS.md`, rules) for credential-theft or exfiltration wording, auto-task commands, and the optional container sandbox with canary credentials.

Indicators live in [data/indicators.json](data/indicators.json). Set `TROJANPONY_INDICATORS=<file>` to use your own copy; a malformed file is an error, never a silent pass.

## Develop and test

```
npm install && npm test
node dist/cli.js path/to/target
```

`npm test` runs the unit and evasion suites (inert synthetic fixtures). Two opt-in suites fetch live repos over the network:

```
TROJANPONY_CORPUS=1 npm test
```

> **Warning:** [test/corpus/malicious-repos.txt](test/corpus/malicious-repos.txt) lists repos that contain real malware. The detector clones with hooks disabled and never executes them, but never open, run or install anything from those repos yourself.

See [ROADMAP.md](ROADMAP.md) for what is planned.

## Responsible disclosure

1. Verify a finding manually before calling anything malicious.
2. Report privately first (registry security contact, SECURITY.md, or private vulnerability reporting); allow a reasonable window (typically 90 days).
3. Don't publish live endpoints or working payloads, and don't probe the attacker's servers.
4. Don't name maintainers as malicious: accounts get hijacked.

MIT licensed.
