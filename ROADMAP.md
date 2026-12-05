# Roadmap: a TrojanPony detector people can rely on

Goal: a small static scanner that finds the TrojanPony kit (and the next campaign shaped like it) in repos, skills,
plugins and release assets, with published detection and false-positive rates. Nothing is executed.

Status legend: [x] done, [ ] planned. Items are in priority order within each phase.

## Phase 1: make the existing checks trustworthy
- [x] Static PE parser, IOC data, workflow exfil checks, 10-repo live corpus test (opt-in).
- [ ] Fix the "56 curl_* exports" rule. Real summer builds export 34 names; confirm what "56" counts (functions vs names,
      summer vs November builds) and replace the rule with what real files show.
- [ ] False-positive corpus: run the scanner over clean repos (agent skills, plugins, curl, Notepad++ tooling) and
      require zero CRITICAL results. Opt-in test, results recorded in the README with a date.
- [ ] Pin the corpus by commit SHA so it still resolves after the repos are cleaned up.
- [ ] Stop treating weak signals as findings: a README that merely names a C2 domain should not be CRITICAL.

## Phase 2: survive the next rebuild
- [ ] Move hashes, domains and names into a data file (`data/indicators.json`) updated independently of code.
- [ ] Rules based on stable shape, not names: renamed GUP via version info, libcurl.dll whose exports are all `curl_*`
      and far smaller or larger than a genuine build, exe launched by a bundled script.
- [x] Release assets: the latest 5 releases' assets are downloaded and scanned (zips unpacked safely, native entries only). 7z/rar/xz/bz2 are not opened (reported as a note).
- [x] Archives (zip) inside repos: list entries and apply the same trio rule.
- [ ] Linux / macOS variants: ELF/Mach-O next to a launcher script in an agent-loaded folder.
- [ ] Padded and packed DLLs: size-independent checks (export table, section layout, entropy once real samples are measured).

## Phase 3: where people run it
- [ ] GitHub Action and pre-commit hook; SARIF output for code scanning.
- [ ] Host check: `RuntimeBroker.exe` under ProgramData, the four task paths, the mutex, the two registry keys.
- [ ] Skills-registry check: scan a skill by its registry listing before install.

## Phase 4: trust and focus
- [x] Narrowed to TrojanPony only (v0.2.0): generic instruction rules, container sandbox and canaries removed; project renamed to trojanpony-detector.
- [ ] Minimal dependencies, no network except fetching the target, signed / provenance-attested npm releases.
- [ ] Publish detection rate and false-positive rate with every release; changelog for indicator updates.
- [ ] Contact AIR Security and StepSecurity for sample data we lack (exports, imphash, timestamps, fork census).

## Known limits (keep in the README)
- Indicators are vendor-reported; only the file hashes have been matched against real files.
- Cannot see payloads downloaded later, encrypted payloads, or builds that change shape.
- A write-up that quotes the indicators will match them.
