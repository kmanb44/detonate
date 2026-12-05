import { scanBinaries } from './binaries';
import { ingest } from './ingest';
import { scanIocs } from './iocs';
import { RELEASE_DIR } from './releases';
import type { Finding, Report, Verdict } from './types';

export const VERSION = '0.3.0';

/** Stages the target (nothing from it is executed) and looks only for TrojanPony campaign indicators. */
export async function scan(target: string, log: (m: string) => void = () => {}, opts: { releases?: boolean } = {}): Promise<Report> {
  const startedAt = new Date().toISOString();
  log('Staging target (nothing is executed; recent GitHub release assets are downloaded and read, not run)');
  const staged = await ingest(target, opts);
  try {
    const bin = scanBinaries(staged.dir);
    log(`Scanned ${bin.scanned} files; ${bin.findings.length} bundled binar${bin.findings.length === 1 ? 'y' : 'ies'} of interest`);
    const findings: Finding[] = bin.findings.map((b) => ({
      severity: b.severity,
      title: b.severity === 'critical' ? 'TrojanPony kit indicator' : 'Possible TrojanPony indicator',
      detail: `${b.format} ${b.rel} (${b.size} bytes): ${b.reasons.join('; ')}`,
      source: b.ref ?? { file: b.rel, line: 1, snippet: `${b.format}, ${b.size} bytes (not executed)` },
    }));
    for (const f of scanIocs(staged.dir)) {
      findings.push({ severity: f.severity, title: f.title, detail: `${f.rel}:${f.line}: ${f.detail}`, source: { file: f.rel, line: f.line, snippet: f.snippet } });
    }
    // Fail closed: a walk that was cut short is reported, never silently treated as clean.
    if (bin.truncated) findings.push({ severity: 'suspicious', title: 'Scan incomplete', detail: 'Target has too many files; the file walk was cut short, so some files were NOT scanned' });

    // one finding per (severity, title, detail, file); repeats are counted
    // Release assets repeat across versions and architectures, so those collapse to one finding per distinct signal.
    const inReleases = (f: Finding) => !!f.source?.file.startsWith(`${RELEASE_DIR}/`);
    const norm = (f: Finding) => f.detail.replace(/\.release-assets\/\S+/g, '<release asset>').replace(/\(\d+ bytes\)/, '');
    const seen = new Map<string, { f: Finding; n: number }>();
    const unique: Finding[] = [];
    for (const f of findings) {
      const k = inReleases(f) ? `${f.severity}|${f.title}|${norm(f)}|release` : `${f.severity}|${f.title}|${f.detail}|${f.source?.file}`;
      const prev = seen.get(k);
      if (prev) { prev.n++; continue; }
      seen.set(k, { f, n: 1 });
      unique.push(f);
    }
    for (const { f, n } of seen.values()) if (n > 1) f.detail += ` (+${n - 1} more ${inReleases(f) ? 'across release assets' : `in ${f.source?.file ?? 'this target'}`})`;
    unique.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === 'critical' ? -1 : 1));

    const verdict: Verdict = unique.some((f) => f.severity === 'critical') ? 'LIKELY TROJANPONY' : unique.length ? 'SUSPICIOUS' : 'CLEAN';
    return { tool: 'trojanpony-detector', version: VERSION, target, startedAt, verdict, findings: unique, notes: staged.notes };
  } finally {
    staged.cleanup();
  }
}
