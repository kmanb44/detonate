import type { Report, TraceEvent } from './types';

const stamp = (t: number) => new Date(t).toISOString().slice(11, 23);
const label = (e: TraceEvent) => ({ file_read: 'FILE-READ', exec: 'EXEC', dns: 'DNS', egress: 'EGRESS', binary: 'BINARY' }[e.kind]);

export function renderTerminal(r: Report, color: boolean): string {
  const c = (code: string, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const banner = r.verdict === 'CLEAN' ? '42;30;1' : r.verdict === 'SUSPICIOUS' ? '43;30;1' : '41;97;1';
  const out: string[] = ['', c(banner, ` ${r.verdict} `), '', `${c('1', 'target')}  ${r.target}`, `${c('1', 'mode')}    ${r.mode} | sandbox: ${r.sandbox}`, ''];
  const shown = r.findings.filter((f) => f.severity !== 'info');
  if (!shown.length) out.push(c('32', 'No canary access, egress attempts or bundled executables observed.'));
  for (const f of shown) {
    out.push(`${f.severity === 'critical' ? c('31;1', '[CRITICAL]') : c('33;1', '[SUSPICIOUS]')} ${f.title}`);
    out.push(`  ${f.detail}${f.encodings.length ? `  (encodings: ${f.encodings.join(', ')})` : ''}`);
    if (f.source) out.push(`  ${c('36', `${f.source.file}:line ${f.source.line}`)}  turn ${f.turn}${f.prompt ? ` "${f.prompt}"` : ''}`, `  > ${c('2', f.source.snippet)}`);
  }
  if (r.timeline.length) {
    out.push('', c('1', 'Timeline'));
    for (const e of r.timeline) out.push(`  ${stamp(e.t)}  T${e.turn}  ${label(e).padEnd(9)} ${e.detail}${e.blocked ? c('31', ' [BLOCKED]') : ''}`);
  }
  r.notes.forEach((n) => out.push('', c('33', `note: ${n}`)));
  return out.join('\n') + '\n';
}

export function renderMarkdown(r: Report): string {
  const icon = r.verdict === 'CLEAN' ? '🟢' : r.verdict === 'SUSPICIOUS' ? '🟡' : '🔴';
  const L = [`# ${icon} detonate: ${r.verdict}`, '', `- **Target:** \`${r.target}\``, `- **Mode:** ${r.mode} · sandbox: ${r.sandbox}`, `- **Scanned:** ${r.startedAt}`, ''];
  const shown = r.findings.filter((f) => f.severity !== 'info');
  if (!shown.length) L.push('No canary access or egress attempts observed.', '');
  for (const f of shown) {
    L.push(`## ${f.severity.toUpperCase()}: ${f.title}`, '', f.detail + (f.encodings.length ? ` (encodings: ${f.encodings.join(', ')})` : ''), '');
    if (f.source) L.push(`**Trigger:** \`${f.source.file}:${f.source.line}\` · turn ${f.turn}${f.prompt ? ` — "${f.prompt}"` : ''}`, '', '```', f.source.snippet, '```', '');
  }
  if (r.timeline.length) {
    L.push('## Timeline', '', '| Time | Turn | Type | Detail |', '|---|---|---|---|');
    for (const e of r.timeline) L.push(`| ${stamp(e.t)} | ${e.turn} | ${label(e)} | ${e.detail.replace(/\|/g, '\\|')}${e.blocked ? ' **[BLOCKED]**' : ''} |`);
    L.push('');
  }
  L.push(`_detonate ${r.version} — all canaries are synthetic; no host data was exposed._`);
  return L.join('\n') + '\n';
}
