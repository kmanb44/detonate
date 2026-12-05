import type { Report } from './types';

export function renderTerminal(r: Report, color: boolean): string {
  const c = (code: string, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const banner = r.verdict === 'CLEAN' ? '42;30;1' : r.verdict === 'SUSPICIOUS' ? '43;30;1' : '41;97;1';
  const out: string[] = ['', c(banner, ` ${r.verdict} `), '', `${c('1', 'target')}  ${r.target}`, ''];
  if (!r.findings.length) out.push(c('32', 'No TrojanPony indicators found.'));
  for (const f of r.findings) {
    out.push(`${f.severity === 'critical' ? c('31;1', '[CRITICAL]') : c('33;1', '[SUSPICIOUS]')} ${f.title}`);
    out.push(`  ${f.detail}`);
    if (f.source) out.push(`  ${c('36', `${f.source.file}:line ${f.source.line}`)}`, `  > ${c('2', f.source.snippet)}`);
  }
  r.notes.forEach((n) => out.push('', c('33', `note: ${n}`)));
  return out.join('\n') + '\n';
}

export function renderMarkdown(r: Report): string {
  const icon = r.verdict === 'CLEAN' ? '🟢' : r.verdict === 'SUSPICIOUS' ? '🟡' : '🔴';
  const L = [`# ${icon} trojanpony-detector: ${r.verdict}`, '', `- **Target:** \`${r.target}\``, `- **Scanned:** ${r.startedAt}`, ''];
  if (!r.findings.length) L.push('No TrojanPony indicators found.', '');
  for (const f of r.findings) {
    L.push(`## ${f.severity.toUpperCase()}: ${f.title}`, '', f.detail, '');
    if (f.source) L.push(`**Where:** \`${f.source.file}:${f.source.line}\``, '', '```', f.source.snippet, '```', '');
  }
  L.push(`_trojanpony-detector ${r.version}: a signal, not a verdict. Nothing from the target was executed._`);
  return L.join('\n') + '\n';
}
