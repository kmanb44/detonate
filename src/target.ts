import { existsSync } from 'node:fs';

/** Turns whatever a non-technical user pastes into a target string `ingest` understands. */

/**
 * Accepts: github:owner/repo[/path][@ref], https://github.com/owner/repo[.git],
 * https://github.com/owner/repo/tree/<ref>/<path>, owner/repo, local paths, raw URLs.
 * github.com/.../blob/... links are left alone (ingest fetches them as raw SKILL.md).
 */
export function normalizeTarget(input: string): string {
  let t = input.trim().replace(/^["']|["']$/g, '');
  if (!t) throw new Error('Nothing to scan: paste a GitHub link or a folder path.');
  if (t.startsWith('github:')) return t;

  const m = t.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(.*))?$/i);
  if (m) {
    const [, owner, repo, restRaw = ''] = m;
    const rest = restRaw.split(/[?#]/)[0].replace(/\/+$/, '');
    const parts = rest.split('/').filter(Boolean);
    if (parts[0] === 'blob') return t.startsWith('http') ? t : `https://${t}`;
    if (parts[0] === 'tree' && parts[1]) {
      // Branch names containing "/" are ambiguous in tree URLs; the first segment is taken as the ref.
      const sub = parts.slice(2).join('/');
      return `github:${owner}/${repo}${sub ? `/${sub}` : ''}@${parts[1]}`;
    }
    if (parts.length === 0) return `github:${owner}/${repo}`;
    throw new Error(`Unsupported GitHub link "${input}". Paste the repo's main page or a /tree/... folder link.`);
  }

  // bare "owner/repo", but a path that exists on disk always wins
  if (existsSync(t)) return t;
  if (/^[\w.-]+\/[\w.-]+$/.test(t) && !/^\.{1,2}\//.test(t)) return `github:${t}`;
  return t;
}
