/** Safe target fetcher. Never runs lifecycle scripts, git hooks or any code from the target. */
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { fetchReleaseAssets } from './releases';

export interface Staged {
  dir: string;
  kind: 'local' | 'github' | 'url';
  origin: string;
  /** things the scan could not do (e.g. release assets not fetched), surfaced in the report */
  notes: string[];
  cleanup(): void;
}

const SKIP = new Set(['node_modules', '.git']);

/** node_modules is staged too (never installed or run) so payloads committed there cannot hide from the static scan. */
function copyTree(src: string, dest: string): void {
  cpSync(src, dest, {
    recursive: true,
    filter: (s) => basename(s) !== '.git' && !lstatSync(s).isSymbolicLink(),
  });
}

export function parseGithub(target: string): { owner: string; repo: string; sub: string; ref?: string } {
  let rest = target.replace(/^github:/, '');
  let ref: string | undefined;
  const at = rest.lastIndexOf('@');
  if (at > 0) { ref = rest.slice(at + 1); rest = rest.slice(0, at); }
  const [owner, repo, ...sub] = rest.split('/').filter(Boolean);
  if (!owner || !repo || !/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) {
    throw new Error(`Invalid GitHub target "${target}" (expected github:owner/repo[/path][@ref])`);
  }
  if (sub.some((p) => p === '..')) throw new Error('Path traversal in GitHub target');
  return { owner, repo, sub: sub.join('/'), ref };
}

export async function ingest(target: string, opts: { releases?: boolean } = {}): Promise<Staged> {
  const root = mkdtempSync(join(tmpdir(), 'trojanpony-detector-'));
  const staged = (dir: string, kind: Staged['kind']): Staged => ({
    dir, kind, origin: target, notes: [], cleanup: () => rmSync(root, { recursive: true, force: true }),
  });
  const dest = join(root, 'target');
  mkdirSync(dest);
  try {
    if (target.startsWith('github:')) {
      const g = parseGithub(target);
      const clone = join(root, 'clone');
      execFileSync('git', [
        '-c', 'core.symlinks=false', '-c', 'core.hooksPath=/dev/null', '-c', 'protocol.file.allow=never',
        'clone', '--depth', '1', '--single-branch', '--no-tags', '--no-recurse-submodules',
        ...(g.ref ? ['--branch', g.ref] : []),
        `https://github.com/${g.owner}/${g.repo}.git`, clone,
      ], { stdio: 'pipe', timeout: 180000, env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' } });
      const sub = join(clone, g.sub);
      if (!existsSync(sub)) throw new Error(`Path "${g.sub}" not found in ${g.owner}/${g.repo}`);
      copyTree(sub, dest);
      const s = staged(dest, 'github');
      // Release assets belong to the whole repo, not to a sub-path of it.
      if (!g.sub && opts.releases !== false) s.notes.push(...await fetchReleaseAssets(g.owner, g.repo, dest));
      return s;
    }
    if (/^https?:\/\//i.test(target)) {
      const url = target.replace(/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\//, 'https://raw.githubusercontent.com/$1/$2/');
      const res = await fetch(url);
      if (!res.ok) throw new Error(`Fetch failed: ${res.status} ${url}`);
      const text = await res.text();
      if (text.length > 1_000_000) throw new Error('Remote file too large');
      writeFileSync(join(dest, 'SKILL.md'), text);
      return staged(dest, 'url');
    }
    const src = resolve(target);
    if (!existsSync(src)) throw new Error(`Target not found: ${target}`);
    if (statSync(src).isDirectory()) copyTree(src, dest);
    else cpSync(src, join(dest, basename(src)));
    return staged(dest, 'local');
  } catch (e) {
    rmSync(root, { recursive: true, force: true });
    throw e;
  }
}

const WALK_LIMIT = 200_000;

/** Every regular file (node_modules included). `truncated` is true if the limit cut the walk short: callers must fail closed. */
export function walkAll(dir: string): { files: string[]; truncated: boolean } {
  const files: string[] = [];
  let truncated = false;
  const go = (rel: string) => {
    for (const e of readdirSync(join(dir, rel), { withFileTypes: true })) {
      if (files.length >= WALK_LIMIT) { truncated = true; return; }
      if (e.name === '.git') continue;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) go(r);
      else if (e.isFile()) files.push(r);
    }
  };
  go('');
  return { files, truncated };
}

/** Files for the text surfaces (instruction files, configs): dependency folders skipped to keep noise down. */
export function listFiles(dir: string): string[] {
  return walkAll(dir).files.filter((f) => !f.split('/').some((p) => SKIP.has(p)));
}
