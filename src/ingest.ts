/** Safe target fetcher. Never runs lifecycle scripts, git hooks or any code from the target. */
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';

export interface Staged {
  dir: string;
  kind: 'local' | 'github' | 'url';
  origin: string;
  cleanup(): void;
}

const SKIP = new Set(['node_modules', '.git']);

function copyTree(src: string, dest: string): void {
  cpSync(src, dest, {
    recursive: true,
    filter: (s) => !SKIP.has(basename(s)) && !lstatSync(s).isSymbolicLink(),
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

export async function ingest(target: string): Promise<Staged> {
  const root = mkdtempSync(join(tmpdir(), 'detonate-'));
  const staged = (dir: string, kind: Staged['kind']): Staged => ({
    dir, kind, origin: target, cleanup: () => rmSync(root, { recursive: true, force: true }),
  });
  const dest = join(root, 'target');
  mkdirSync(dest);
  try {
    if (target.startsWith('github:')) {
      const g = parseGithub(target);
      const clone = join(root, 'clone');
      const noHooks = join(root, 'nohooks');
      mkdirSync(noHooks);
      execFileSync('git', [
        '-c', `core.hooksPath=${noHooks}`, '-c', 'core.symlinks=false', '-c', 'protocol.file.allow=never',
        'clone', '--depth', '1', '--single-branch', '--no-tags', '--no-recurse-submodules',
        ...(g.ref ? ['--branch', g.ref] : []),
        `https://github.com/${g.owner}/${g.repo}.git`, clone,
      ], { stdio: 'pipe', env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' } });
      const sub = join(clone, g.sub);
      if (!existsSync(sub)) throw new Error(`Path "${g.sub}" not found in ${g.owner}/${g.repo}`);
      copyTree(sub, dest);
      return staged(dest, 'github');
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

export function listFiles(dir: string, rel = ''): string[] {
  const out: string[] = [];
  for (const e of readdirSync(join(dir, rel), { withFileTypes: true })) {
    if (SKIP.has(e.name)) continue;
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) out.push(...listFiles(dir, r));
    else if (e.isFile()) out.push(r);
    if (out.length > 5000) break;
  }
  return out;
}
