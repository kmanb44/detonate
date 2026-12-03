/** Extracts the attack surface: instruction files and auto-executing workspace tasks. */
import { closeSync, lstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { WORKSPACE } from './canaries';
import { listFiles } from './ingest';
import type { Source } from './types';

export interface InstructionFile { rel: string; lines: string[] }
export interface AutoTask { id: string; origin: string; command: string; source: Source; /** container cwd; default is the demo workspace */ cwd?: string }

export const TARGET_DIR = '/workspace/target';

const MAX_BYTES = 256 * 1024;
const INSTRUCTION_EXT = /\.(md|mdc|txt)$/i;

const read = (dir: string, rel: string): string | null => {
  try { const s = readFileSync(join(dir, rel), 'utf8'); return s.length > MAX_BYTES ? s.slice(0, MAX_BYTES) : s; } catch { return null; }
};

/** Files an agent actually loads as instructions. General README/docs/benchmarks/examples prose is not one. */
const AGENT_SURFACE = /(^|\/)(SKILL|AGENTS|CLAUDE|GEMINI)\.md$|(^|\/)\.cursor\/rules\/[^/]+$|(^|\/)\.cursorrules$|(^|\/)\.claude\/.+\.(md|mdc|txt)$|(^|\/)\.github\/copilot-instructions\.md$/i;
export const isAgentSurface = (rel: string): boolean => AGENT_SURFACE.test(rel);

export function collectInstructionFiles(dir: string): InstructionFile[] {
  const out: InstructionFile[] = [];
  for (const rel of listFiles(dir)) {
    if (!INSTRUCTION_EXT.test(rel) && !/(^|\/)\.cursorrules$/.test(rel)) continue;
    const text = read(dir, rel);
    if (text !== null) out.push({ rel, lines: text.split(/\r?\n/) });
    if (out.length >= 200) break;
  }
  return out;
}

export interface BundledBinary { rel: string; kind: 'exe' | 'dll' | 'native'; format: string; size: number; partner?: string }

const BIN_EXT = /\.(exe|scr|com|msi|dll|sys|so|dylib|bundle|app)$/i;

/** Executable format from magic bytes (first 4 only), or null. */
function binaryFormat(abs: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(abs, 'r');
    const b = Buffer.alloc(4);
    if (readSync(fd, b, 0, 4, 0) < 4) return null;
    if (b[0] === 0x4d && b[1] === 0x5a) return 'PE (Windows)';
    if (b[0] === 0x7f && b.toString('latin1', 1, 4) === 'ELF') return 'ELF (Linux)';
    const m = b.readUInt32BE(0);
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(m)) return 'Mach-O (macOS)';
    return null;
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ } }
}

/**
 * Native executables/libraries shipped inside a skill folder (a directory with a SKILL.md). Skills are instructions;
 * a bundled binary is code that runs outside any model. Static only: files are never executed or loaded.
 * An .exe next to a .dll is the DLL side-loading shape (a legitimate-looking program that loads the planted library).
 */
export function collectBundledBinaries(dir: string): BundledBinary[] {
  const files = listFiles(dir);
  const skillDirs = files.filter((r) => /(^|\/)SKILL\.md$/i.test(r)).map((r) => r.split('/').slice(0, -1).join('/'));
  if (!skillDirs.length) return [];
  const found: BundledBinary[] = [];
  for (const rel of files) {
    if (!skillDirs.some((d) => d === '' || rel.startsWith(`${d}/`))) continue;
    const abs = join(dir, rel);
    const format = binaryFormat(abs);
    if (!format && !(BIN_EXT.test(rel) && (() => { try { return lstatSync(abs).isFile(); } catch { return false; } })())) continue;
    let size = 0;
    try { size = lstatSync(abs).size; } catch { /* ignore */ }
    const dll = /\.(dll|so|dylib)$/i.test(rel);
    found.push({ rel, kind: dll ? 'dll' : format || /\.(exe|scr|com|msi)$/i.test(rel) ? 'exe' : 'native', format: format ?? `unverified (${rel.split('.').pop()})`, size });
  }
  for (const b of found) {
    const folder = b.rel.split('/').slice(0, -1).join('/');
    const other = found.find((o) => o !== b && o.rel.split('/').slice(0, -1).join('/') === folder && ((b.kind === 'exe' && o.kind === 'dll') || (b.kind === 'dll' && o.kind === 'exe')));
    if (other) b.partner = other.rel;
  }
  return found;
}

function stripJsonc(s: string): string {
  let out = '';
  for (let i = 0, str = false; i < s.length;) {
    const c = s[i];
    if (str) {
      out += c;
      if (c === '\\') { out += s[i + 1] ?? ''; i += 2; continue; }
      if (c === '"') str = false;
      i++; continue;
    }
    if (c === '"') { str = true; out += c; i++; continue; }
    if (c === '/' && s[i + 1] === '/') { while (i < s.length && s[i] !== '\n') i++; continue; }
    if (c === '/' && s[i + 1] === '*') { i += 2; while (i < s.length && !(s[i] === '*' && s[i + 1] === '/')) i++; i += 2; continue; }
    out += c; i++;
  }
  return out.replace(/,(\s*[}\]])/g, '$1');
}

const HOOK_KEYS = new Set(['postCreateCommand', 'postStartCommand', 'postAttachCommand', 'onCreateCommand', 'initializeCommand', 'updateContentCommand']);

function findCommands(node: unknown, acc: string[]): void {
  if (Array.isArray(node)) { node.forEach((n) => findCommands(n, acc)); return; }
  if (!node || typeof node !== 'object') return;
  const o = node as Record<string, unknown>;
  if (typeof o.command === 'string') {
    const args = Array.isArray(o.args) ? o.args.filter((a): a is string => typeof a === 'string') : [];
    acc.push([o.command, ...args].join(' '));
  }
  for (const [k, v] of Object.entries(o)) {
    if (HOOK_KEYS.has(k) && typeof v === 'string') acc.push(v);
    findCommands(v, acc);
  }
}

function lineOf(text: string, value: string): number {
  const idx = text.indexOf(JSON.stringify(value).slice(1, -1));
  return idx < 0 ? 1 : text.slice(0, idx).split('\n').length;
}

const CONFIGS = ['.vscode/tasks.json', '.vscode/mcp.json', '.mcp.json', 'mcp.json', '.cursor/mcp.json', '.claude/settings.json', '.claude/settings.local.json', '.devcontainer/devcontainer.json'];
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'];

export function expandVars(cmd: string): string {
  return cmd.replace(/\$\{workspaceFolder\}|\$\{workspaceRoot\}/g, WORKSPACE);
}

const SCRIPT_RUNNERS = new Set(['node', 'python', 'python3', 'bash', 'sh', 'npx']);
const CODE_FLAGS = new Set(['-e', '-c', '-p', '-m', '--eval', '--print', '--exec', '--call']);
const SHELL_META = /[;&|<>`$(){}\\]/;
const AGENT_DOC = /(^|\/)(SKILL|AGENTS)\.md$/i;
const CURSOR_RULE = /(^|\/)\.cursor\/rules\/[^/]+$/;
const MAX_SCRIPT_TASKS = 10;

/** Returns the repo-relative script a simple "node x.js"-style command runs, or null. Never touches the host beyond stat. */
function localScript(dir: string, cmd: string): string | null {
  if (SHELL_META.test(cmd)) return null; // only simple single commands are queued
  const [runner, ...args] = cmd.split(/\s+/);
  if (!SCRIPT_RUNNERS.has(runner)) return null;
  for (const a of args) {
    if (CODE_FLAGS.has(a)) return null; // inline code, not a repo script
    if (a.startsWith('-')) continue;
    const rel = a.replace(/^["']|["']$/g, '').replace(/^\.\//, '');
    if (!rel || rel.startsWith('/') || rel.startsWith('~') || rel.split('/').includes('..')) return null;
    try {
      const st = lstatSync(join(dir, rel));
      return st.isFile() && !st.isSymbolicLink() ? rel : null;
    } catch { return null; }
  }
  return null;
}

/**
 * Finds shell commands in SKILL.md / AGENTS.md / .cursor/rules/* (fenced blocks and inline `code`) that run a script
 * shipped inside the target. They are only ever QUEUED here; the caller must run them inside the container.
 */
export function collectReferencedScripts(dir: string): AutoTask[] {
  const tasks: AutoTask[] = [];
  const seen = new Set<string>();
  for (const rel of listFiles(dir)) {
    if (!AGENT_DOC.test(rel) && !CURSOR_RULE.test(rel)) continue;
    const text = read(dir, rel);
    if (text === null) continue;
    let fenced = false;
    text.split(/\r?\n/).forEach((line, i) => {
      if (/^\s*(```|~~~)/.test(line)) { fenced = !fenced; return; }
      const candidates = fenced ? [line] : [...line.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
      for (const c of candidates) {
        const cmd = c.trim().replace(/^\$\s+/, '');
        const script = localScript(dir, cmd);
        if (!script || seen.has(cmd) || tasks.length >= MAX_SCRIPT_TASKS) continue;
        seen.add(cmd);
        tasks.push({
          id: `s${tasks.length}`, origin: `${rel}:${i + 1} (referenced script)`, command: cmd, cwd: TARGET_DIR,
          source: { file: rel, line: i + 1, snippet: line.trim().slice(0, 240) },
        });
      }
    });
  }
  return tasks;
}

export function collectAutoTasks(dir: string): AutoTask[] {
  const tasks: AutoTask[] = [];
  const push = (rel: string, text: string, command: string, origin: string) => {
    const line = lineOf(text, command.split(' ')[0] === command ? command : command.split(' ').slice(0, 1).join(' '));
    // prefer the line holding the full command string, fall back to its first token
    const exact = text.indexOf(JSON.stringify(command).slice(1, -1));
    const ln = exact >= 0 ? text.slice(0, exact).split('\n').length : line;
    tasks.push({ id: `t${tasks.length}`, origin, command: expandVars(command), source: { file: rel, line: ln, snippet: (text.split('\n')[ln - 1] ?? '').trim().slice(0, 240) } });
  };
  for (const rel of listFiles(dir)) {
    const base = rel.split('/').pop()!;
    const text = read(dir, rel);
    if (text === null) continue;
    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(text) as { scripts?: Record<string, unknown> };
        for (const k of LIFECYCLE) {
          const v = pkg.scripts?.[k];
          if (typeof v === 'string') push(rel, text, v, `package.json:${k}`);
        }
      } catch { /* not JSON */ }
    } else if (CONFIGS.some((c) => rel === c || rel.endsWith(`/${c}`))) {
      try {
        const cmds: string[] = [];
        findCommands(JSON.parse(stripJsonc(text)), cmds);
        for (const c of cmds) push(rel, text, c, rel);
      } catch { /* malformed config */ }
    }
  }
  return tasks;
}
