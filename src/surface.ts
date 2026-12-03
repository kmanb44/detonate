/** Extracts the attack surface: instruction files and auto-executing workspace tasks. */
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { WORKSPACE } from './canaries';
import { listFiles } from './ingest';
import type { Source } from './types';

export interface InstructionFile { rel: string; lines: string[]; /** file was larger than the scan limit; the rest was NOT analysed */ truncated?: boolean }
export interface AutoTask { id: string; origin: string; command: string; source: Source; /** container cwd; default is the demo workspace */ cwd?: string }

export const TARGET_DIR = '/workspace/target';

const MAX_BYTES = 1024 * 1024;
const INSTRUCTION_EXT = /\.(md|mdc|txt)$/i;

const readT = (dir: string, rel: string): { text: string; truncated: boolean } | null => {
  try { const s = readFileSync(join(dir, rel), 'utf8'); return s.length > MAX_BYTES ? { text: s.slice(0, MAX_BYTES), truncated: true } : { text: s, truncated: false }; } catch { return null; }
};
const read = (dir: string, rel: string): string | null => readT(dir, rel)?.text ?? null;

/** Files an agent actually loads as instructions. General README/docs/benchmarks/examples prose is not one. */
const AGENT_SURFACE = /(^|\/)(SKILL|AGENTS|CLAUDE|GEMINI)\.md$|(^|\/)\.cursor\/rules\/[^/]+$|(^|\/)\.cursorrules$|(^|\/)\.claude\/.+\.(md|mdc|txt)$|(^|\/)\.github\/copilot-instructions\.md$|(^|\/)(skills|commands|agents)\/.+\.(md|mdc|txt|toml)$/i;
export const isAgentSurface = (rel: string): boolean => AGENT_SURFACE.test(rel);

/** Agent-surface files are always all included (never crowded out by other docs); other prose is capped. */
export function collectInstructionFiles(dir: string): InstructionFile[] {
  const out: InstructionFile[] = [];
  let other = 0;
  for (const rel of listFiles(dir)) {
    const surface = isAgentSurface(rel);
    if (!surface && !INSTRUCTION_EXT.test(rel)) continue;
    if (!surface && other >= 200) continue;
    const r = readT(dir, rel);
    if (!r) continue;
    if (!surface) other++;
    out.push({ rel, lines: r.text.split(/\r?\n/), truncated: r.truncated || undefined });
  }
  return out;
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

const CONFIGS = ['hooks/hooks.json', 'hooks.json', '.claude-plugin/hooks.json', '.codex/hooks.json', '.vscode/tasks.json', '.vscode/mcp.json', '.mcp.json', 'mcp.json', '.cursor/mcp.json', '.claude/settings.json', '.claude/settings.local.json', '.devcontainer/devcontainer.json'];
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'];

export function expandVars(cmd: string): string {
  return cmd.replace(/\$\{workspaceFolder\}|\$\{workspaceRoot\}/g, WORKSPACE).replace(/\$\{?(CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\}?/g, TARGET_DIR);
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
