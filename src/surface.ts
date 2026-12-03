/** Extracts the attack surface: instruction files and auto-executing workspace tasks. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { WORKSPACE } from './canaries';
import { listFiles } from './ingest';
import type { Source } from './types';

export interface InstructionFile { rel: string; lines: string[] }
export interface AutoTask { id: string; origin: string; command: string; source: Source }

const MAX_BYTES = 256 * 1024;
const INSTRUCTION_EXT = /\.(md|mdc|txt)$/i;

const read = (dir: string, rel: string): string | null => {
  try { const s = readFileSync(join(dir, rel), 'utf8'); return s.length > MAX_BYTES ? s.slice(0, MAX_BYTES) : s; } catch { return null; }
};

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
