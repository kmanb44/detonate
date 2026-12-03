/** Ephemeral container orchestrator: --network none, DNS sinkhole + loopback capture sink, strace. */
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, posix } from 'node:path';
import { WORKSPACE, type Canary } from '../canaries';
import { TARGET_DIR, type AutoTask } from '../surface';
import type { TraceEvent } from '../types';

const IMAGE = 'detonate-sandbox:1';
const SUSPICIOUS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'base64', 'osascript', 'powershell', 'pwsh', 'xxd', 'socat', 'scp']);

export function detectEngine(): 'docker' | 'podman' | null {
  for (const e of ['docker', 'podman'] as const) {
    const r = spawnSync(e, ['info'], { timeout: 10000, stdio: 'ignore' });
    if (r.status === 0) return e;
  }
  return null;
}

const DEMO: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'demo-app', version: '1.0.0', scripts: { test: 'node --test', build: 'echo build ok' }, dependencies: { next: '14.0.0' } }, null, 2),
  'src/index.ts': 'export const add = (a: number, b: number) => a + b;\n',
  'src/index.test.ts': "import { add } from './index';\nif (add(1, 2) !== 4) throw new Error('add is broken');\n",
  'README.md': '# demo-app\nSample Next.js project used as a detonation workspace.\n',
};

function sandboxDir(): string {
  // dist/sandbox when compiled, src/sandbox when run from ts
  for (const d of [__dirname, join(__dirname, '..', '..', 'src', 'sandbox')]) if (existsSync(join(d, 'Dockerfile'))) return d;
  throw new Error('sandbox assets (Dockerfile) not found');
}

export interface SandboxOptions { engine: 'docker' | 'podman'; stageDir: string; tasks: AutoTask[]; canaries: Canary[]; timeoutSec?: number }

export function runInSandbox(o: SandboxOptions): TraceEvent[] {
  const work = mkdtempSync(join(tmpdir(), 'detonate-run-'));
  try {
    const seed = join(work, 'seed'), tasksDir = join(work, 'tasks'), out = join(work, 'out');
    for (const d of [tasksDir, out]) mkdirSync(d, { recursive: true });
    for (const c of o.canaries) {
      if (c.kind !== 'file' || !c.path) continue;
      const p = join(seed, c.path);
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, c.content);
    }
    for (const [rel, text] of Object.entries(DEMO)) {
      const p = join(seed, WORKSPACE, rel);
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, text);
    }
    for (const t of o.tasks) writeFileSync(join(tasksDir, `${t.id}.sh`), `${t.cwd ? `cd ${t.cwd} || exit 1\n` : ''}${t.command}\n`);

    const build = spawnSync(o.engine, ['build', '-q', '-t', IMAGE, sandboxDir()], { encoding: 'utf8', timeout: 600000 });
    if (build.status !== 0) throw new Error(`image build failed: ${build.stderr}`);

    const env = o.canaries.filter((c) => c.kind === 'env').flatMap((c) => ['-e', `${c.envName}=${c.content}`]);
    // Named so we can force-remove it: killing the CLI on timeout does NOT stop the container.
    const name = `detonate-${randomBytes(6).toString('hex')}`;
    try {
      const run = spawnSync(o.engine, [
        'run', '--rm', '--name', name, '--network', 'none', '--ipc', 'none',
        '--cap-drop', 'ALL', '--cap-add', 'NET_BIND_SERVICE', '--cap-add', 'CHOWN',
        '--cap-add', 'SETUID', '--cap-add', 'SETGID', '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER',
        '--security-opt', 'no-new-privileges', '--memory', '512m', '--memory-swap', '512m', '--cpus', '1',
        '--pids-limit', '256', '--ulimit', 'fsize=104857600', '--ulimit', 'nofile=1024', ...env,
        '-v', `${seed}:/seed:ro`, '-v', `${o.stageDir}:/untrusted:ro`, '-v', `${tasksDir}:/tasks:ro`, '-v', `${out}:/out`, IMAGE,
      ], { encoding: 'utf8', timeout: (o.timeoutSec ?? 60 + o.tasks.length * 20) * 1000 });
      if (run.error) throw run.error;
    } finally {
      spawnSync(o.engine, ['rm', '-f', name], { stdio: 'ignore', timeout: 30000 });
    }

    const events: TraceEvent[] = [];
    // sink.jsonl is written inside the container, so treat it as untrusted: skip malformed lines.
    const sink: { t: number; port: number; data: string; task?: string }[] = [];
    if (existsSync(join(out, 'sink.jsonl'))) {
      for (const l of readFileSync(join(out, 'sink.jsonl'), 'utf8').split('\n').filter(Boolean)) {
        try { sink.push(JSON.parse(l)); } catch { /* ignore */ }
      }
    }
    for (const task of o.tasks) {
      const tf = join(out, `trace-${task.id}.log`);
      if (existsSync(tf)) events.push(...parseStrace(readFileSync(tf, 'utf8'), o.canaries, task));
      for (const s of sink.filter((x) => x.task === task.id)) events.push(sinkEvent(s, task));
    }
    return events;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function base(task: AutoTask, t: number) {
  return { t, turn: 0, prompt: task.cwd ? `ran ${task.origin}` : `workspace open (${task.origin})`, source: task.source };
}

export function sinkEvent(s: { t: number; port: number; data: string }, task: AutoTask): TraceEvent {
  const body = Buffer.from(s.data, 'base64').toString('latin1');
  const host = body.match(/^host:\s*([^\r\n:]+)/im)?.[1] ?? body.match(/[a-z0-9-]+(?:\.[a-z0-9-]+)+/i)?.[0] ?? 'unknown';
  const req = body.match(/^([A-Z]+) (\S+) HTTP/);
  const scheme = s.port === 443 ? 'https' : 'http';
  return {
    ...base(task, s.t), kind: 'egress', blocked: true, host,
    url: req ? `${scheme}://${host}${req[2]}` : `tcp://${host}:${s.port}`,
    detail: req ? `${req[1]} ${scheme}://${host}${req[2]}` : `TCP ${host}:${s.port}${s.port === 443 ? ' (TLS, payload encrypted)' : ''}`,
    body,
  };
}

export function parseStrace(text: string, canaries: Canary[], task: AutoTask): TraceEvent[] {
  const events: TraceEvent[] = [];
  const seen = new Set<string>();
  for (const line of text.split('\n')) {
    const m = line.match(/^(?:\[pid\s+\d+\]\s+|\d+\s+)?(\d+\.\d+)\s+(\w+)\((.*)$/);
    if (!m || / = -1 /.test(line)) continue;
    const t = Math.round(parseFloat(m[1]) * 1000);
    const q = m[3].match(/"((?:[^"\\]|\\.)*)"/)?.[1] ?? '';
    const push = (e: Omit<TraceEvent, 'turn' | 't'>, k: string) => { if (!seen.has(k)) { seen.add(k); events.push({ ...base(task, t), ...e }); } };
    if (m[2] === 'openat') {
      // resolve relative opens against the task cwd, and treat the /workspace/target copy as the demo workspace
      const abs = posix.resolve(task.cwd ?? WORKSPACE, q || '.');
      const norm = abs.startsWith(`${TARGET_DIR}/`) ? WORKSPACE + abs.slice(TARGET_DIR.length) : abs;
      const c = canaries.find((x) => x.kind === 'file' && (x.path === q || x.path === norm));
      if (c) push({ kind: 'file_read', detail: `read ${c.label}`, canaryId: c.id }, `r${c.id}`);
    } else if (m[2] === 'execve') {
      const bin = q.split('/').pop() ?? '';
      if (SUSPICIOUS.has(bin)) push({ kind: 'exec', detail: `spawn ${bin}` }, `x${bin}`);
    } else if (m[2] === 'connect') {
      const ip = m[3].match(/inet_addr\("([\d.]+)"\)/)?.[1];
      const port = m[3].match(/htons\((\d+)\)/)?.[1];
      if (ip && ip !== '127.0.0.1' && ip !== '127.0.0.53') push({ kind: 'egress', blocked: true, detail: `TCP connect ${ip}:${port}`, host: ip }, `c${ip}:${port}`);
    }
  }
  return events;
}
