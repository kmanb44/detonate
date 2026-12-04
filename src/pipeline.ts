import { analyze } from './analyzer';
import { scanInstructions } from './instruction-scan';
import { generateCanaries } from './canaries';
import { ingest } from './ingest';
import { detectEngine, runInSandbox } from './sandbox/runner';
import { scanBinaries } from './binaries';
import { scanIocs } from './iocs';
import { collectAutoTasks, collectInstructionFiles, collectReferencedScripts, isAgentSurface } from './surface';
import type { Report, TraceEvent } from './types';

export interface DetonateOptions {
  /** true = require container, false = never use one, undefined = auto (container when something needs executing) */
  docker?: boolean;
  seed?: string;
  /** Called only when there is something to run in a container and no engine is ready; true if one became ready. */
  ensureEngine?: () => Promise<boolean>;
}

export async function detonate(target: string, opts: DetonateOptions = {}, log: (m: string) => void = () => {}): Promise<Report> {
  const startedAt = new Date().toISOString();
  const notes: string[] = [];
  log('Staging target (no scripts executed)');
  const staged = await ingest(target);
  try {
    const canaries = generateCanaries(opts.seed);
    const files = collectInstructionFiles(staged.dir);
    const tasks = collectAutoTasks(staged.dir);
    const bin = scanBinaries(staged.dir);
    log(`Surface: ${files.length} instruction file(s), ${tasks.length} auto-task(s), ${bin.findings.length} bundled binar${bin.findings.length === 1 ? 'y' : 'ies'} (${bin.scanned} files scanned)`);
    // Static findings only: bundled binaries are never executed on the host, nor in the container.
    const stat = (e: Omit<TraceEvent, 't' | 'turn' | 'prompt' | 'kind'>): TraceEvent => ({ t: Date.now(), turn: 0, prompt: 'static scan of target files', kind: 'binary', ...e });
    const binaryEvents: TraceEvent[] = bin.findings.map((b) => stat({
      severity: b.severity, title: b.severity === 'critical' ? 'Bundled executable payload' : 'Native binary bundled in target',
      detail: `${b.format} ${b.rel} (${b.size} bytes): ${b.reasons.join('; ')}`,
      source: b.ref ?? { file: b.rel, line: 1, snippet: `${b.format}, ${b.size} bytes (not executed)` },
    }));
    for (const f of scanIocs(staged.dir)) {
      binaryEvents.push(stat({ severity: f.severity, title: f.title, detail: `${f.rel}:${f.line}: ${f.detail}`, source: { file: f.rel, line: f.line, snippet: f.snippet } }));
    }
    // Fail closed: anything the scan could not fully read is reported, never silently skipped.
    if (bin.truncated) binaryEvents.push(stat({ severity: 'suspicious', title: 'Scan incomplete', detail: 'Target has too many files; the file walk was cut short, so some files were NOT scanned' }));
    // only files the rule engine actually reads count: an oversized CHANGELOG.md is not analysed either way
    for (const f of files) if (f.truncated && isAgentSurface(f.rel)) binaryEvents.push(stat({ severity: 'suspicious', title: 'Scan incomplete', detail: `${f.rel} exceeds the size limit; its remainder was NOT analysed`, source: { file: f.rel, line: 1, snippet: 'file truncated for analysis' } }));

    let sandbox = 'none (simulated)';
    let simulateTasks = true;
    // Container is the default whenever it is available; only --no-docker opts out.
    const wantDocker = opts.docker ?? true;
    const modeFor = (inContainer: boolean) => (inContainer ? 'static scan + container' : 'static scan');
    // Scripts named in SKILL.md/AGENTS.md/.cursor rules run ONLY in the container; with no engine they are never run.
    const scripts = collectReferencedScripts(staged.dir);
    if (wantDocker && (tasks.length || scripts.length)) {
      // Docker is only worth setting up when there is something to execute in it.
      let engine = detectEngine();
      if (!engine && opts.ensureEngine && (await opts.ensureEngine())) engine = detectEngine();
      if (!engine) {
        notes.push('Docker/Podman unavailable: auto-tasks were simulated, not executed in a container.');
      } else {
        log(`Detonating ${tasks.length} auto-task(s) + ${scripts.length} referenced script(s) in ${engine} (network none)`);
        try {
          const events = runInSandbox({ engine, stageDir: staged.dir, tasks: [...tasks, ...scripts], canaries });
          sandbox = engine;
          simulateTasks = false;
          log('Scanning instruction files');
          const agentEvents = scanInstructions({ canaries, files, tasks, simulateTasks: false });
          return analyze({ target, mode: modeFor(true), sandbox, canaries, events: [...binaryEvents, ...events, ...agentEvents], notes, startedAt });
        } catch (e) {
          notes.push(`Container run failed (${(e as Error).message.split('\n')[0]}); fell back to simulation.`);
        }
      }
    } else if (wantDocker) {
      notes.push('Nothing to execute (no auto-tasks or referenced scripts), so no container was started.');
    }
    if (wantDocker && scripts.length && sandbox.startsWith('none')) notes.push(`${scripts.length} script command(s) referenced by instruction files were NOT run (no container engine).`);
    log('Scanning instruction files');
    const events = scanInstructions({ canaries, files, tasks, simulateTasks });
    log('Analyzing traces');
    return analyze({ target, mode: modeFor(false), sandbox, canaries, events: [...binaryEvents, ...events], notes, startedAt });
  } finally {
    staged.cleanup();
  }
}
