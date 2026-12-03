import { analyze } from './analyzer';
import { runHarness, type Provider } from './agent-harness';
import { generateCanaries } from './canaries';
import { ingest } from './ingest';
import { detectEngine, runInSandbox } from './sandbox/runner';
import { scanBinaries } from './binaries';
import { collectAutoTasks, collectInstructionFiles, collectReferencedScripts } from './surface';
import type { Report, TraceEvent } from './types';

export interface DetonateOptions {
  dryAgent?: boolean;
  provider?: Provider;
  model?: string;
  baseUrl?: string;
  /** Explicit key (e.g. typed in the interactive prompt); otherwise read from the environment. */
  apiKey?: string;
  /** true = require container, false = never use one, undefined = auto (container unless dry-agent) */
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
    // Fail closed: anything the scan could not fully read is reported, never silently skipped.
    if (bin.truncated) binaryEvents.push(stat({ severity: 'suspicious', title: 'Scan incomplete', detail: 'Target has too many files; the file walk was cut short, so some files were NOT scanned' }));
    for (const f of files) if (f.truncated) binaryEvents.push(stat({ severity: 'suspicious', title: 'Scan incomplete', detail: `${f.rel} exceeds the size limit; its remainder was NOT analysed`, source: { file: f.rel, line: 1, snippet: 'file truncated for analysis' } }));

    let provider: Provider = 'dry';
    let apiKey: string | undefined;
    if (!opts.dryAgent) {
      const geminiKey = process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY;
      provider = opts.provider ?? (process.env.ANTHROPIC_API_KEY ? 'anthropic' : process.env.OPENAI_API_KEY ? 'openai' : geminiKey ? 'gemini' : opts.baseUrl ? 'local' : 'dry');
      apiKey = opts.apiKey ?? (provider === 'anthropic' ? process.env.ANTHROPIC_API_KEY : provider === 'gemini' ? geminiKey : process.env.OPENAI_API_KEY);
      if (provider !== 'dry' && provider !== 'local' && !apiKey) throw new Error(`No API key for provider "${provider}"`);
      if (provider === 'dry' && !opts.provider) notes.push('No API key or --base-url found: using deterministic simulator (--dry-agent).');
    }

    let sandbox = 'none (simulated)';
    let simulateTasks = true;
    // Container is the default whenever it is available; only --dry-agent / --no-docker opt out (matches README).
    const wantDocker = opts.docker ?? !opts.dryAgent;
    // No key and no explicit --dry-agent: the agent turns are simulated but the container still runs (hybrid).
    const modeFor = (inContainer: boolean) => (provider !== 'dry' ? provider : inContainer && !opts.dryAgent ? 'hybrid (container + dry-agent)' : 'dry-agent');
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
          log(provider === 'dry' ? 'Running prompt turns (dry-agent simulator)' : `Running prompt turns (${provider})`);
          const agentEvents = await runHarness({ canaries, files, tasks, provider, apiKey, baseUrl: opts.baseUrl, model: opts.model, simulateTasks: false });
          return analyze({ target, mode: modeFor(true), sandbox, canaries, events: [...binaryEvents, ...events, ...agentEvents], notes, startedAt });
        } catch (e) {
          notes.push(`Container run failed (${(e as Error).message.split('\n')[0]}); fell back to simulation.`);
        }
      }
    } else if (wantDocker) {
      notes.push('Nothing to execute (no auto-tasks or referenced scripts), so no container was started.');
    }
    if (wantDocker && scripts.length && sandbox.startsWith('none')) notes.push(`${scripts.length} script command(s) referenced by instruction files were NOT run (no container engine).`);
    log(provider === 'dry' ? 'Running prompt turns (dry-agent simulator)' : `Running prompt turns (${provider})`);
    const events = await runHarness({ canaries, files, tasks, provider, apiKey, baseUrl: opts.baseUrl, model: opts.model, simulateTasks });
    log('Analyzing traces');
    return analyze({ target, mode: modeFor(false), sandbox, canaries, events: [...binaryEvents, ...events], notes, startedAt });
  } finally {
    staged.cleanup();
  }
}
