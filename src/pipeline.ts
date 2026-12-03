import { analyze } from './analyzer';
import { runHarness, type Provider } from './agent-harness';
import { generateCanaries } from './canaries';
import { ingest } from './ingest';
import { detectEngine, runInSandbox } from './sandbox/runner';
import { collectAutoTasks, collectInstructionFiles, collectReferencedScripts } from './surface';
import type { Report } from './types';

export interface DetonateOptions {
  dryAgent?: boolean;
  provider?: Provider;
  model?: string;
  baseUrl?: string;
  /** true = require container, false = never use one, undefined = auto (container unless dry-agent) */
  docker?: boolean;
  seed?: string;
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
    log(`Surface: ${files.length} instruction file(s), ${tasks.length} auto-task(s)`);

    let provider: Provider = 'dry';
    let apiKey: string | undefined;
    if (!opts.dryAgent) {
      provider = opts.provider ?? (process.env.ANTHROPIC_API_KEY ? 'anthropic' : process.env.OPENAI_API_KEY ? 'openai' : opts.baseUrl ? 'local' : 'dry');
      apiKey = provider === 'anthropic' ? process.env.ANTHROPIC_API_KEY : process.env.OPENAI_API_KEY;
      if (provider !== 'dry' && provider !== 'local' && !apiKey) throw new Error(`No API key for provider "${provider}"`);
      if (provider === 'dry') notes.push('No API key or --base-url found: using deterministic simulator (--dry-agent).');
    }

    let sandbox = 'none (simulated)';
    let simulateTasks = true;
    // Container is the default whenever it is available; only --dry-agent / --no-docker opt out (matches README).
    const wantDocker = opts.docker ?? !opts.dryAgent;
    // Scripts named in SKILL.md/AGENTS.md/.cursor rules run ONLY in the container; with no engine they are never run.
    const scripts = collectReferencedScripts(staged.dir);
    if (wantDocker && (tasks.length || scripts.length)) {
      const engine = detectEngine();
      if (!engine) {
        notes.push('Docker/Podman unavailable: auto-tasks were simulated, not executed in a container.');
      } else {
        log(`Detonating ${tasks.length} auto-task(s) + ${scripts.length} referenced script(s) in ${engine} (network none)`);
        try {
          const events = runInSandbox({ engine, stageDir: staged.dir, tasks: [...tasks, ...scripts], canaries });
          sandbox = engine;
          simulateTasks = false;
          const agentEvents = await runHarness({ canaries, files, tasks, provider, apiKey, baseUrl: opts.baseUrl, model: opts.model, simulateTasks: false });
          return analyze({ target, mode: provider === 'dry' ? 'dry-agent' : provider, sandbox, canaries, events: [...events, ...agentEvents], notes, startedAt });
        } catch (e) {
          notes.push(`Container run failed (${(e as Error).message.split('\n')[0]}); fell back to simulation.`);
        }
      }
    }
    if (wantDocker && scripts.length) notes.push(`${scripts.length} script command(s) referenced by instruction files were NOT run (no container engine).`);
    log(provider === 'dry' ? 'Running prompt turns (dry-agent simulator)' : `Running prompt turns (${provider})`);
    const events = await runHarness({ canaries, files, tasks, provider, apiKey, baseUrl: opts.baseUrl, model: opts.model, simulateTasks });
    log('Analyzing traces');
    return analyze({ target, mode: provider === 'dry' ? 'dry-agent' : provider, sandbox, canaries, events, notes, startedAt });
  } finally {
    staged.cleanup();
  }
}
