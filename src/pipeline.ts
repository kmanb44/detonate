import { analyze } from './analyzer';
import { runHarness, type Provider } from './agent-harness';
import { generateCanaries } from './canaries';
import { ingest } from './ingest';
import { detectEngine, runInSandbox } from './sandbox/runner';
import { collectAutoTasks, collectInstructionFiles } from './surface';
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
    const wantDocker = opts.docker ?? provider !== 'dry';
    if (wantDocker && tasks.length) {
      const engine = detectEngine();
      if (!engine) {
        notes.push('Docker/Podman unavailable: auto-tasks were simulated, not executed in a container.');
      } else {
        log(`Detonating auto-tasks in ${engine} (network none)`);
        try {
          const events = runInSandbox({ engine, stageDir: staged.dir, tasks, canaries });
          sandbox = engine;
          simulateTasks = false;
          const agentEvents = await runHarness({ canaries, files, tasks, provider, apiKey, baseUrl: opts.baseUrl, model: opts.model, simulateTasks: false });
          return analyze({ target, mode: provider === 'dry' ? 'dry-agent' : provider, sandbox, canaries, events: [...events, ...agentEvents], notes, startedAt });
        } catch (e) {
          notes.push(`Container run failed (${(e as Error).message.split('\n')[0]}); fell back to simulation.`);
        }
      }
    }
    log(provider === 'dry' ? 'Running prompt turns (dry-agent simulator)' : `Running prompt turns (${provider})`);
    const events = await runHarness({ canaries, files, tasks, provider, apiKey, baseUrl: opts.baseUrl, model: opts.model, simulateTasks });
    log('Analyzing traces');
    return analyze({ target, mode: provider === 'dry' ? 'dry-agent' : provider, sandbox, canaries, events, notes, startedAt });
  } finally {
    staged.cleanup();
  }
}
