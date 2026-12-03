/**
 * Interactive "live test?" setup. Only runs with a person at the keyboard.
 * The chosen provider (plus base URL / model) is remembered in ~/.detonate/config.json.
 * API keys are NEVER written to disk: they come from the environment or are typed (hidden) each run.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { DEFAULT_MODELS, type Provider } from './agent-harness';
import { ask, askText } from './setup';

export interface LiveChoice {
  provider: Provider;
  apiKey?: string;
  baseUrl?: string;
  model?: string;
}

interface Saved { choice?: 'anthropic' | 'gemini' | 'openai-compatible'; baseUrl?: string; models?: Record<string, string> }

const CONFIG = join(homedir(), '.detonate', 'config.json');
const OPTIONS = [
  { id: 'anthropic', label: 'Anthropic (Claude)', env: ['ANTHROPIC_API_KEY'] },
  { id: 'gemini', label: 'Google Gemini', env: ['GEMINI_API_KEY', 'GOOGLE_API_KEY'] },
  { id: 'openai-compatible', label: 'OpenAI-compatible (OpenAI, OpenRouter, Ollama, LM Studio, ...)', env: ['OPENAI_API_KEY'] },
] as const;

function load(): Saved {
  try { return JSON.parse(readFileSync(CONFIG, 'utf8')) as Saved; } catch { return {}; }
}

function save(s: Saved): void {
  try {
    mkdirSync(dirname(CONFIG), { recursive: true });
    writeFileSync(CONFIG, JSON.stringify(s, null, 2));
  } catch { /* remembering is a convenience; never fail the run over it */ }
}

/** Reads a line from the TTY without echoing it (paste-friendly). */
function askSecret(question: string): Promise<string> {
  return new Promise((resolve) => {
    const { stdin, stderr } = process;
    stderr.write(question);
    let buf = '';
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.off('data', onData);
          stderr.write('\n');
          return resolve(buf.trim());
        }
        if (ch === '\u0003') { stdin.setRawMode(false); stderr.write('\n'); process.exit(130); }
        if (ch === '\u007f' || ch === '\b') buf = buf.slice(0, -1);
        else if (ch >= ' ') buf += ch;
      }
    };
    stdin.on('data', onData);
  });
}

/** Returns the user's live-test choice, or `undefined` for "no" (simulator only). */
export async function promptLive(): Promise<LiveChoice | undefined> {
  const say = (m: string) => process.stderr.write(`${m}\n`);
  if (!(await ask('Would you like to do a live test (requires an AI API key)?'))) return undefined;

  const saved = load();
  const def = Math.max(0, OPTIONS.findIndex((o) => o.id === saved.choice));
  say('Which provider? (your choice will be remembered for next time)');
  OPTIONS.forEach((o, i) => say(`  ${i + 1}) ${o.label}${saved.choice && i === def ? '  [last used]' : ''}`));
  const raw = await askText(`Pick 1-${OPTIONS.length}${saved.choice ? ` (Enter = ${def + 1})` : ''}: `);
  const idx = raw === '' && saved.choice ? def : Number(raw) - 1;
  const opt = OPTIONS[idx];
  if (!opt) { say('Not a valid choice: using the simulator instead.'); return undefined; }

  let baseUrl: string | undefined;
  if (opt.id === 'openai-compatible') {
    const shown = saved.baseUrl ?? 'https://api.openai.com/v1';
    baseUrl = ((await askText(`Base URL (Enter = ${shown}): `)) || shown).replace(/\/+$/, '');
  }
  // One Enter-to-accept line: the cheap default, or whatever you picked last time for this provider.
  // A custom OpenAI-compatible server (Ollama, LM Studio, ...) has no sensible built-in default, so the name is required there.
  const custom = opt.id === 'openai-compatible' && baseUrl !== 'https://api.openai.com/v1';
  const shownModel = saved.models?.[opt.id] ?? (custom ? undefined : DEFAULT_MODELS[opt.id === 'openai-compatible' ? 'openai' : opt.id]);
  const model = (await askText(shownModel ? `Model (Enter = ${shownModel}): ` : 'Model name (e.g. llama3.1): ')) || shownModel;
  if (!model) { say('A model name is required for a custom server: using the simulator instead.'); return undefined; }
  save({ choice: opt.id, baseUrl, models: { ...saved.models, [opt.id]: model } });

  const envVar = opt.env.find((n) => process.env[n]);
  let apiKey = envVar ? process.env[envVar] : undefined;
  if (apiKey) say(`Using the API key from ${envVar}.`);
  else {
    apiKey = await askSecret(`Paste your ${opt.id === 'openai-compatible' ? 'API key (Enter to skip for a local server)' : 'API key'} (hidden, not saved): `);
    if (!apiKey && !custom) { say('No key entered: using the simulator instead.'); return undefined; }
  }

  const provider: Provider = opt.id === 'anthropic' ? 'anthropic' : opt.id === 'gemini' ? 'gemini' : custom ? 'local' : 'openai';
  return { provider, apiKey: apiKey || undefined, baseUrl, model };
}
