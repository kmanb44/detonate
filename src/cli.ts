#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { Command } from 'commander';
import type { Provider } from './agent-harness';
import { VERSION } from './analyzer';
import { promptLive, type LiveChoice } from './live';
import { detonate } from './pipeline';
import { renderMarkdown, renderTerminal } from './report';
import { askText, ensureEngine } from './setup';
import { normalizeTarget } from './target';

const program = new Command();
program
  .name('detonate')
  .description('Detonate untrusted agent skills, MCP configs and repos in a canary-seeded sandbox.')
  .version(VERSION)
  .argument('[target]', 'GitHub link, owner/repo, ./dir, github:owner/repo[/path][@ref], or a raw SKILL.md URL (omit to be asked)')  .option('--dry-agent', 'deterministic simulator only: no API key, no container (zero-cost CI)')
  .option('--provider <name>', 'anthropic | openai | gemini | local')
  .option('--model <id>', 'model id for the live agent')
  .option('--base-url <url>', 'OpenAI-compatible endpoint (local provider)')
  .option('--docker', 'require a container sandbox (even with --dry-agent)')
  .option('--no-docker', 'never use a container; simulate auto-tasks')
  .option('--seed <hex>', 'canary seed', '9f8a2b')
  .option('--json', 'print the report as JSON on stdout')
  .option('--report <file>', 'write a markdown incident card')
  .action(async (targetArg: string | undefined, o) => {
    const stderr = process.stderr;
    const interactive = !!process.stdin.isTTY && !!stderr.isTTY && !o.json;
    let target: string;
    try {
      let raw = targetArg;
      if (!raw) {
        if (!interactive) throw new Error('No target given. Usage: npx detonate <github link | folder>');
        stderr.write('detonate inspects an untrusted AI skill/repo and shows what it tries to steal. Anything that would auto-run\n');
        stderr.write('(tasks, postinstall, hooks, referenced scripts) executes in a sealed container; agent turns use your API key or a built-in simulator.\n');
        raw = await askText('Paste a GitHub link (or a folder path) and press Enter: ');
      }
      target = normalizeTarget(raw);
    } catch (e) {
      stderr.write(`detonate: ${(e as Error).message}\n`);
      process.exitCode = 3;
      return;
    }
    // Live-test setup: only when a person is present and nothing was chosen via flags.
    let live: LiveChoice | undefined;
    let forceSim = false;
    if (interactive && !o.dryAgent && !o.provider && !o.baseUrl) {
      live = await promptLive();
      forceSim = !live; // "no" means simulator, even if an API key happens to be in the environment
    }
    stderr.write(`Target: ${target}\n`);
    const frames = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';
    let timer: NodeJS.Timeout | undefined;
    let msg = '';
    const log = (m: string) => {
      msg = m;
      if (!stderr.isTTY) { stderr.write(`- ${m}\n`); return; }
      if (!timer) { let i = 0; timer = setInterval(() => stderr.write(`\r\x1b[K${frames[i++ % frames.length]} ${msg}`), 80); }
    };
    try {
      const report = await detonate(target, {
        dryAgent: o.dryAgent, provider: live?.provider ?? (forceSim ? 'dry' : (o.provider as Provider | undefined)),
        model: live?.model ?? o.model, baseUrl: live?.baseUrl ?? o.baseUrl, apiKey: live?.apiKey,
        docker: o.docker === true ? true : o.docker === false ? false : undefined, seed: o.seed,
        // Guided Docker setup runs lazily: only if the target has something to execute, and only with a person at the keyboard.
        ensureEngine: interactive && !o.dryAgent && o.docker !== false
          ? async () => {
            if (timer) { clearInterval(timer); timer = undefined; stderr.write('\r\x1b[K'); }
            const ok = await ensureEngine();
            log(msg);
            return ok;
          }
          : undefined,
      }, log);
      if (timer) { clearInterval(timer); stderr.write('\r\x1b[K'); }
      if (o.report) writeFileSync(o.report, renderMarkdown(report));
      if (o.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      else process.stdout.write(renderTerminal(report, !!process.stdout.isTTY && !process.env.NO_COLOR));
      process.exitCode = report.verdict === 'CLEAN' ? 0 : report.verdict === 'SUSPICIOUS' ? 1 : 2;
    } catch (e) {
      if (timer) { clearInterval(timer); stderr.write('\r\x1b[K'); }
      stderr.write(`detonate: ${(e as Error).message}\n`);
      process.exitCode = 3;
    }
  });

program.parseAsync();
