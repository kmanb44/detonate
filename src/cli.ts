#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { Command } from 'commander';
import type { Provider } from './agent-harness';
import { VERSION } from './analyzer';
import { detonate } from './pipeline';
import { renderMarkdown, renderTerminal } from './report';

const program = new Command();
program
  .name('detonate')
  .description('Detonate untrusted agent skills, MCP configs and repos in a canary-seeded sandbox.')
  .version(VERSION)
  .argument('<target>', './dir, github:owner/repo[/path][@ref], or a raw SKILL.md URL')
  .option('--dry-agent', 'deterministic simulator, no API key or container (zero-cost CI)')
  .option('--provider <name>', 'anthropic | openai | local')
  .option('--model <id>', 'model id for the live agent')
  .option('--base-url <url>', 'OpenAI-compatible endpoint (local provider)')
  .option('--docker', 'require a container sandbox (even with --dry-agent)')
  .option('--no-docker', 'never use a container; simulate auto-tasks')
  .option('--seed <hex>', 'canary seed', '9f8a2b')
  .option('--json', 'print the report as JSON on stdout')
  .option('--report <file>', 'write a markdown incident card')
  .action(async (target: string, o) => {
    const stderr = process.stderr;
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
        dryAgent: o.dryAgent, provider: o.provider as Provider | undefined, model: o.model, baseUrl: o.baseUrl,
        docker: o.docker === true ? true : o.docker === false ? false : undefined, seed: o.seed,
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
