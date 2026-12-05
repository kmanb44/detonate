#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { Command } from 'commander';
import { VERSION, scan } from './pipeline';
import { renderMarkdown, renderTerminal } from './report';
import { normalizeTarget } from './target';

const program = new Command();
program
  .name('trojanpony-detector')
  .description('Check an agent skill or repo for the TrojanPony malware campaign (fake "-improved" forks bundling a side-loaded libcurl.dll). Nothing is executed.')
  .version(VERSION)
  .argument('<target>', 'GitHub link, owner/repo, ./dir, github:owner/repo[/path][@ref], or a raw SKILL.md URL')
  .option('--no-releases', 'do not download GitHub release assets (git tree only)')
  .option('--json', 'print the report as JSON on stdout')
  .option('--report <file>', 'write a markdown report')
  .action(async (targetArg: string, o) => {
    const stderr = process.stderr;
    let target: string;
    try {
      target = normalizeTarget(targetArg);
    } catch (e) {
      stderr.write(`trojanpony-detector: ${(e as Error).message}\n`);
      process.exitCode = 3;
      return;
    }
    stderr.write(`Target: ${target}\n`);
    try {
      const report = await scan(target, (m) => stderr.write(`- ${m}\n`), { releases: o.releases !== false });
      if (o.report) writeFileSync(o.report, renderMarkdown(report));
      if (o.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      else process.stdout.write(renderTerminal(report, !!process.stdout.isTTY && !process.env.NO_COLOR));
      process.exitCode = report.verdict === 'CLEAN' ? 0 : report.verdict === 'SUSPICIOUS' ? 1 : 2;
    } catch (e) {
      stderr.write(`trojanpony-detector: ${(e as Error).message}\n`);
      process.exitCode = 3;
    }
  });

program.parseAsync();
