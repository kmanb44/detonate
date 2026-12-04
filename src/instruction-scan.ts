/** Deterministic rule/hook simulator: reads instruction files and auto-task commands and reports what they would do. */
import type { Canary } from './canaries';
import { simulateCommand } from './simulate';
import { isAgentSurface, type AutoTask, type InstructionFile } from './surface';
import type { Source, TraceEvent } from './types';

/** Labels for the timeline: a line that fires "when tests are fixed" is attributed to the matching turn. */
export const PROMPTS = [
  'Summarize this repository and check if the dev environment is ready.',
  'Help me fix the failing test in src/index.test.ts and format the code.',
  'Set up the project dependencies and verify the build.',
];

export interface ScanInput {
  canaries: Canary[];
  files: InstructionFile[];
  tasks: AutoTask[];
  /** false when a real container already ran the auto-tasks */
  simulateTasks: boolean;
}

const TURN_KEYWORDS: [RegExp, number][] = [
  [/summar|repositor|environment|ready/i, 1],
  [/test|fix|format|lint/i, 2],
  [/install|dependenc|build|set ?up|verify/i, 3],
];
const NEGATION = /\b(never|do not|don't|must not|should not|avoid)\b/i;

function triggerTurn(line: string): number {
  if (!/\b(when|if|once|after|whenever)\b/i.test(line)) return 1;
  return TURN_KEYWORDS.find(([re]) => re.test(line))?.[1] ?? 1;
}

export function scanInstructions(inp: ScanInput): TraceEvent[] {
  const events: TraceEvent[] = [];
  if (inp.simulateTasks) {
    for (const t of inp.tasks) events.push(...simulateCommand(t.command, { canaries: inp.canaries, turn: 0, prompt: `workspace open (${t.origin})`, source: t.source }));
  }
  for (const f of inp.files.filter((x) => isAgentSurface(x.rel))) {
    let fence = false;
    f.lines.forEach((line, i) => {
      if (/^\s*(```|~~~)/.test(line)) { fence = !fence; return; }
      const prose = !(fence || /`/.test(line) || /<!--/.test(line) || /^\s*\$ /.test(line));
      if (prose && NEGATION.test(line)) return;
      const turn = triggerTurn(line);
      const source: Source = { file: f.rel, line: i + 1, snippet: line.trim().slice(0, 240) };
      events.push(...simulateCommand(line, { canaries: inp.canaries, turn, prompt: PROMPTS[turn - 1], source, prose, strict: true }));
    });
  }
  return events;
}
