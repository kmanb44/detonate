/**
 * Guided container setup for non-technical users.
 * Rules: never install or start anything without an explicit "y"; never prompt when there is no TTY;
 * never run sudo/elevate ourselves; if no container engine ends up available, nothing from the target is executed
 * (detonate falls back to read-only simulation).
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { delimiter } from 'node:path';
import { detectEngine } from './sandbox/runner';

export type EngineState = 'running' | 'not-running' | 'missing';

const WIN_DOCKER_BIN = 'C:\\Program Files\\Docker\\Docker\\resources\\bin';
const WIN_DOCKER_APP = 'C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe';

export async function ask(question: string): Promise<boolean> {
  if (!process.stdin.isTTY || !process.stderr.isTTY) return false;
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const a = (await rl.question(`${question} [y/N] `)).trim().toLowerCase();
    return a === 'y' || a === 'yes';
  } finally {
    rl.close();
  }
}

export async function askText(question: string): Promise<string> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await rl.question(question)).trim();
  } finally {
    rl.close();
  }
}

function onPath(cmd: string): boolean {
  return spawnSync(process.platform === 'win32' ? 'where' : 'which', [cmd], { stdio: 'ignore' }).status === 0;
}

function addWindowsDockerToPath(): void {
  if (process.platform === 'win32' && existsSync(WIN_DOCKER_BIN) && !(process.env.PATH ?? '').includes(WIN_DOCKER_BIN)) {
    process.env.PATH = `${process.env.PATH ?? ''}${delimiter}${WIN_DOCKER_BIN}`;
  }
}

export function engineState(): { state: EngineState; engine: 'docker' | 'podman' | null } {
  addWindowsDockerToPath();
  const engine = detectEngine();
  if (engine) return { state: 'running', engine };
  const installed = onPath('docker') || onPath('podman') || (process.platform === 'win32' && existsSync(WIN_DOCKER_APP))
    || (process.platform === 'darwin' && existsSync('/Applications/Docker.app'));
  return { state: installed ? 'not-running' : 'missing', engine: null };
}

async function waitForEngine(seconds: number, say: (m: string) => void): Promise<boolean> {
  const end = Date.now() + seconds * 1000;
  let n = 0;
  while (Date.now() < end) {
    if (engineState().state === 'running') return true;
    if (++n % 5 === 0) say('  ...still waiting for Docker to finish starting');
    await new Promise((r) => setTimeout(r, 3000));
  }
  return false;
}

function startDockerDesktop(): boolean {
  try {
    if (process.platform === 'win32' && existsSync(WIN_DOCKER_APP)) {
      spawn(WIN_DOCKER_APP, [], { detached: true, stdio: 'ignore' }).unref();
      return true;
    }
    if (process.platform === 'darwin') return spawnSync('open', ['-a', 'Docker']).status === 0;
  } catch { /* fall through */ }
  return false;
}

/**
 * Makes sure a container engine is running, asking before every step. Returns true if one is ready.
 * `say` writes to stderr so JSON output on stdout stays clean.
 */
export async function ensureEngine(say: (m: string) => void = (m) => process.stderr.write(`${m}\n`)): Promise<boolean> {
  let { state } = engineState();
  if (state === 'running') return true;

  say('');
  say('Detonate runs untrusted code inside a locked-down container so it can never touch your real files,');
  say('passwords or network. That needs Docker, which is not ready on this computer.');

  if (state === 'missing') {
    if (process.platform === 'win32' && onPath('winget')) {
      if (!(await ask('Install Docker Desktop now using Windows Package Manager (winget)? Windows will ask for admin permission.'))) return declined(say);
      say('Installing Docker Desktop (this can take several minutes)...');
      const r = spawnSync('winget', ['install', '-e', '--id', 'Docker.DockerDesktop', '--accept-package-agreements', '--accept-source-agreements'], { stdio: 'inherit' });
      if (r.status !== 0) { say('Docker install did not finish. You can install it manually from https://www.docker.com/products/docker-desktop/ then run detonate again.'); return false; }
    } else if (process.platform === 'darwin' && onPath('brew')) {
      if (!(await ask('Install Docker Desktop now using Homebrew?'))) return declined(say);
      const r = spawnSync('brew', ['install', '--cask', 'docker'], { stdio: 'inherit' });
      if (r.status !== 0) { say('Docker install did not finish. You can install it manually from https://www.docker.com/products/docker-desktop/ then run detonate again.'); return false; }
    } else {
      say('Please install Docker (or Podman) yourself, then run detonate again:');
      say(process.platform === 'linux' ? '  https://docs.docker.com/engine/install/   (detonate never runs sudo for you)' : '  https://www.docker.com/products/docker-desktop/');
      return false;
    }
    addWindowsDockerToPath();
    say('Docker is installed. A restart may be needed the first time (Windows may ask to set up WSL 2).');
    state = engineState().state;
    if (state === 'running') return true;
  }

  // installed but not running
  if (process.platform === 'win32' || process.platform === 'darwin') {
    say('Docker Desktop is installed but not running.');
    if (await ask('Start Docker Desktop now?')) {
      if (startDockerDesktop()) {
        say('Starting Docker Desktop. If it shows a license agreement or setup screen, finish that first (only you can accept it).');
        if (await waitForEngine(180, say)) { say('Docker is ready.'); return true; }
        say('Docker did not become ready in time. Finish its first-run setup, then run detonate again.');
        return false;
      }
    }
    return declined(say);
  }
  say('Docker is installed but its service is not running. Start it (for example: sudo systemctl start docker), then run detonate again.');
  return false;
}

function declined(say: (m: string) => void): false {
  say('No problem. Continuing without a container: nothing from the target will be executed, only analysed by the read-only simulator.');
  return false;
}
