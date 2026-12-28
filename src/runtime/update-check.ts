import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const PUBLIC_REGISTRY = 'https://registry.npmjs.org';
export const UPDATE_STATE_ENVIRONMENT = 'PALLADIN_UPDATE_STATE_FILE';
const DISABLE_ENVIRONMENT = 'PALLADIN_NO_UPDATE_CHECK';
const CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
const RETRY_INTERVAL_MS = 60 * 60 * 1000;
const MAX_RESPONSE_BYTES = 64 * 1024;
const EXACT_VERSION = /^(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})$/;
/** Their stderr belongs to another program or protocol, or they already report versions. */
const SILENT_COMMANDS = new Set(['exec', 'fill', 'inject', 'mcp', 'update', 'verify-release-policy']);
const SILENT_OPTIONS = new Set(['--json', '--quiet', '--help', '-h', '--version', '-V']);

interface UpdateState {
  latest?: string;
  nextCheckAt: number;
}

export function isExactVersion(value: unknown): value is string {
  return typeof value === 'string' && EXACT_VERSION.test(value);
}

export function isNewerVersion(candidate: string, current: string): boolean {
  if (!isExactVersion(candidate) || !isExactVersion(current)) return false;
  const left = candidate.split('.').map(Number);
  const right = current.split('.').map(Number);
  for (const [index, value] of left.entries()) {
    const other = right[index] ?? 0;
    if (value !== other) return value > other;
  }
  return false;
}

/** Undefined when update checks are disabled or the platform has no npm release. */
export function updateStatePath(
  environment: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): string | undefined {
  if (environment[DISABLE_ENVIRONMENT]) return undefined;
  if (platform === 'darwin') return join(home, 'Library', 'Caches', 'palladin', 'update-check.json');
  if (platform !== 'linux') return undefined;
  const cache = environment.XDG_CACHE_HOME;
  const root = cache !== undefined && isAbsolute(cache) ? cache : join(home, '.cache');
  return join(root, 'palladin', 'update-check.json');
}

export function readUpdateState(path: string): UpdateState {
  try {
    const value = JSON.parse(readFileSync(path, 'utf8')) as Partial<UpdateState> | null;
    return {
      ...(isExactVersion(value?.latest) ? { latest: value.latest } : {}),
      nextCheckAt: typeof value?.nextCheckAt === 'number' ? value.nextCheckAt : 0,
    };
  } catch {
    return { nextCheckAt: 0 };
  }
}

export function writeUpdateState(path: string, state: UpdateState): void {
  const temporary = `${path}.${process.pid}.tmp`;
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(temporary, JSON.stringify(state), { mode: 0o600, flag: 'wx' });
    renameSync(temporary, path);
  } catch {
    try {
      rmSync(temporary, { force: true });
    } catch {
      // The cache is optional.
    }
  }
}

export function isCheckDue(state: UpdateState, now: number): boolean {
  return state.nextCheckAt <= now || state.nextCheckAt > now + CHECK_INTERVAL_MS;
}

/** The request carries only the public package name. */
export async function fetchLatestVersion(
  registry: string = PUBLIC_REGISTRY,
  timeoutMs = 10_000,
): Promise<string> {
  const tags = await fetchRegistryJson(`${registry}/-/package/@palladin%2fcli/dist-tags`, timeoutMs);
  const latest = typeof tags === 'object' && tags !== null
    ? (tags as Record<string, unknown>).latest : undefined;
  if (!isExactVersion(latest)) throw new Error('the npm registry returned no valid latest version');
  return latest;
}

export async function fetchRegistryJson(
  url: string,
  timeoutMs: number,
  maxBytes = MAX_RESPONSE_BYTES,
): Promise<unknown> {
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
  if (!response.ok || response.body === null) {
    await response.body?.cancel();
    throw new Error(`the npm registry answered with HTTP ${response.status}`);
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
    length += chunk.length;
    if (length > maxBytes) throw new Error('the npm registry response is too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
}

/** Runs in its own process, so a slow or missing network never holds a command. */
export async function refreshUpdateState(
  path: string,
  registry: string = PUBLIC_REGISTRY,
  now: number = Date.now(),
): Promise<void> {
  const previous = readUpdateState(path);
  if (!isCheckDue(previous, now)) return;
  writeUpdateState(path, { ...previous, nextCheckAt: now + RETRY_INTERVAL_MS });
  try {
    const latest = await fetchLatestVersion(registry);
    writeUpdateState(path, { latest, nextCheckAt: now + CHECK_INTERVAL_MS });
  } catch {
    // The retry time is already recorded.
  }
}

export function startBackgroundCheck(path: string): void {
  if (!isCheckDue(readUpdateState(path), Date.now())) return;
  const environment: NodeJS.ProcessEnv = {};
  for (const name of ['HOME', 'XDG_CACHE_HOME', 'NODE_EXTRA_CA_CERTS']) {
    if (process.env[name] !== undefined) environment[name] = process.env[name];
  }
  const child = spawn(
    process.execPath,
    [fileURLToPath(new URL('../bin/update-check.js', import.meta.url))],
    { cwd: '/', detached: true, env: environment, stdio: 'ignore' },
  );
  child.on('error', () => undefined);
  child.unref();
}

export function commandName(args: readonly string[]): string | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === '--id') index += 1;
    else if (argument !== undefined && !argument.startsWith('-')) return argument;
  }
  return undefined;
}

export function updateNotice(
  args: readonly string[],
  current: string,
  latest: string | undefined,
): string | undefined {
  const command = commandName(args);
  if (command === undefined || SILENT_COMMANDS.has(command)
    || args.some((argument) => SILENT_OPTIONS.has(argument))
    || latest === undefined || !isNewerVersion(latest, current)) return undefined;
  return `Palladin ${latest} is available (installed: ${current}). The user can install it in a terminal with: palladin update\n`;
}

/** Runs a native command around the cached update information; the exit code is untouched. */
export async function withUpdateNotice(
  args: readonly string[],
  current: string,
  launch: () => Promise<number>,
  path: string | undefined = updateStatePath(),
  startCheck: (path: string) => void = startBackgroundCheck,
): Promise<number> {
  delete process.env[UPDATE_STATE_ENVIRONMENT];
  if (path === undefined) return launch();
  startCheck(path);
  let timer: NodeJS.Timeout | undefined;
  if (commandName(args) === 'mcp') {
    process.env[UPDATE_STATE_ENVIRONMENT] = path;
    timer = setInterval(() => startCheck(path), RETRY_INTERVAL_MS);
    timer.unref();
  }
  try {
    return await launch();
  } finally {
    clearInterval(timer);
    const notice = updateNotice(args, current, readUpdateState(path).latest);
    if (notice !== undefined) process.stderr.write(notice);
  }
}
