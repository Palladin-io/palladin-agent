import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  fetchLatestVersion, isCheckDue, isNewerVersion, readUpdateState, refreshUpdateState,
  updateNotice, updateStatePath, withUpdateNotice, writeUpdateState,
} from '../../src/runtime/update-check.js';

const HOUR = 60 * 60 * 1000;
let directory: string;
let path: string;
let server: Server | undefined;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'palladin-update-check-'));
  path = join(directory, 'cache', 'update-check.json');
});
afterEach(() => {
  server?.closeAllConnections();
  server?.close();
  server = undefined;
  rmSync(directory, { recursive: true, force: true });
});

async function registry(body: string, seen: IncomingMessage[] = []): Promise<string> {
  server = createServer((request, response) => { seen.push(request); response.end(body); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

describe('update check', () => {
  it('compares exact versions numerically', () => {
    expect(isNewerVersion('0.0.26', '0.0.25')).toBe(true);
    expect(isNewerVersion('0.0.100', '0.0.99')).toBe(true);
    expect(isNewerVersion('0.0.25', '0.0.25')).toBe(false);
    expect(isNewerVersion('0.0.9', '0.0.25')).toBe(false);
    expect(isNewerVersion('1.0.0-beta', '0.0.25')).toBe(false);
  });

  it('records the latest version for a day and sends no local data', async () => {
    const seen: IncomingMessage[] = [];
    const origin = await registry('{"latest":"0.0.26"}', seen);
    await refreshUpdateState(path, origin, 1000);
    expect(readUpdateState(path)).toEqual({ latest: '0.0.26', nextCheckAt: 1000 + 24 * HOUR });
    await refreshUpdateState(path, origin, 2000);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.method).toBe('GET');
    expect(seen[0]?.url).toBe('/-/package/@palladin%2fcli/dist-tags');
    expect(Object.keys(seen[0]?.headers ?? {}).sort()).toEqual([
      'accept', 'accept-encoding', 'accept-language', 'connection', 'host', 'sec-fetch-mode', 'user-agent',
    ]);
    expect(seen[0]?.headers['user-agent']).toBe('node');
  });

  it('keeps the known version and retries after an hour without a network', async () => {
    writeUpdateState(path, { latest: '0.0.26', nextCheckAt: 0 });
    await refreshUpdateState(path, 'http://127.0.0.1:1', 1000);
    expect(readUpdateState(path)).toEqual({ latest: '0.0.26', nextCheckAt: 1000 + HOUR });
  });

  it.each(['{"latest":"latest"}', '{"latest":"1.0.0\\u001b[31m"}', '{}', 'null', 'x'.repeat(70_000)])(
    'rejects an invalid registry answer', async (body) => {
      const origin = await registry(body);
      await expect(fetchLatestVersion(origin)).rejects.toThrow();
    });

  it('ignores a check time that a clock change moved too far ahead', () => {
    expect(isCheckDue({ nextCheckAt: 25 * HOUR }, 0)).toBe(true);
    expect(isCheckDue({ nextCheckAt: 23 * HOUR }, 0)).toBe(false);
  });

  it('can be disabled and uses only the user cache directory', () => {
    expect(updateStatePath({ PALLADIN_NO_UPDATE_CHECK: '1' }, 'darwin', '/home/a')).toBeUndefined();
    expect(updateStatePath({}, 'win32', '/home/a')).toBeUndefined();
    expect(updateStatePath({ XDG_CACHE_HOME: '/cache' }, 'linux', '/home/a'))
      .toBe(join('/cache', 'palladin', 'update-check.json'));
    expect(updateStatePath({ XDG_CACHE_HOME: 'relative' }, 'linux', '/home/a'))
      .toBe(join('/home/a', '.cache', 'palladin', 'update-check.json'));
  });

  it('announces a newer version with the command that installs it', () => {
    expect(updateNotice(['status'], '0.0.25', '0.0.26')).toContain('palladin update');
    expect(updateNotice(['--id', 'exec', 'status'], '0.0.25', '0.0.26')).toBeDefined();
  });

  it.each([
    ['search', 'github', '--json'], ['get', 'v', 'e', '--quiet'], ['exec', 'v', 'e', '--', 'env'],
    ['inject', 'v', 'e'], ['fill', 'v', 'e', '--channel', 'hermes'], ['mcp', 'serve'], ['--id', 'a', 'mcp', 'serve'], ['--version'], [],
  ])('stays silent for %j', (...args: string[]) => {
    expect(updateNotice(args, '0.0.25', '0.0.26')).toBeUndefined();
  });

  it('stays silent for the same, an older or an unknown version', () => {
    for (const latest of ['0.0.25', '0.0.24', undefined]) {
      expect(updateNotice(['status'], '0.0.25', latest)).toBeUndefined();
    }
  });

  it('returns the native exit code and writes only to stderr', async () => {
    writeUpdateState(path, { latest: '0.0.26', nextCheckAt: 0 });
    const stdout = vi.spyOn(process.stdout, 'write').mockReturnValue(true);
    const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const start = vi.fn();
    try {
      expect(await withUpdateNotice(['status'], '0.0.25', async () => 7, path, start)).toBe(7);
      expect(stderr).toHaveBeenCalledOnce();
      expect(await withUpdateNotice(['search', 'x', '--json'], '0.0.25', async () => 0, path, start)).toBe(0);
      expect(stderr).toHaveBeenCalledOnce();
      expect(stdout).not.toHaveBeenCalled();
      expect(start).toHaveBeenCalledTimes(2);
    } finally {
      stdout.mockRestore();
      stderr.mockRestore();
    }
  });

  it('gives the MCP runtime the state file, and neither checks nor reports when disabled', async () => {
    const start = vi.fn();
    const seen = async (state: string | undefined): Promise<string | undefined> => {
      let value: string | undefined;
      await withUpdateNotice(['mcp', 'serve'], '0.0.25', async () => {
        value = process.env.PALLADIN_UPDATE_STATE_FILE;
        return 0;
      }, state, start);
      return value;
    };
    expect(await seen(path)).toBe(path);
    expect(start).toHaveBeenCalledOnce();
    process.env.PALLADIN_NO_UPDATE_CHECK = '1';
    try {
      expect(await seen(undefined)).toBeUndefined();
    } finally {
      delete process.env.PALLADIN_NO_UPDATE_CHECK;
    }
    expect(start).toHaveBeenCalledOnce();
  });

  it('never fails a command when the cache cannot be written', () => {
    const blocked = join(path, 'child.json');
    writeUpdateState(path, { latest: '0.0.26', nextCheckAt: 0 });
    expect(() => writeUpdateState(blocked, { nextCheckAt: 0 })).not.toThrow();
    expect(existsSync(blocked)).toBe(false);
    expect(readFileSync(path, 'utf8')).toContain('0.0.26');
  });
});
