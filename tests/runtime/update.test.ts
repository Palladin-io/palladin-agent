import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  readlinkSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  detectLayout, isUnattended, runUpdate, type UpdateHost,
} from '../../src/runtime/update.js';
import {
  canonicalizeVersionPolicyEnvelope, canonicalizeVersionPolicyPayload, type VersionPolicyPayload,
} from '../../src/runtime/version-policy.js';

// Certificates of the real 0.0.25 release carry the exact workflow identity, so 0.0.25 is "new".
const OLD = '0.0.24';
const NEW = '0.0.25';
const certificates = JSON.parse(readFileSync(
  new URL('../fixtures/release-provenance-certificates-0.0.25.json', import.meta.url), 'utf8',
)) as Record<string, string>;
const runtimeName = '@palladin/runtime-linux-x64-gnu';
const npmCli = process.env.npm_execpath ?? '';
const keys = generateKeyPairSync('ed25519');
const publicKeyBase64 = keys.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
const sourceSha = '1234567890abcdef1234567890abcdef12345678';
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex');

interface Release { directory: string; tarball: Buffer }
interface Faults { version?: string; key?: typeof keys; launcher?: string; worker?: string }

function launcherSource(version: string): string {
  return `#!/usr/bin/env node
const { appendFileSync } = await import('node:fs');
const args = process.argv.slice(2).join(' ');
if (args === '--version') {
  console.log('palladin ${version}');
} else {
  appendFileSync(process.env.PALLADIN_TEST_LOG, '${version} ' + args + '\\n');
  if (args === 'browser status') process.exit(process.env.PALLADIN_TEST_CHROME === '1' ? 0 : 1);
}
`;
}

describe.skipIf(process.platform === 'win32')('palladin update', () => {
  let shared: string;
  let temporary: string;
  let server: Server;
  let origin: string;
  let latest = NEW;
  let provenance: (name: string, statement: Record<string, unknown>) => unknown;
  let releases: Map<string, Release>;
  let goodReleases: Map<string, Release>;

  function build(directory: string, version: string, faults: Faults = {}): Map<string, Release> {
    const worker = 'worker';
    const payload: VersionPolicyPayload = {
      schemaVersion: 2,
      artifacts: [{
        packageName: runtimeName, version, sourceSha,
        executableSha256: sha256('client'), workerExecutableSha256: sha256(worker),
      }],
    };
    const signature = sign(
      null, Buffer.from(canonicalizeVersionPolicyPayload(payload)), (faults.key ?? keys).privateKey,
    ).toString('base64');
    const bundle = Buffer.from(canonicalizeVersionPolicyEnvelope({ signed: payload, signature }));
    const files: Record<string, Record<string, string>> = {
      [runtimeName]: {
        'package.json': JSON.stringify({ name: runtimeName, version, files: ['bin'] }),
        'bin/client': 'client',
        'bin/worker': faults.worker ?? worker,
      },
      '@palladin/cli': {
        'package.json': JSON.stringify({
          name: '@palladin/cli', version, type: 'module', files: ['dist'],
          bin: { palladin: 'dist/bin/palladin.js' }, optionalDependencies: { [runtimeName]: version },
        }),
        'dist/bin/palladin.js': faults.launcher ?? launcherSource(version),
        'dist/runtime/version-policy-build.js': `export const RUNTIME_SOURCE_SHA = "${sourceSha}";\nexport const VERSION_POLICY_BUNDLE_BASE64 = "${bundle.toString('base64')}";\n`,
      },
    };
    const result = new Map<string, Release>();
    for (const [name, contents] of Object.entries(files)) {
      const root = join(directory, name);
      for (const [file, content] of Object.entries(contents)) {
        mkdirSync(dirname(join(root, file)), { recursive: true });
        writeFileSync(join(root, file), content);
      }
      const [packed] = JSON.parse(execFileSync(process.execPath, [
        npmCli, 'pack', root, '--pack-destination', directory, '--json', '--loglevel=silent',
      ], { encoding: 'utf8' })) as [{ filename: string }];
      result.set(name, { directory: root, tarball: readFileSync(join(directory, packed.filename)) });
    }
    return result;
  }

  beforeAll(async () => {
    expect(npmCli).not.toBe('');
    shared = realpathSync(mkdtempSync(join(tmpdir(), 'palladin-update-releases-')));
    goodReleases = build(join(shared, 'good'), NEW);
    server = createServer((request, response) => {
      response.setHeader('content-type', 'application/json');
      const url = decodeURIComponent(request.url ?? '');
      if (url === '/-/package/@palladin/cli/dist-tags') {
        response.end(JSON.stringify({ latest }));
        return;
      }
      const attested = /^\/-\/npm\/v1\/attestations\/(.+)@[\d.]+$/.exec(url)?.[1];
      const name = attested ?? url.slice(1).replace(/\.tgz$/, '');
      const release = releases.get(name);
      if (release === undefined) {
        response.writeHead(404).end('{}');
        return;
      }
      if (attested !== undefined) {
        response.end(JSON.stringify(provenance(name, {
          predicateType: 'https://slsa.dev/provenance/v1',
          subject: [{
            name: `pkg:npm/${name.replaceAll('@', '%40')}@${NEW}`,
            digest: { sha512: createHash('sha512').update(release.tarball).digest('hex') },
          }],
        })));
        return;
      }
      if (url.endsWith('.tgz')) {
        response.end(release.tarball);
        return;
      }
      const manifest = JSON.parse(readFileSync(join(release.directory, 'package.json'), 'utf8')) as object;
      response.end(JSON.stringify({
        name,
        'dist-tags': { latest: NEW },
        versions: {
          [NEW]: {
            ...manifest,
            dist: {
              tarball: `${origin}/${name}.tgz`,
              integrity: `sha512-${createHash('sha512').update(release.tarball).digest('base64')}`,
            },
          },
        },
      }));
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });

  afterAll(() => {
    server.closeAllConnections();
    server.close();
    rmSync(shared, { recursive: true, force: true });
  });

  afterEach(() => {
    rmSync(temporary, { recursive: true, force: true });
    vi.unstubAllEnvs();
  });

  function attest(name: string, statement: Record<string, unknown>): unknown {
    const workflow = name === '@palladin/cli' ? 'release-meta.yml' : 'release-platforms.yml';
    return {
      attestations: [{
        predicateType: 'https://slsa.dev/provenance/v1',
        bundle: {
          verificationMaterial: { certificate: { rawBytes: certificates[workflow] } },
          dsseEnvelope: { payload: Buffer.from(JSON.stringify(statement)).toString('base64') },
        },
      }],
    };
  }

  function setup(style: 'global' | 'versioned' | 'project'): {
    host: UpdateHost; lines: string[]; invoked: string; log: () => string; root: string;
  } {
    temporary = realpathSync(mkdtempSync(join(tmpdir(), 'palladin-update-')));
    releases = goodReleases;
    latest = NEW;
    provenance = attest;
    const root = join(temporary, style === 'versioned' ? OLD : 'prefix');
    const container = style === 'global' ? join(root, 'lib') : root;
    const packageRoot = join(container, 'node_modules', '@palladin', 'cli');
    mkdirSync(join(packageRoot, 'dist', 'bin'), { recursive: true });
    writeFileSync(join(packageRoot, 'package.json'), JSON.stringify({ name: '@palladin/cli', version: OLD, type: 'module' }));
    const bin = join(packageRoot, 'dist', 'bin', 'palladin.js');
    writeFileSync(bin, launcherSource(OLD));
    const invoked = style === 'global' ? join(root, 'bin', 'palladin') : join(temporary, 'bin', 'palladin');
    mkdirSync(dirname(invoked), { recursive: true });
    symlinkSync(bin, invoked);
    if (style === 'project') writeFileSync(join(root, 'package.json'), '{}');
    const logPath = join(temporary, 'log');
    writeFileSync(logPath, '');
    vi.stubEnv('PALLADIN_TEST_LOG', logPath);
    vi.stubEnv('npm_config_cache', join(shared, 'npm-cache'));
    const lines: string[] = [];
    return {
      lines,
      invoked,
      root,
      log: () => readFileSync(logPath, 'utf8'),
      host: {
        current: OLD,
        platform: 'linux',
        packageRoot,
        invokedPath: invoked,
        registry: origin,
        publicKeyBase64,
        linuxPackagePaths: [],
        runtime: () => ({
          packageName: runtimeName,
          executable: join('bin', 'client'),
          workerExecutable: join('bin', 'worker'),
        }),
        npm: () => ({ cli: npmCli, verify: async () => undefined }),
        confirm: async () => true,
        rememberLatest: () => undefined,
        write: (line) => { lines.push(line); },
      },
    };
  }

  function version(path: string): string {
    return execFileSync(process.execPath, [path, '--version'], { encoding: 'utf8' }).trim();
  }

  function leftovers(directory: string): string[] {
    return readdirSync(directory, { recursive: true, encoding: 'utf8' })
      .filter((name) => name.includes('.palladin-update'));
  }

  it('replaces a global npm installation and refreshes the installed Chrome host', async () => {
    const { host, invoked, lines, log } = setup('global');
    vi.stubEnv('PALLADIN_TEST_CHROME', '1');
    expect(await runUpdate(host), lines.join('\n')).toBe(0);
    expect(version(invoked)).toBe(`palladin ${NEW}`);
    expect(existsSync(join(host.packageRoot, 'node_modules', runtimeName, 'bin', 'client'))).toBe(true);
    expect(log()).toBe(`${OLD} browser status\n${NEW} browser install\n`);
    expect(lines.join('\n')).toContain(`Installed version: ${OLD}\nLatest version:    ${NEW}`);
    expect(lines.join('\n')).toContain('Restart running MCP servers');
    expect(leftovers(temporary)).toEqual([]);
  }, 60_000);

  it('adds a version directory, switches the link and keeps the previous version', async () => {
    const { host, invoked, lines, log, root } = setup('versioned');
    expect(await runUpdate(host), lines.join('\n')).toBe(0);
    expect(version(invoked)).toBe(`palladin ${NEW}`);
    expect(readlinkSync(invoked)).toBe(join(temporary, NEW, 'node_modules', '.bin', 'palladin'));
    expect(version(join(root, 'node_modules', '@palladin', 'cli', 'dist', 'bin', 'palladin.js')))
      .toBe(`palladin ${OLD}`);
    expect(log()).toBe(`${OLD} browser status\n`);
    expect(lines.join('\n')).toContain('palladin browser install');
    expect(leftovers(temporary)).toEqual([]);
    // The result is itself an installation that the next update supports.
    expect(detectLayout({
      ...host, current: NEW, packageRoot: join(temporary, NEW, 'node_modules', '@palladin', 'cli'),
    }).kind).toBe('versioned');
  }, 60_000);

  const otherKey = generateKeyPairSync('ed25519');
  const failures: [string, RegExp, (host: UpdateHost) => void][] = [
    ['a release signed with another key', /release signature/, () => {
      releases = build(join(temporary, 'bad'), NEW, { key: otherKey });
    }],
    ['a runtime that does not match the signed release', /release signature/, () => {
      releases = build(join(temporary, 'bad'), NEW, { worker: 'changed' });
    }],
    ['missing provenance', /origin of @palladin\/cli/, () => {
      provenance = () => ({ attestations: [] });
    }],
    ['provenance from another workflow', /origin of @palladin\/cli/, () => {
      provenance = (_, statement) => attest(runtimeName, statement);
    }],
    ['provenance for other package bytes', /origin of @palladin\/cli/, () => {
      provenance = (name, statement) => attest(name, {
        ...statement,
        subject: [{ name: `pkg:npm/%40palladin/cli@${NEW}`, digest: { sha512: '00'.repeat(64) } }],
      });
    }],
    ['provenance that Sigstore rejects', /origin of @palladin\/cli/, (host) => {
      host.npm = () => ({ cli: npmCli, verify: async () => { throw new Error('untrusted'); } });
    }],
    ['a version that does not start', /does not start/, () => {
      releases = build(join(temporary, 'bad'), NEW, { launcher: 'process.exit(1);' });
    }],
    ['a version the registry cannot deliver', /could not download/, () => {
      releases = new Map();
    }],
  ];
  it.each(failures)('keeps the current version with %s', async (_, message, prepare) => {
    // Both layouts share every step before the switch.
    const { host, invoked, lines } = setup('versioned');
    prepare(host);
    const before = readlinkSync(invoked);
    expect(await runUpdate(host)).toBe(1);
    expect(lines.at(-1)).toMatch(message);
    expect(lines.at(-1)).toContain(`Palladin ${OLD} is still installed`);
    expect(version(invoked)).toBe(`palladin ${OLD}`);
    expect(readlinkSync(invoked)).toBe(before);
    expect(existsSync(join(temporary, NEW))).toBe(false);
    expect(leftovers(temporary)).toEqual([]);
  }, 60_000);

  it('restores the previous version when the new one fails after the switch', async () => {
    for (const style of ['global', 'versioned'] as const) {
      const { host, invoked, lines } = setup(style);
      releases = build(join(temporary, 'bad'), NEW, {
        launcher: `if (!import.meta.url.includes('.palladin-update')) process.exit(1);\nconsole.log('palladin ${NEW}');\n`,
      });
      const before = readlinkSync(invoked);
      expect(await runUpdate(host)).toBe(1);
      expect(lines.at(-1)).toContain('does not start');
      expect(version(invoked)).toBe(`palladin ${OLD}`);
      expect(readlinkSync(invoked)).toBe(before);
      expect(leftovers(temporary)).toEqual([]);
      rmSync(temporary, { recursive: true, force: true });
    }
  }, 60_000);

  it.each([OLD, '0.0.9'])('never installs %s over the current version', async (candidate) => {
    const { host, lines } = setup('global');
    latest = candidate;
    host.confirm = () => { throw new Error('must not ask'); };
    expect(await runUpdate(host)).toBe(0);
    expect(lines.at(-1)).toBe('Palladin is up to date.');
  });

  it('changes nothing without a network', async () => {
    const { host, lines, invoked } = setup('global');
    host.registry = 'http://127.0.0.1:1';
    expect(await runUpdate(host)).toBe(1);
    expect(lines).toEqual([expect.stringContaining('Nothing was changed')]);
    expect(version(invoked)).toBe(`palladin ${OLD}`);
  });

  it('lets an agent learn about the update but not confirm it', async () => {
    const { host, lines, invoked } = setup('global');
    host.confirm = () => undefined;
    host.npm = () => { throw new Error('must not download'); };
    expect(await runUpdate(host)).toBe(1);
    expect(lines.join('\n')).toContain(NEW);
    expect(lines.at(-1)).toContain('Only the user can confirm');
    expect(version(invoked)).toBe(`palladin ${OLD}`);
  });

  it('changes nothing when the user declines', async () => {
    const { host, lines, invoked } = setup('global');
    host.confirm = async () => false;
    expect(await runUpdate(host)).toBe(1);
    expect(lines.at(-1)).toContain('cancelled');
    expect(version(invoked)).toBe(`palladin ${OLD}`);
  });

  it('treats missing terminals, AI agents and CI as unattended', () => {
    expect(isUnattended({}, true)).toBe(false);
    expect(isUnattended({}, false)).toBe(true);
    for (const name of ['CLAUDECODE', 'CODEX_THREAD_ID', 'GEMINI_CLI', 'CI']) {
      expect(isUnattended({ [name]: '1' }, true)).toBe(true);
    }
  });

  it('gives instructions and changes nothing for an unsupported installation', async () => {
    const cases: [RegExp, (value: ReturnType<typeof setup>) => void, 'project' | 'global' | 'versioned'][] = [
      [/npm install --save-exact @palladin\/cli@0\.0\.25/, () => undefined, 'project'],
      [/DEB or RPM/, ({ host, root }) => { host.linuxPackagePaths = [root]; }, 'global'],
      [/npx --yes @palladin\/cli@0\.0\.25/, ({ host, root }) => {
        host.packageRoot = join(root, '_npx', 'a', 'node_modules', '@palladin', 'cli');
      }, 'global'],
      [/with the tool that installed it/, ({ host }) => { host.packageRoot = '/source/palladin-agent'; }, 'global'],
      [/with the tool that installed it/, ({ invoked }) => { rmSync(invoked); }, 'global'],
      [/with the tool that installed it/, ({ host }) => {
        host.invokedPath = join(host.packageRoot, 'dist', 'bin', 'palladin.js');
      }, 'versioned'],
    ];
    for (const [message, change, style] of cases) {
      const fixture = setup(style);
      fixture.host.confirm = () => { throw new Error('must not ask'); };
      change(fixture);
      expect(await runUpdate(fixture.host)).toBe(1);
      expect(fixture.lines.at(-1)).toMatch(/^Nothing was changed\./);
      expect(fixture.lines.at(-1)).toMatch(message);
      rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('supports a global installation under a directory named after the Node version', () => {
    const { host, root } = setup('global');
    const prefix = join(temporary, '24.15.0');
    renameSync(root, prefix);
    const packageRoot = join(prefix, 'lib', 'node_modules', '@palladin', 'cli');
    const invokedPath = join(prefix, 'bin', 'palladin');
    rmSync(invokedPath);
    symlinkSync(join(packageRoot, 'dist', 'bin', 'palladin.js'), invokedPath);
    expect(detectLayout({ ...host, packageRoot, invokedPath })).toEqual({ kind: 'global', packageRoot });
  });

  it.skipIf(process.getuid?.() === 0)('does not touch an installation without write access', () => {
    const { host } = setup('global');
    chmodSync(dirname(host.packageRoot), 0o555);
    try {
      const layout = detectLayout(host);
      expect(layout.kind === 'unsupported' && layout.instruction(NEW)).toMatch(/write access/);
    } finally {
      chmodSync(dirname(host.packageRoot), 0o755);
    }
  });

  it('does not overwrite an existing version directory', async () => {
    const { host, lines, invoked } = setup('versioned');
    mkdirSync(join(temporary, NEW));
    expect(await runUpdate(host)).toBe(1);
    expect(lines.at(-1)).toContain('already exists');
    expect(lstatSync(join(temporary, NEW)).isDirectory()).toBe(true);
    expect(version(invoked)).toBe(`palladin ${OLD}`);
  });
});
