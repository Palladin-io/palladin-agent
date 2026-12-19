import { spawn, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { basename, delimiter, dirname, join, relative, resolve, sep } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';

import { NATIVE_RUNTIME_VERSION, resolveInstalledRuntime } from './native-dispatch.js';
import {
  PUBLIC_REGISTRY,
  fetchLatestVersion,
  fetchRegistryJson,
  isExactVersion,
  isNewerVersion,
  updateStatePath,
  writeUpdateState,
} from './update-check.js';
import { VERSION_POLICY_PUBLIC_KEY_BASE64 } from './version-policy-build.js';
import { verifyArtifactIntegrityBinding } from './version-policy.js';
import { sha256File } from './windows-runtime-cache.js';

const CLI_PACKAGE = '@palladin/cli';
const CLI_BIN = join('dist', 'bin', 'palladin.js');
const RELEASE_REPOSITORY = 'https://github.com/Palladin-io/palladin-agent';
const PROVENANCE_PREDICATE = 'https://slsa.dev/provenance/v1';
const PROVENANCE_ISSUER = 'https://token.actions.githubusercontent.com';
const MAX_ATTESTATION_BYTES = 4 * 1024 * 1024;
const LAUNCH_TIMEOUT_MS = 60_000;
const LINUX_PACKAGE_GUIDE = `${RELEASE_REPOSITORY}/blob/main/packaging/linux/README.md`;
/** Installed or deliberately preserved by the signed DEB/RPM. */
const LINUX_PACKAGE_PATHS = [
  '/usr/lib/palladin', '/etc/palladin', '/var/lib/palladin-runtime', '/run/palladin-runtime',
];
/** Set by AI agents and CI for the commands they run. */
const UNATTENDED_ENVIRONMENT = [
  'AI_AGENT', 'CI', 'CLAUDECODE', 'CODEX_SANDBOX', 'CODEX_THREAD_ID', 'CURSOR_AGENT', 'GEMINI_CLI',
  'OPENCLAW_SHELL', 'OPENCODE',
];

export type InstallLayout =
  | { kind: 'global'; packageRoot: string }
  | { kind: 'versioned'; root: string; link: string }
  | { kind: 'unsupported'; instruction: (version: string) => string };

export type SigstoreVerify = (bundle: unknown, tufCachePath: string) => Promise<void>;

export interface UpdateHost {
  current: string;
  platform: NodeJS.Platform;
  /** Real path of the running @palladin/cli package. */
  packageRoot: string;
  /** Path used to start the launcher, with symbolic links intact. */
  invokedPath: string;
  registry: string;
  publicKeyBase64: string;
  linuxPackagePaths: readonly string[];
  runtime(): { packageName: string; executable: string; workerExecutable?: string };
  npm(): { cli: string; verify: SigstoreVerify };
  /** Undefined when no person can answer, for example for an AI agent. */
  confirm(version: string): Promise<boolean> | undefined;
  rememberLatest(version: string): void;
  write(line: string): void;
}

export async function runUpdate(host: UpdateHost = systemHost()): Promise<number> {
  try {
    return await update(host);
  } catch (error) {
    host.write(`Error: ${error instanceof Error ? error.message : 'the update failed'}`);
    return 1;
  }
}

async function update(host: UpdateHost): Promise<number> {
  let latest: string;
  try {
    latest = await fetchLatestVersion(host.registry);
  } catch {
    throw new Error('could not read the latest version from the npm registry. Nothing was changed');
  }
  host.rememberLatest(latest);
  host.write(`Installed version: ${host.current}`);
  host.write(`Latest version:    ${latest}`);
  if (!isNewerVersion(latest, host.current)) {
    host.write('Palladin is up to date.');
    return 0;
  }

  const layout = detectLayout(host);
  if (layout.kind === 'unsupported') {
    host.write(`Nothing was changed. ${layout.instruction(latest)}`);
    return 1;
  }
  const answer = host.confirm(latest);
  if (answer === undefined) {
    host.write('Nothing was changed. Only the user can confirm an update: ask them to run `palladin update` in their own terminal.');
    return 1;
  }
  if (!await answer) {
    host.write('Update cancelled. Nothing was changed.');
    return 1;
  }

  const chromeHostInstalled = runLauncher(join(host.packageRoot, CLI_BIN), ['browser', 'status']).ok;
  const launcher = await install(host, layout, latest);
  host.write(`Palladin was updated from ${host.current} to ${latest}. Agent profiles were not changed.`);
  if (layout.kind === 'versioned') host.write(`The previous version remains in ${layout.root}.`);
  if (chromeHostInstalled && runLauncher(launcher, ['browser', 'install']).ok) {
    host.write('The Chrome host now uses the new version. Restart Chrome to reconnect the extension.');
  } else {
    host.write('If you use Palladin with Chrome, run `palladin browser install` and restart Chrome.');
  }
  host.write(`Restart running MCP servers and AI agents; until then they keep using ${host.current}.`);
  return 0;
}

export function detectLayout(host: UpdateHost): InstallLayout {
  const unsupported = (instruction: (version: string) => string): InstallLayout => (
    { kind: 'unsupported', instruction });
  if (host.platform === 'linux' && host.linuxPackagePaths.some(mayExist)) {
    return unsupported(() => `This computer uses the Linux DEB or RPM package. An administrator installs the matching signed package: ${LINUX_PACKAGE_GUIDE}`);
  }
  const { packageRoot } = host;
  const modules = dirname(dirname(packageRoot));
  const container = dirname(modules);
  const unknown = unsupported((version) => `Update this installation with the tool that installed it, using the exact version ${CLI_PACKAGE}@${version}.`);
  if (host.platform === 'win32' || packageRoot !== join(modules, CLI_PACKAGE)
    || basename(modules) !== 'node_modules') return unknown;
  if (packageRoot.split(sep).includes('_npx')) {
    return unsupported((version) => `npx does not install Palladin. Use the new version directly: npx --yes ${CLI_PACKAGE}@${version}`);
  }

  const globalStyle = basename(container) === 'lib' && !existsSync(join(container, 'package.json'));
  const root = globalStyle ? dirname(container) : container;
  if (isExactVersion(basename(root))) {
    const link = host.invokedPath;
    if (basename(root) !== host.current || link.startsWith(root + sep)
      || !linkTarget(link)?.startsWith(root + sep)) return unknown;
    return writable(dirname(root), dirname(link))
      ? { kind: 'versioned', root, link }
      : unsupported(() => `You do not have write access to ${dirname(root)} and ${dirname(link)}.`);
  }
  if (globalStyle && samePath(join(root, 'bin', 'palladin'), join(packageRoot, CLI_BIN))) {
    return writable(dirname(packageRoot), packageRoot)
      ? { kind: 'global', packageRoot }
      : unsupported((version) => `You do not have write access to ${packageRoot}. The account that owns it can run: npm install --global ${CLI_PACKAGE}@${version}`);
  }
  if (existsSync(join(container, 'package.json'))) {
    return unsupported((version) => `Palladin is a dependency of ${container}. Update it there: npm install --save-exact ${CLI_PACKAGE}@${version}`);
  }
  return unknown;
}

async function install(
  host: UpdateHost,
  layout: Exclude<InstallLayout, { kind: 'unsupported' }>,
  version: string,
): Promise<string> {
  const npm = host.npm();
  if (layout.kind === 'versioned' && mayExist(join(dirname(layout.root), version))) {
    throw new Error(`${join(dirname(layout.root), version)} already exists. Nothing was changed. Check that directory and remove it before you run the update again`);
  }
  // The same file system as the installation, so that switching is a rename.
  const staging = mkdtempSync(join(
    dirname(layout.kind === 'versioned' ? layout.root : layout.packageRoot), '.palladin-update-'));
  const interruption = new AbortController();
  const interrupt = (): void => interruption.abort();
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
  for (const signal of signals) process.on(signal, interrupt);
  let keepStaging = false;
  try {
    host.write('Downloading and verifying the new version...');
    await npmInstall(npm.cli, staging, host.registry, version, interruption.signal);
    const stagedPackage = join(staging, 'node_modules', CLI_PACKAGE);
    const tufCache = join(staging, 'tuf');
    await verifyStagedRelease(host, npm.verify, staging, tufCache, version);
    rmSync(tufCache, { recursive: true, force: true });
    assertStarts(join(stagedPackage, CLI_BIN), version);
    // A pending signal is delivered only when the event loop turns.
    await new Promise((resolveTurn) => setImmediate(resolveTurn));
    if (interruption.signal.aborted) throw new Error('the update was interrupted');

    if (layout.kind === 'global') {
      const { packageRoot } = layout;
      if (readJson(join(packageRoot, 'package.json')).version !== host.current) {
        throw new Error('the installation changed during the update');
      }
      const previous = join(staging, 'previous');
      const launcher = join(packageRoot, CLI_BIN);
      renameSync(packageRoot, previous);
      keepStaging = true;
      try {
        renameSync(stagedPackage, packageRoot);
        assertStarts(launcher, version);
      } catch (error) {
        if (existsSync(packageRoot)) renameSync(packageRoot, join(staging, 'failed'));
        renameSync(previous, packageRoot);
        keepStaging = false;
        throw error;
      }
      keepStaging = false;
      return launcher;
    }

    const destination = join(dirname(layout.root), version);
    const previousTarget = readlinkSync(layout.link);
    const launcher = join(destination, 'node_modules', CLI_PACKAGE, CLI_BIN);
    chmodSync(staging, 0o755);
    renameSync(staging, destination);
    try {
      replaceLink(layout.link, join(destination, 'node_modules', '.bin', 'palladin'));
      assertStarts(layout.link, version);
    } catch (error) {
      if (readlinkSync(layout.link) !== previousTarget) replaceLink(layout.link, previousTarget);
      rmSync(destination, { recursive: true, force: true });
      throw error;
    }
    return launcher;
  } catch (error) {
    const reason = error instanceof Error ? error.message : 'unknown failure';
    throw new Error(keepStaging
      ? `${reason}. The previous version could not be restored automatically; it is in ${join(staging, 'previous')}`
      : `${reason}. Palladin ${host.current} is still installed`);
  } finally {
    for (const signal of signals) process.off(signal, interrupt);
    if (!keepStaging) rmSync(staging, { recursive: true, force: true });
  }
}

async function npmInstall(
  npmCli: string,
  directory: string,
  registry: string,
  version: string,
  signal: AbortSignal,
): Promise<void> {
  const child = spawn(process.execPath, [
    npmCli, 'install',
    '--prefix', directory,
    '--registry', registry,
    `--@palladin:registry=${registry}`,
    '--install-strategy=nested', '--include=optional', '--no-global', '--save', '--save-exact',
    '--ignore-scripts', '--no-audit', '--no-fund', '--no-update-notifier', '--no-dry-run', '--package-lock', '--loglevel=error',
    `${CLI_PACKAGE}@${version}`,
  ], { cwd: directory, shell: false, stdio: ['ignore', 'ignore', 'inherit'], signal });
  const code = await new Promise<number | null>((resolveExit) => {
    child.once('error', () => resolveExit(null));
    child.once('close', resolveExit);
  });
  if (signal.aborted) throw new Error('the update was interrupted');
  if (code !== 0) throw new Error(`npm could not download ${CLI_PACKAGE}@${version}`);
}

async function verifyStagedRelease(
  host: UpdateHost,
  verify: SigstoreVerify,
  staging: string,
  tufCache: string,
  version: string,
): Promise<void> {
  const runtime = host.runtime();
  const cliPath = `node_modules/${CLI_PACKAGE}`;
  const runtimePath = `${cliPath}/node_modules/${runtime.packageName}`;
  // npm enforced these digests while it unpacked the packages.
  const { packages } = readJson(join(staging, 'node_modules', '.package-lock.json'));
  if (!isRecord(packages)
    || Object.keys(packages).sort().join('\0') !== [cliPath, runtimePath].sort().join('\0')) {
    throw new Error('the new version contains unexpected packages');
  }
  for (const [path, name, workflow] of [
    [cliPath, CLI_PACKAGE, 'release-meta.yml'],
    [runtimePath, runtime.packageName, 'release-platforms.yml'],
  ] as const) {
    const entry = packages[path];
    if (!isRecord(entry) || entry.version !== version || typeof entry.integrity !== 'string'
      || lstatSync(join(staging, path)).isSymbolicLink()) {
      throw new Error(`the downloaded package ${name} is not version ${version}`);
    }
    try {
      const attestations = await fetchRegistryJson(
        `${host.registry}/-/npm/v1/attestations/${name.replaceAll('/', '%2f')}@${version}`,
        30_000,
        MAX_ATTESTATION_BYTES,
      );
      await verifyProvenance(
        attestations, { name, version, workflow, integrity: entry.integrity },
        (bundle) => verify(bundle, tufCache),
      );
    } catch {
      throw new Error(`the origin of ${name}@${version} could not be verified`);
    }
  }
  try {
    const runtimeRoot = join(staging, runtimePath);
    const build = readFileSync(
      join(staging, cliPath, 'dist', 'runtime', 'version-policy-build.js'), 'utf8');
    // The trusted key comes from the running version, never from the downloaded one.
    const binding = verifyArtifactIntegrityBinding(
      Buffer.from(buildConstant(build, 'VERSION_POLICY_BUNDLE_BASE64'), 'base64'),
      {
        packageName: runtime.packageName,
        version,
        executableSha256: sha256File(join(runtimeRoot, runtime.executable)),
        sourceSha: buildConstant(build, 'RUNTIME_SOURCE_SHA'),
      },
      { publicKeyBase64: host.publicKeyBase64 },
    );
    if (runtime.workerExecutable !== undefined
      && sha256File(join(runtimeRoot, runtime.workerExecutable)) !== binding.workerExecutableSha256) {
      throw new Error('worker mismatch');
    }
  } catch {
    throw new Error(`the release signature of Palladin ${version} is not valid`);
  }
}

/** The certificate identity is the authority; the statement only binds it to the package bytes. */
export async function verifyProvenance(
  attestations: unknown,
  expected: { name: string; version: string; workflow: string; integrity: string },
  verify: (bundle: unknown) => Promise<void>,
): Promise<void> {
  const list = isRecord(attestations) ? attestations.attestations : undefined;
  const matches = Array.isArray(list)
    ? list.filter((item) => isRecord(item) && item.predicateType === PROVENANCE_PREDICATE) : [];
  const bundle: unknown = matches[0]?.bundle;
  if (matches.length !== 1 || !isRecord(bundle)) throw new Error('provenance is missing');
  await verify(bundle);

  const identity = `URI:${RELEASE_REPOSITORY}/.github/workflows/${expected.workflow}@refs/tags/v${expected.version}`;
  if (new X509Certificate(signingCertificate(bundle)).subjectAltName !== identity) {
    throw new Error('provenance names another workflow');
  }
  const envelope = isRecord(bundle.dsseEnvelope) ? bundle.dsseEnvelope : {};
  const statement: unknown = JSON.parse(Buffer.from(String(envelope.payload), 'base64').toString('utf8'));
  const subjects = isRecord(statement) && statement.predicateType === PROVENANCE_PREDICATE
    ? statement.subject : undefined;
  const subject: unknown = Array.isArray(subjects) && subjects.length === 1 ? subjects[0] : undefined;
  const digest = /^sha512-([A-Za-z0-9+/]{86}==)$/.exec(expected.integrity)?.[1];
  if (digest === undefined || !isRecord(subject) || !isRecord(subject.digest)
    || subject.name !== `pkg:npm/${expected.name.replaceAll('@', '%40')}@${expected.version}`
    || subject.digest.sha512 !== Buffer.from(digest, 'base64').toString('hex')) {
    throw new Error('provenance describes another package');
  }
}

function signingCertificate(bundle: Record<string, unknown>): Buffer {
  const material = isRecord(bundle.verificationMaterial) ? bundle.verificationMaterial : {};
  const chain = isRecord(material.x509CertificateChain)
    ? material.x509CertificateChain.certificates : undefined;
  // With both forms present, the verifier and this check could read different certificates.
  if ((material.certificate === undefined) === (material.x509CertificateChain === undefined)) {
    throw new Error('provenance certificate is ambiguous');
  }
  const certificate: unknown = material.certificate ?? (Array.isArray(chain) ? chain[0] : undefined);
  if (!isRecord(certificate) || typeof certificate.rawBytes !== 'string') {
    throw new Error('provenance certificate is missing');
  }
  return Buffer.from(certificate.rawBytes, 'base64');
}

function buildConstant(source: string, name: string): string {
  const values = [...source.matchAll(new RegExp(`^export const ${name} = "([A-Za-z0-9+/=]+)";$`, 'gm'))];
  const value = values[0]?.[1];
  if (values.length !== 1 || value === undefined) throw new Error('release inputs are missing');
  return value;
}

function runLauncher(path: string, args: readonly string[]): { ok: boolean; output: string } {
  const result = spawnSync(process.execPath, [path, ...args], {
    encoding: 'utf8',
    env: { ...process.env, PALLADIN_NO_UPDATE_CHECK: '1' },
    shell: false,
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: LAUNCH_TIMEOUT_MS,
  });
  return { ok: result.status === 0, output: result.stdout ?? '' };
}

function assertStarts(launcher: string, version: string): void {
  const { ok, output } = runLauncher(launcher, ['--version']);
  if (!ok || output.trim() !== `palladin ${version}`) {
    throw new Error(`Palladin ${version} does not start on this computer`);
  }
}

function replaceLink(link: string, target: string): void {
  const temporary = `${link}.palladin-update-${process.pid}`;
  symlinkSync(target, temporary);
  try {
    renameSync(temporary, link);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
}

function linkTarget(path: string): string | undefined {
  try {
    return resolve(realpathSync(dirname(path)), readlinkSync(path));
  } catch {
    return undefined;
  }
}

function samePath(left: string, right: string): boolean {
  try {
    return realpathSync(left) === realpathSync(right);
  } catch {
    return false;
  }
}

function writable(...paths: string[]): boolean {
  try {
    for (const path of paths) accessSync(path, fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** Only a definite absence counts as missing. */
function mayExist(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== 'ENOENT';
  }
}

function readJson(path: string): Record<string, unknown> {
  const value: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (!isRecord(value)) throw new Error(`${path} is invalid`);
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isUnattended(
  environment: NodeJS.ProcessEnv = process.env,
  interactive = process.stdin.isTTY === true && process.stderr.isTTY === true,
): boolean {
  return !interactive || UNATTENDED_ENVIRONMENT.some((name) => Boolean(environment[name]));
}

async function askForVersion(version: string): Promise<boolean> {
  const prompt = createInterface({ input: process.stdin, output: process.stderr });
  const closed = new Promise<string>((resolveClosed) => prompt.once('close', () => resolveClosed('')));
  try {
    const answer = await Promise.race([
      prompt.question(`Type ${version} to install it, or press Enter to cancel: `), closed,
    ]);
    return answer.trim() === version;
  } finally {
    prompt.close();
  }
}

/** npm already ships a Sigstore verifier, which keeps this launcher free of dependencies. */
function findNpm(): { cli: string; verify: SigstoreVerify } {
  const candidates = [
    join(dirname(process.execPath), '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    ...(process.env.PATH ?? '').split(delimiter).filter((path) => path.startsWith(sep))
      .map((path) => join(path, 'npm')),
  ];
  for (const candidate of candidates) {
    try {
      const cli = realpathSync(candidate);
      if (basename(cli) !== 'npm-cli.js') continue;
      const require = createRequire(cli);
      const { version } = require('sigstore/package.json') as { version: string };
      // Version 1 takes its options in another position and would silently ignore the issuer.
      if (Number(version.split('.')[0]) < 2) continue;
      const sigstore = require('sigstore') as {
        verify(bundle: unknown, options: { certificateIssuer: string; tufCachePath: string }): Promise<unknown>;
      };
      return {
        cli,
        verify: async (bundle, tufCachePath) => {
          await sigstore.verify(bundle, { certificateIssuer: PROVENANCE_ISSUER, tufCachePath });
        },
      };
    } catch {
      // Try the next npm installation.
    }
  }
  throw new Error('this update needs npm 10 or newer to verify the release. Nothing was changed');
}

function systemHost(): UpdateHost {
  return {
    current: NATIVE_RUNTIME_VERSION,
    platform: process.platform,
    packageRoot: realpathSync(fileURLToPath(new URL('../..', import.meta.url))),
    invokedPath: process.argv[1] ?? '',
    registry: PUBLIC_REGISTRY,
    publicKeyBase64: VERSION_POLICY_PUBLIC_KEY_BASE64,
    linuxPackagePaths: LINUX_PACKAGE_PATHS,
    runtime: () => {
      const { packageName, packageRoot, executable, workerExecutable } = resolveInstalledRuntime();
      return {
        packageName,
        executable: relative(packageRoot, executable),
        ...(workerExecutable === undefined
          ? {} : { workerExecutable: relative(packageRoot, workerExecutable) }),
      };
    },
    npm: findNpm,
    confirm: (version) => (isUnattended() ? undefined : askForVersion(version)),
    rememberLatest: (version) => {
      const path = updateStatePath();
      if (path !== undefined) {
        writeUpdateState(path, { latest: version, nextCheckAt: Date.now() + 24 * 60 * 60 * 1000 });
      }
    },
    write: (line) => { process.stderr.write(`${line}\n`); },
  };
}
