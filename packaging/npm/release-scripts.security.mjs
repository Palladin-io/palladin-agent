import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import {
  mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { gzipSync } from 'node:zlib';
import {
  canonicalizeVersionPolicyEnvelope,
  canonicalizeVersionPolicyPayload,
  parseAndVerifyVersionPolicy,
} from '../../dist/runtime/version-policy.js';
import { PLATFORM_PACKAGE_NAMES, PUBLIC_PACKAGE_NAMES } from './release-policy.mjs';

const scripts = resolve('packaging/npm');
const sha = '0123456789abcdef0123456789abcdef01234567';

function run(script, args, options = {}) {
  return execFileSync(process.execPath, [join(scripts, script), ...args], { encoding: 'utf8', ...options });
}

function failing(script, args) {
  return spawnSync(process.execPath, [join(scripts, script), ...args], { encoding: 'utf8' });
}

function writeJson(path, value) {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}

function fixture() {
  return mkdtempSync(join(tmpdir(), 'palladin-release-script-'));
}

function signedPolicyFixture() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const payload = {
    artifacts: [{
      executableSha256: '11'.repeat(32),
      packageName: '@palladin/runtime-linux-x64-gnu',
      sourceSha: sha,
      version: '1.2.2',
      workerExecutableSha256: '22'.repeat(32),
    }],
    schemaVersion: 2,
  };
  const signature = sign(
    null,
    Buffer.from(canonicalizeVersionPolicyPayload(payload)),
    privateKey,
  ).toString('base64');
  const envelope = canonicalizeVersionPolicyEnvelope({ signed: payload, signature });
  return {
    envelope,
    publicKey: publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'),
  };
}

function metaManifest(overrides = {}) {
  return {
    name: '@palladin/cli',
    version: '1.2.3',
    description: 'fixture',
    private: true,
    license: 'Apache-2.0',
    repository: { type: 'git', url: 'https://example.test/source.git' },
    homepage: 'https://example.test',
    bugs: { url: 'https://example.test/issues' },
    files: [
      'dist/bin/', 'dist/runtime/',
      'dist/inject-contract.js', 'dist/inject-contract.d.ts',
      'dist/form-map.js', 'dist/form-map.d.ts',
      'README.md', 'LICENSE', 'NOTICE',
      'THIRD_PARTY_NOTICES.md', 'SBOM.cdx.json', 'SECURITY.md',
    ],
    workspaces: ['packages/*'],
    publishConfig: { access: 'public', provenance: true },
    type: 'module',
    exports: {
      './inject-contract': {
        types: './dist/inject-contract.d.ts',
        import: './dist/inject-contract.js',
      },
      './form-map': {
        types: './dist/form-map.d.ts',
        import: './dist/form-map.js',
      },
    },
    bin: { palladin: './dist/bin/palladin.js' },
    scripts: { build: 'tsc', test: 'vitest run' },
    devDependencies: { typescript: '1.0.0' },
    engines: { node: '>=20.5.0' },
    optionalDependencies: Object.fromEntries(PLATFORM_PACKAGE_NAMES.map((name) => [name, '1.2.3'])),
    ...overrides,
  };
}

function createMetaSource(root, manifest = metaManifest()) {
  mkdirSync(join(root, 'dist/bin'), { recursive: true });
  mkdirSync(join(root, 'dist/runtime'), { recursive: true });
  writeFileSync(join(root, 'dist/bin/palladin.js'), 'fixture');
  writeFileSync(join(root, 'dist/runtime/native-dispatch.js'), 'fixture');
  for (const file of [
    'inject-contract.js', 'inject-contract.d.ts', 'form-map.js', 'form-map.d.ts',
  ]) writeFileSync(join(root, 'dist', file), file);
  for (const file of [
    'README.md', 'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md', 'SBOM.cdx.json', 'SECURITY.md',
  ]) writeFileSync(join(root, file), file);
  writeJson(join(root, 'package.json'), manifest);
}

test('stages only the publishable meta package and preserves the private source', () => {
  const root = fixture();
  try {
    const source = join(root, 'source');
    const output = join(root, 'stage');
    mkdirSync(source);
    createMetaSource(source);
    const before = readFileSync(join(source, 'package.json'), 'utf8');
    run('stage-meta-package.mjs', ['--source', source, '--output-dir', output, '--version', '1.2.3']);
    const staged = JSON.parse(readFileSync(join(output, 'package.json'), 'utf8'));
    assert.equal(staged.private, undefined);
    assert.equal(staged.scripts, undefined);
    assert.equal(staged.devDependencies, undefined);
    assert.deepEqual(staged.optionalDependencies, metaManifest().optionalDependencies);
    assert.deepEqual(staged.exports, metaManifest().exports);
    for (const file of [
      'inject-contract.js', 'inject-contract.d.ts', 'form-map.js', 'form-map.d.ts',
    ]) assert.equal(readFileSync(join(output, 'dist', file), 'utf8'), file);
    assert.equal(readFileSync(join(source, 'package.json'), 'utf8'), before);
    assert.deepEqual(readdirSync(output).sort(), [
      'LICENSE', 'NOTICE', 'README.md', 'SBOM.cdx.json', 'SECURITY.md',
      'THIRD_PARTY_NOTICES.md', 'dist', 'package.json',
    ]);
    for (const file of ['LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md']) {
      assert.equal(readFileSync(join(output, file), 'utf8'), readFileSync(join(source, file), 'utf8'));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('meta staging rejects lifecycle scripts, version ranges, and symlinked publish files', () => {
  const root = fixture();
  try {
    const lifecycle = join(root, 'lifecycle');
    mkdirSync(lifecycle);
    createMetaSource(lifecycle, metaManifest({ scripts: { install: 'steal-secrets' } }));
    let result = failing('stage-meta-package.mjs', ['--source', lifecycle, '--output-dir', join(root, 'out-1'), '--version', '1.2.3']);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /forbidden lifecycle script/);

    const ranged = join(root, 'ranged');
    mkdirSync(ranged);
    createMetaSource(ranged, metaManifest({
      optionalDependencies: { ...metaManifest().optionalDependencies, [PLATFORM_PACKAGE_NAMES[0]]: '^1.2.3' },
    }));
    result = failing('stage-meta-package.mjs', ['--source', ranged, '--output-dir', join(root, 'out-2'), '--version', '1.2.3']);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /exact version/);

    const linked = join(root, 'linked');
    mkdirSync(linked);
    createMetaSource(linked);
    rmSync(join(linked, 'SECURITY.md'));
    symlinkSync(join(linked, 'README.md'), join(linked, 'SECURITY.md'));
    result = failing('stage-meta-package.mjs', ['--source', linked, '--output-dir', join(root, 'out-3'), '--version', '1.2.3']);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /symbolic link/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('creates exactly nine inert bootstrap packages without mutating source files', () => {
  const root = fixture();
  try {
    const output = join(root, 'bootstrap');
    const sourceBefore = readFileSync('package.json', 'utf8');
    run('stage-bootstrap-packages.mjs', ['--output-dir', output]);
    assert.deepEqual(readdirSync(output).sort(), PUBLIC_PACKAGE_NAMES.map((name) => name.slice('@palladin/'.length)).sort());
    for (const name of PUBLIC_PACKAGE_NAMES) {
      const directory = join(output, name.slice('@palladin/'.length));
      const manifest = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8'));
      assert.equal(manifest.name, name);
      assert.equal(manifest.version, '0.0.0-bootstrap');
      for (const forbidden of ['private', 'bin', 'scripts', 'dependencies', 'optionalDependencies', 'devDependencies']) {
        assert.equal(manifest[forbidden], undefined);
      }
      assert.deepEqual(manifest.files, ['LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md']);
      assert.deepEqual(readdirSync(directory).sort(), [
        'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md', 'package.json',
      ]);
      for (const file of manifest.files) {
        assert.equal(readFileSync(join(directory, file), 'utf8'), readFileSync(file, 'utf8'));
      }
    }
    assert.equal(readFileSync('package.json', 'utf8'), sourceBefore);
    const duplicate = failing('stage-bootstrap-packages.mjs', ['--output-dir', output]);
    assert.notEqual(duplicate.status, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('generates and verifies deterministic release metadata, then detects tampering', () => {
  const root = fixture();
  try {
    const artifact = join(root, 'agent-1.2.3.tgz');
    const sbom = join(root, 'release.spdx.json');
    const manifest = join(root, 'release-manifest.json');
    const checksums = join(root, 'SHA256SUMS');
    writeFileSync(artifact, 'signed artifact bytes');
    writeJson(sbom, { spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT' });
    const args = ['--artifacts', root, '--version', '1.2.3', '--source-sha', sha, '--sbom', sbom, '--manifest', manifest, '--checksums', checksums];
    run('generate-release-manifest.mjs', args);
    run('verify-release-manifest.mjs', args);
    const release = JSON.parse(readFileSync(manifest, 'utf8'));
    assert.deepEqual(release, {
      schemaVersion: 1,
      version: '1.2.3',
      sourceSha: sha,
      artifacts: [{
        filename: 'agent-1.2.3.tgz',
        size: 21,
        sha256: createHash('sha256').update('signed artifact bytes').digest('hex'),
        sbom: {
          filename: 'release.spdx.json',
          sha256: createHash('sha256').update(readFileSync(sbom)).digest('hex'),
        },
      }],
    });
    writeFileSync(artifact, 'tampered');
    const tampered = failing('verify-release-manifest.mjs', args);
    assert.notEqual(tampered.status, 0);
    assert.match(tampered.stderr, /does not exactly match/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function tarHeader(path, size) {
  const header = Buffer.alloc(512);
  header.write(path, 0, 100, 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  header.write('00000000000\0', 136, 12, 'ascii');
  header.fill(32, 148, 156);
  header[156] = 48;
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let checksum = 0;
  for (const byte of header) checksum += byte;
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return header;
}

function writePackageArchive(path, manifest) {
  const body = Buffer.from(JSON.stringify(manifest));
  const padding = Buffer.alloc(Math.ceil(body.length / 512) * 512 - body.length);
  writeFileSync(path, gzipSync(Buffer.concat([tarHeader('package/package.json', body.length), body, padding, Buffer.alloc(1024)])));
}

test('accepts only one exact, inert tarball for every supported platform package', () => {
  const root = fixture();
  try {
    for (const name of PLATFORM_PACKAGE_NAMES) {
      const filename = `${name.slice('@palladin/'.length)}-1.2.3.tgz`;
      writePackageArchive(join(root, filename), {
        name,
        version: '1.2.3',
      });
    }
    writeFileSync(join(root, 'palladin-runtime-setup-x64-1.2.3.zip'), 'signed ancillary installer');
    run('verify-platform-release-set.mjs', ['--directory', root, '--version', '1.2.3']);
    writeFileSync(join(root, 'palladin-runtime_1.2.3_amd64.deb'), 'deferred system package');
    const systemPackage = failing('verify-platform-release-set.mjs', ['--directory', root, '--version', '1.2.3']);
    assert.notEqual(systemPackage.status, 0);
    assert.match(systemPackage.stderr, /outside the npm platform release/);
    rmSync(join(root, 'palladin-runtime_1.2.3_amd64.deb'));

    const first = PLATFORM_PACKAGE_NAMES[0];
    writePackageArchive(join(root, `${first.slice('@palladin/'.length)}-1.2.3.tgz`), {
      name: first,
      version: '1.2.3',
      scripts: { postinstall: 'steal-secrets' },
    });
    const lifecycle = failing('verify-platform-release-set.mjs', ['--directory', root, '--version', '1.2.3']);
    assert.notEqual(lifecycle.status, 0);
    assert.match(lifecycle.stderr, /forbidden lifecycle script/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('release workflows restrict direct publishing to protected OIDC release jobs', () => {
  const workflowDirectory = resolve('.github/workflows');
  const workflows = readdirSync(workflowDirectory)
    .filter((name) => name.endsWith('.yml') || name.endsWith('.yaml'));
  const directPublishes = [];
  const tokenConsumers = [];

  for (const workflow of workflows) {
    const contents = readFileSync(join(workflowDirectory, workflow), 'utf8');
    for (const match of contents.matchAll(/uses:\s+([^\s#]+)/g)) {
      const action = match[1];
      if (!action.startsWith('./')) {
        assert.match(action, /@[0-9a-f]{40}$/, `${workflow} contains an unpinned action: ${action}`);
      }
    }
    if (/\bnpm publish\b/.test(contents)) directPublishes.push(workflow);
    if (/NODE_AUTH_TOKEN|NPM_TOKEN/.test(contents)) tokenConsumers.push(workflow);
  }

  assert.deepEqual(directPublishes.sort(), ['release-meta.yml', 'release-platforms.yml']);
  assert.deepEqual(tokenConsumers, []);
  const platformRelease = readFileSync(join(workflowDirectory, 'release-platforms.yml'), 'utf8');
  const metaRelease = readFileSync(join(workflowDirectory, 'release-meta.yml'), 'utf8');
  const finalRelease = readFileSync(join(workflowDirectory, 'release-finalize.yml'), 'utf8');
  assert.doesNotMatch(platformRelease, /secrets:\s+inherit/);
  assert.match(platformRelease, /npm publish "\$package" --tag candidate/);
  assert.match(metaRelease, /INPUTS_VERSION: \$\{\{ inputs\.version \}\}/);
  assert.match(metaRelease, /npm publish "\$RUNNER_TEMP\/stage-assets\/palladin-cli-\$\{INPUTS_VERSION\}\.tgz" --tag "\$dist_tag"/);
  assert.match(metaRelease, /dist_tag=latest/);
  assert.match(metaRelease, /if \[\[ "\$INPUTS_VERSION" == 0\.0\.10 \|\| "\$INPUTS_VERSION" == 0\.0\.12 \|\| "\$INPUTS_VERSION" == 0\.0\.13 \|\| "\$INPUTS_VERSION" == 0\.0\.14 \|\| "\$INPUTS_VERSION" == 0\.0\.15 \|\| "\$INPUTS_VERSION" == 0\.0\.16 \]\]; then dist_tag=preview; fi/);
  for (const [contents, job] of [[platformRelease, 'stage-platforms'], [metaRelease, 'stage-meta'], [finalRelease, 'finalize']]) {
    const publishingJob = contents.slice(contents.indexOf(`\n  ${job}:`));
    assert.match(publishingJob, /github\.triggering_actor == 'patryk-roguszewski'/);
  }
  for (const contents of [platformRelease, metaRelease, finalRelease]) {
    assert.match(contents, /github\.actor == 'patryk-roguszewski'/);
    assert.match(contents, /github\.triggering_actor == 'patryk-roguszewski'/);
    assert.match(contents, /test "\$GITHUB_REF" = "refs\/tags\/\$RELEASE_TAG"/);
    assert.match(contents, /git merge-base --is-ancestor/);
    assert.match(contents, /group: palladin-npm-release/);
  }
});

test('release finalization preserves the security gates except for the documented 0.0.9 QA deferral', () => {
  const workflow = readFileSync(resolve('.github/workflows/release-finalize.yml'), 'utf8');
  assert.match(workflow, /if: github\.actor == 'patryk-roguszewski'/);
  assert.match(workflow, /test "\$VERSION" != 0\.0\.10/);
  assert.match(workflow, /needs: \[authorize, compatibility, smoke-native, smoke-musl\]/);
  assert.ok(workflow.includes('[[ "$source_sha" =~ ^[0-9a-f]{40}$ ]]'));
  assert.match(workflow, /test -f "\$assets\/adversarial-report\.json"/);
  assert.match(workflow, /test -f "\$assets\/adversarial-report\.md"/);
  assert.match(workflow, /test -f "\$assets\/adversarial-approval\.json"/);
  assert.match(workflow, /test -f "\$assets\/lifecycle-report\.json"/);
  assert.match(workflow, /test -f "\$assets\/lifecycle-report\.md"/);
  assert.match(workflow, /test -f "\$assets\/lifecycle-approval\.json"/);
  const qaCondition = 'if [[ "$VERSION" != 0.0.9 && "$VERSION" != 0.0.19 && "$VERSION" != 0.0.20 && "$VERSION" != 0.0.21 && "$VERSION" != 0.0.22 && "$VERSION" != 0.0.23 && "$VERSION" != 0.0.24 && "$VERSION" != 0.0.25 && "$VERSION" != 0.0.26 && "$VERSION" != 0.0.27 && "$VERSION" != 0.0.28 ]]; then';
  assert.equal(workflow.split(qaCondition).length - 1, 2);
  assert.match(workflow, /if \(process\.env\.VERSION !== '0\.0\.9' && process\.env\.VERSION !== '0\.0\.19' && process\.env\.VERSION !== '0\.0\.20' && process\.env\.VERSION !== '0\.0\.21' && process\.env\.VERSION !== '0\.0\.22' && process\.env\.VERSION !== '0\.0\.23' && process\.env\.VERSION !== '0\.0\.24' && process\.env\.VERSION !== '0\.0\.25' && process\.env\.VERSION !== '0\.0\.26' && process\.env\.VERSION !== '0\.0\.27' && process\.env\.VERSION !== '0\.0\.28'\) \{/);
  for (const [version, requiresQa] of [['0.0.9', false], ['0.0.19', false], ['0.0.20', false], ['0.0.21', false], ['0.0.22', false], ['0.0.23', false], ['0.0.24', false], ['0.0.25', false], ['0.0.26', false], ['0.0.27', false], ['0.0.28', false], ['0.0.18', true], ['0.0.29', true], ['0.0.280', true], ['0.0.270', true], ['0.0.260', true], ['0.0.250', true], ['0.0.240', true], ['0.0.230', true], ['0.0.220', true], ['0.0.200', true], ['0.0.210', true], ['0.0.190', true]]) {
    const status = spawnSync('bash', ['-eu', '-c', `${qaCondition} exit 0; fi; exit 1`], { env: { ...process.env, VERSION: version } }).status;
    assert.equal(status === 0, requiresQa, version);
  }
  assert.doesNotMatch(workflow, /QA remains pending/);
  assert.match(workflow, /--directory "\$platform_packages" --version "\$VERSION"/);
  assert.match(workflow, /expected-release-assets\.txt/);
  assert.match(workflow, /actual-release-assets\.txt/);
  assert.match(workflow, /cmp --silent "\$RUNNER_TEMP\/expected-release-assets\.txt"/);
  assert.match(workflow, /node security\/adversarial\/report\.mjs validate/);
  assert.match(workflow, /--source-sha "\$SOURCE_SHA"/);
  assert.match(workflow, /--json "\$assets\/adversarial-report\.json"/);
  assert.match(workflow, /--markdown "\$assets\/adversarial-report\.md"/);
  assert.match(workflow, /node security\/adversarial\/verify-release-artifacts\.mjs/);
  assert.match(workflow, /--platform-manifest "\$assets\/release-manifest\.json"/);
  assert.match(workflow, /--agent-manifest "\$assets\/release-manifest-agent\.json"/);
  assert.match(workflow, /node security\/adversarial\/operator-approval\.mjs verify/);
  assert.match(workflow, /--approval "\$assets\/adversarial-approval\.json"/);
  assert.match(workflow, /adversarial-report\.json\|adversarial-report\.md\|adversarial-approval\.json\) continue/);
  assert.match(workflow, /node security\/lifecycle\/report\.mjs validate/);
  assert.match(workflow, /node security\/lifecycle\/verify-release-artifacts\.mjs/);
  assert.match(workflow, /node security\/lifecycle\/operator-approval\.mjs verify/);
  assert.match(workflow, /--approval "\$assets\/lifecycle-approval\.json"/);
  assert.match(workflow, /lifecycle-report\.json\|lifecycle-report\.md\|lifecycle-approval\.json\) continue/);
  assert.doesNotMatch(workflow, /report\.mjs validate[^]*\|\| true/);
  assert.ok(
    workflow.indexOf('node security/adversarial/report.mjs validate')
      < workflow.indexOf('gh release edit "${INPUTS_RELEASE_TAG}"'),
  );
});

test('only authorized preview versions select preview and cannot finalize', () => {
  const meta = readFileSync(resolve('.github/workflows/release-meta.yml'), 'utf8').replaceAll('\r\n', '\n');
  const final = readFileSync(resolve('.github/workflows/release-finalize.yml'), 'utf8').replaceAll('\r\n', '\n');
  const channel = meta.match(/          dist_tag=latest\n([^]*?)\n          npm publish/);
  assert.ok(channel);
  const guards = [...final.matchAll(/^          test "\$VERSION" != .+$/gm)]
    .map(([line]) => line).join('\n');
  assert.ok(guards);
  const finalizeCondition = final.match(/\n  finalize:\n(?:    #.*\n)?    if: (.+)\n/);
  assert.ok(finalizeCondition);
  const finalizeAllowed = new Function('inputs', 'github',
    `return (${finalizeCondition[1]});`);
  const owner = { actor: 'patryk-roguszewski', triggering_actor: 'patryk-roguszewski' };
  for (const [version, tag, canFinalize] of [
    ['0.0.9', 'latest', true],
    ['0.0.10', 'preview', false],
    ['0.0.11', 'latest', true],
    ['0.0.12', 'preview', false],
    ['0.0.13', 'preview', false],
    ['0.0.14', 'preview', false],
    ['0.0.15', 'preview', false],
    ['0.0.16', 'preview', false],
    ['0.0.17', 'latest', true],
    ['0.0.18', 'latest', false],
    ['0.0.180', 'latest', true],
    ['0.0.19', 'latest', true],
    ['0.0.20', 'latest', true],
    ['0.0.21', 'latest', true],
    ['0.0.22', 'latest', true],
    ['0.0.23', 'latest', true],
    ['0.0.24', 'latest', true],
    ['0.0.25', 'latest', true],
    ['0.0.26', 'latest', true],
    ['0.0.27', 'latest', true],
    ['0.0.28', 'latest', true],
    ['0.0.29', 'latest', true],
    ['0.0.200', 'latest', true],
    ['0.0.120', 'latest', true],
  ]) {
    const env = { ...process.env, INPUTS_VERSION: version, VERSION: version };
    const actual = execFileSync('bash', ['-eu', '-c',
      `dist_tag=latest\n${channel[1]}\nprintf '%s' "$dist_tag"`,
    ], { env, encoding: 'utf8' });
    assert.equal(actual, tag, version);
    assert.equal(spawnSync('bash', ['-eu', '-c', guards], { env }).status === 0
      && finalizeAllowed({ version }, owner), canFinalize, version);
  }
  // QA-deferred 0.0.18 still passes authorize, so its public meta and `latest` smokes run.
  assert.equal(spawnSync('bash', ['-eu', '-c', guards], { env: { ...process.env, VERSION: '0.0.18' } }).status, 0);
});

test('preview deferral never bypasses artifact gates or extends to later versions', () => {
  const workflow = readFileSync(resolve('.github/workflows/release-meta.yml'), 'utf8').replaceAll('\r\n', '\n');
  const stage = workflow.slice(workflow.indexOf('\n  stage-meta:'));
  const condition = stage.match(/\n    if: >-\n([^]*?)\n    runs-on:/);
  assert.ok(condition);
  const github = { actor: 'patryk-roguszewski', triggering_actor: 'patryk-roguszewski' };
  const needs = Object.fromEntries(
    ['authorize', 'linux-system', 'prepare-meta', 'artifact-smoke', 'approve-adversarial', 'approve-lifecycle']
      .map((name) => [name, { result: name.startsWith('approve-') ? 'skipped' : 'success' }]),
  );
  // GitHub accepts hyphenated needs keys; evaluate the same condition using bracket syntax.
  const evaluate = new Function('inputs', 'needs', 'github', 'cancelled',
    `return (${condition[1].replace(/needs\.([a-z]+(?:-[a-z]+)+)/g, "needs['$1']")});`);
  for (const [version, expected] of [['0.0.10', true], ['0.0.12', true], ['0.0.11', false], ['0.0.13', true], ['0.0.14', true], ['0.0.15', true], ['0.0.16', true], ['0.0.17', false], ['0.0.18', true], ['0.0.19', true], ['0.0.20', true], ['0.0.21', true], ['0.0.22', true], ['0.0.23', true], ['0.0.24', true], ['0.0.25', true], ['0.0.26', true], ['0.0.27', true], ['0.0.28', true], ['0.0.29', false], ['0.0.280', false], ['0.0.270', false], ['0.0.260', false], ['0.0.250', false], ['0.0.240', false], ['0.0.230', false], ['0.0.220', false], ['0.0.200', false], ['0.0.210', false], ['0.0.180', false], ['0.0.190', false], ['0.0.160', false], ['0.0.150', false], ['0.0.140', false], ['0.0.130', false], ['0.0.120', false]]) {
    assert.equal(evaluate({ version }, needs, github, () => false), expected, version);
  }
  for (const gate of ['authorize', 'linux-system', 'prepare-meta', 'artifact-smoke']) {
    assert.equal(evaluate({ version: '0.0.16' }, { ...needs, [gate]: { result: 'failure' } }, github, () => false), false, gate);
  }
  assert.equal(evaluate({ version: '0.0.16' }, needs, github, () => true), false);
  assert.equal(evaluate({ version: '0.0.16' }, needs, { ...github, triggering_actor: 'another-user' }, () => false), false);
  const approved = { ...needs, 'approve-adversarial': { result: 'success' }, 'approve-lifecycle': { result: 'success' } };
  assert.equal(evaluate({ version: '0.0.17' }, approved, github, () => false), true);
  assert.equal(evaluate({ version: '0.0.18' }, { ...needs, 'artifact-smoke': { result: 'failure' } }, github, () => false), false);
});

test('meta-package staging preserves signed artifacts and limits authorized test versions to preview', () => {
  const workflow = readFileSync(resolve('.github/workflows/release-meta.yml'), 'utf8');
  const reportValidations = [...workflow.matchAll(/node security\/adversarial\/report\.mjs validate/g)];
  const artifactValidations = [
    ...workflow.matchAll(/node security\/adversarial\/verify-release-artifacts\.mjs/g),
  ];
  const lifecycleReportValidations = [
    ...workflow.matchAll(/node security\/lifecycle\/report\.mjs validate/g),
  ];
  const lifecycleArtifactValidations = [
    ...workflow.matchAll(/node security\/lifecycle\/verify-release-artifacts\.mjs/g),
  ];
  const stageOffset = workflow.indexOf('npm publish "$RUNNER_TEMP/stage-assets/palladin-cli-${INPUTS_VERSION}.tgz" --tag "$dist_tag"');

  assert.equal(reportValidations.length, 2);
  assert.equal(artifactValidations.length, 2);
  assert.equal(lifecycleReportValidations.length, 2);
  assert.equal(lifecycleArtifactValidations.length, 2);
  assert.ok(stageOffset > 0);
  assert.ok(reportValidations.every((match) => match.index < stageOffset));
  assert.ok(artifactValidations.every((match) => match.index < stageOffset));
  assert.ok(lifecycleReportValidations.every((match) => match.index < stageOffset));
  assert.ok(lifecycleArtifactValidations.every((match) => match.index < stageOffset));
  assert.match(workflow, /test -f "\$assets\/\$filename"/);
  assert.match(workflow, /--json "\$approval\/adversarial-report\.json"/);
  assert.match(workflow, /--markdown "\$approval\/adversarial-report\.md"/);
  assert.match(workflow, /for filename in adversarial-report\.json adversarial-report\.md/);
  assert.match(workflow, /for filename in lifecycle-report\.json lifecycle-report\.md/);
  assert.match(workflow, /mv "\$assets\/\$filename" "\$evidence\/\$filename"/);
  assert.match(workflow, /"palladin-cli-\$VERSION\.tgz" release-manifest-agent\.json/);
  assert.match(workflow, /\[\[ \$meta_count -eq 0 \|\| \$meta_count -eq 5 \]\]/);
  assert.doesNotMatch(workflow, /rm -f "\$assets"\/palladin-cli-\*\.tgz/);
  assert.ok(
    workflow.indexOf('mv "$assets/$filename" "$evidence/$filename"')
      < workflow.indexOf('node packaging/npm/verify-release-manifest.mjs'),
  );
  assert.match(workflow, /name: Revalidate the exact candidate and applicable release gates/);
  assert.match(workflow, /--platform-manifest "\$assets\/release-manifest\.json"/);
  assert.match(workflow, /--agent-manifest "\$assets\/release-manifest-agent\.json"/);
  assert.match(workflow, /name: KMS-sign the owner-approved adversarial evidence/);
  assert.match(workflow, /name: KMS-sign the owner-approved platform lifecycle evidence/);
  assert.match(workflow, /gcloud kms asymmetric-sign/);
  assert.match(workflow, /operator-approval\.mjs assemble/);
  assert.match(workflow, /operator-approval\.mjs verify/);
  assert.match(workflow, /--approval "\$approval\/adversarial-approval\.json"/);
  assert.match(workflow, /--approval "\$approval\/lifecycle-approval\.json"/);
  assert.match(workflow, /prepare-meta:[^]*needs: \[authorize, compatibility, smoke-native, smoke-musl\]/);
  assert.match(workflow, /stage-meta:[^]*needs: \[authorize, linux-system, prepare-meta, artifact-smoke, approve-adversarial, approve-lifecycle\]/);
  assert.match(workflow, /!cancelled\(\) && needs\.authorize\.result == 'success'/);
  assert.doesNotMatch(workflow.slice(workflow.indexOf('\n  stage-meta:')), /always\(\)/);
  const artifactSmokeOffset = workflow.indexOf('\n  artifact-smoke:');
  const approveAdversarialOffset = workflow.indexOf('\n  approve-adversarial:');
  assert.ok(artifactSmokeOffset > 0 && approveAdversarialOffset > artifactSmokeOffset);
  assert.match(
    workflow.slice(artifactSmokeOffset, approveAdversarialOffset),
    /\n    needs: \[authorize, prepare-meta\]\r?\n/,
  );
  assert.match(workflow, /lifecycle_ready: \$\{\{ steps\.release_set\.outputs\.lifecycle_ready \}\}/);
  assert.match(workflow, /approve-lifecycle:[^]*if: inputs\.version != '0\.0\.9' && inputs\.version != '0\.0\.10' && inputs\.version != '0\.0\.12' && inputs\.version != '0\.0\.13' && inputs\.version != '0\.0\.14' && inputs\.version != '0\.0\.15' && inputs\.version != '0\.0\.16' && inputs\.version != '0\.0\.18' && inputs\.version != '0\.0\.19' && inputs\.version != '0\.0\.20' && inputs\.version != '0\.0\.21' && inputs\.version != '0\.0\.22' && inputs\.version != '0\.0\.23' && inputs\.version != '0\.0\.24' && inputs\.version != '0\.0\.25' && inputs\.version != '0\.0\.26' && inputs\.version != '0\.0\.27' && inputs\.version != '0\.0\.28' && needs\.authorize\.outputs\.lifecycle_ready == 'true'/);
  assert.match(workflow, /inputs\.version == '0\.0\.9' \|\| inputs\.version == '0\.0\.10'/);
  assert.match(workflow, /\[\[ \$lifecycle_count -eq 0 \|\| \$lifecycle_count -eq 2 \]\]/);
  const prepareOffset = workflow.indexOf('\n  prepare-meta:');
  const approveLifecycleOffset = workflow.indexOf('\n  approve-lifecycle:');
  assert.ok(prepareOffset > 0 && approveLifecycleOffset > 0);
  assert.match(workflow.slice(prepareOffset, workflow.indexOf('\n  stage-meta:')), /The exact `@palladin\/cli` candidate was attached to the draft release but was not published to npm/);
  assert.doesNotMatch(workflow.slice(prepareOffset, workflow.indexOf('\n  stage-meta:')), /npm publish/);
  assert.doesNotMatch(workflow, /adversarial\/report\.mjs validate[^]*\|\| true/);
  assert.doesNotMatch(workflow, /lifecycle\/report\.mjs validate[^]*\|\| true/);
});

test('CI policy fixture signs exact staged Linux bytes with an ephemeral matching key', () => {
  const root = fixture();
  try {
    const packages = ['@palladin/runtime-linux-x64-gnu', '@palladin/runtime-linux-x64-musl'];
    const packageRoots = packages.map((name) => {
      const packageRoot = join(root, name.split('/').at(-1));
      mkdirSync(join(packageRoot, 'bin'), { recursive: true });
      writeJson(join(packageRoot, 'package.json'), { name, version: '1.2.3' });
      writeFileSync(join(packageRoot, 'bin/palladin-linux-client'), `client: ${name}`);
      writeFileSync(join(packageRoot, 'bin/palladin-worker'), `worker: ${name}`);
      return packageRoot;
    });
    const bundle = join(root, 'policy.json');
    const privateKey = join(root, 'policy-private.pem');
    const publicKey = join(root, 'policy.pub');
    run('generate-version-policy-ci-key.mjs', [
      '--output-private-key', privateKey,
      '--output-public-key', publicKey,
    ]);
    run('generate-version-policy-ci-fixture.mjs', [
      '--package-root', packageRoots[0],
      '--package-root', packageRoots[1],
      '--version', '1.2.3',
      '--source-sha', sha,
      '--private-key', privateKey,
      '--public-key', publicKey,
      '--output-bundle', bundle,
    ]);
    rmSync(privateKey);
    const policy = parseAndVerifyVersionPolicy(readFileSync(bundle), {
      publicKeyBase64: readFileSync(publicKey, 'utf8'),
      }).signed;
    assert.deepEqual(policy.artifacts.map((artifact) => artifact.packageName), packages);
    for (const artifact of policy.artifacts) {
      const packageRoot = packageRoots[packages.indexOf(artifact.packageName)];
      assert.equal(
        artifact.executableSha256,
        createHash('sha256').update(readFileSync(join(packageRoot, 'bin/palladin-linux-client')))
          .digest('hex'),
      );
      assert.equal(
        artifact.workerExecutableSha256,
        createHash('sha256').update(readFileSync(join(packageRoot, 'bin/palladin-worker')))
          .digest('hex'),
      );
    }
    assert.deepEqual(readdirSync(root).sort(), [
      'policy.json', 'policy.pub', 'runtime-linux-x64-gnu', 'runtime-linux-x64-musl',
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('configured policy constants stay typed as strings for production compilation', () => {
  const root = fixture();
  try {
    const { envelope, publicKey } = signedPolicyFixture();
    const bundle = join(root, 'policy.json');
    mkdirSync(join(root, 'src/runtime'), { recursive: true });
    writeFileSync(bundle, envelope);
    run('configure-version-policy-build.mjs', [
      '--public-key', publicKey,
      '--source-sha', sha,
      '--bundle', bundle,
    ], { cwd: root });
    const generated = readFileSync(join(root, 'src/runtime/version-policy-build.ts'), 'utf8');
    for (const name of [
      'VERSION_POLICY_PUBLIC_KEY_BASE64',
      'RUNTIME_SOURCE_SHA', 'VERSION_POLICY_BUNDLE_BASE64',
    ]) {
      assert.match(generated, new RegExp(`export const ${name}: string =`));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('saved signed policy must match the current release payload exactly', () => {
  const root = fixture();
  try {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const payload = {
      artifacts: PLATFORM_PACKAGE_NAMES.map((packageName) => ({
        executableSha256: '11'.repeat(32),
        packageName,
        sourceSha: sha,
        version: '1.2.3',
        workerExecutableSha256: '22'.repeat(32),
      })),
      schemaVersion: 2,
      };
    const canonical = canonicalizeVersionPolicyPayload(payload);
    const signature = sign(null, Buffer.from(canonical), privateKey).toString('base64');
    const bundle = join(root, 'candidate.json');
    const expected = join(root, 'expected.json');
    writeFileSync(bundle, canonicalizeVersionPolicyEnvelope({ signed: payload, signature }));
    writeFileSync(expected, canonical);
    const args = [
      '--public-key', publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'),
      '--source-sha', sha, '--bundle', bundle, '--version', '1.2.3',
      '--expected-payload', expected,
    ];
    run('verify-version-policy-build.mjs', args);
    writeFileSync(expected, canonicalizeVersionPolicyPayload({ ...payload, artifacts: payload.artifacts.map((artifact) => ({ ...artifact, workerExecutableSha256: '33'.repeat(32) })) }));
    assert.notEqual(failing('verify-version-policy-build.mjs', args).status, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('release policy assembler accepts raw gcloud signature bytes and rejects altered bytes', () => {
  const root = fixture();
  try {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const payload = {
      artifacts: [{
        executableSha256: '11'.repeat(32),
        packageName: '@palladin/runtime-linux-x64-gnu',
        sourceSha: sha,
        version: '1.2.3',
        workerExecutableSha256: '22'.repeat(32),
      }],
      schemaVersion: 2,
    };
    const payloadFile = join(root, 'payload.json');
    const signatureFile = join(root, 'signature.bin');
    const outputFile = join(root, 'policy.json');
    const payloadBytes = canonicalizeVersionPolicyPayload(payload);
    const signatureBytes = sign(null, Buffer.from(payloadBytes), privateKey);
    writeFileSync(payloadFile, payloadBytes);
    writeFileSync(signatureFile, signatureBytes);
    const publicKeyBase64 = publicKey.export({ format: 'der', type: 'spki' })
      .subarray(-32).toString('base64');
    const args = [
      '--payload', payloadFile,
      '--signature', signatureFile,
      '--public-key', publicKeyBase64,
      '--output', outputFile,
    ];
    run('assemble-version-policy-envelope.mjs', args);
    assert.deepEqual(
      parseAndVerifyVersionPolicy(readFileSync(outputFile), { publicKeyBase64 }).signed,
      payload,
    );
    signatureBytes[0] ^= 1;
    writeFileSync(signatureFile, signatureBytes);
    assert.notEqual(failing('assemble-version-policy-envelope.mjs', args).status, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('release policy generator binds all exact executables and rejects a symlink', () => {
  const root = fixture();
  try {
    const modules = join(root, 'node_modules');
    const output = join(root, 'payload.json');
    const executables = new Map([
      ['@palladin/runtime-darwin-arm64', 'PalladinRuntime.app/Contents/MacOS/palladin'],
      ['@palladin/runtime-linux-arm64-gnu', 'bin/palladin-linux-client'],
      ['@palladin/runtime-linux-arm64-musl', 'bin/palladin-linux-client'],
      ['@palladin/runtime-linux-x64-gnu', 'bin/palladin-linux-client'],
      ['@palladin/runtime-linux-x64-musl', 'bin/palladin-linux-client'],
    ]);
    for (const [name, executable] of executables) {
      const packageRoot = join(modules, ...name.split('/'));
      mkdirSync(join(packageRoot, executable, '..'), { recursive: true });
      writeJson(join(packageRoot, 'package.json'), {
        name,
        version: '1.2.3',
      });
      writeFileSync(join(packageRoot, executable), `signed fixture: ${name}`);
      if (name.includes('/runtime-linux-')) {
        writeFileSync(join(packageRoot, 'bin/palladin-worker'), `signed worker fixture: ${name}`);
      }
    }
    const args = [
      '--node-modules', modules,
      '--version', '1.2.3',
      '--source-sha', sha,
      '--output', output,
    ];
    run('generate-version-policy-release.mjs', args);
    const payload = JSON.parse(readFileSync(output, 'utf8'));
    assert.equal(payload.schemaVersion, 2);
    assert.equal(payload.artifacts.length, 5);
    assert.ok(payload.artifacts.every((artifact) => /^[0-9a-f]{64}$/.test(
      artifact.workerExecutableSha256,
    )));

    const retryOutput = join(root, 'retry-payload.json');
    const retryArgs = [...args];
    retryArgs[retryArgs.indexOf('--output') + 1] = retryOutput;
    run('generate-version-policy-release.mjs', retryArgs);
    assert.deepEqual(JSON.parse(readFileSync(retryOutput, 'utf8')), payload);

    const linked = join(
      modules,
      '@palladin/runtime-linux-x64-gnu/bin/palladin-linux-client',
    );
    unlinkSync(linked);
    symlinkSync(join(modules, '@palladin/runtime-linux-x64-musl/bin/palladin-linux-client'), linked);
    const rejected = failing('generate-version-policy-release.mjs', args);
    assert.notEqual(rejected.status, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
