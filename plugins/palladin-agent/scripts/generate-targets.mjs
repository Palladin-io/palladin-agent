import { mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { dirname, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const pluginSourceRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const checkOnly = process.argv.includes('--check');
const version = '0.1.0-preview.2';
const codexVersion = `${version}+codex.20261203120000`;

const canonicalSkill = await readFile(
  resolve(pluginSourceRoot, 'core/skills/palladin-browser-login/SKILL.md'),
  'utf8',
);
const providerReference = await readFile(
  resolve(pluginSourceRoot, 'core/skills/palladin-browser-login/references/provider-contract.md'),
  'utf8',
);
const connectionSetup = await readFile(
  resolve(pluginSourceRoot, 'core/skills/palladin-browser-login/references/connection-setup.md'),
  'utf8',
);
const providerContract = await readFile(
  resolve(pluginSourceRoot, 'core/provider-contract.json'),
  'utf8',
);
const icon = await readFile(resolve(pluginSourceRoot, 'core/assets/icon.png'));

const defaultAuthorizationMarkers = [
  '<!-- palladin-default-authorization:start -->\n',
  '<!-- palladin-default-authorization:end -->\n',
];
const [defaultAuthorizationStart, defaultAuthorizationEnd] = defaultAuthorizationMarkers.map(
  (marker) => canonicalSkill.indexOf(marker),
);
if (defaultAuthorizationStart < 0 || defaultAuthorizationEnd <= defaultAuthorizationStart) {
  throw new Error('Canonical skill is missing the default authorization section markers');
}
const genericRules = [
  '# Palladin default authorization',
  '',
  '<!-- Generated from plugins/palladin-agent/core/skills/palladin-browser-login/SKILL.md; do not edit. -->',
  '',
  'Add these rules to the persistent instructions of an Agent runtime without a Palladin plugin.',
  'The Agent needs the `palladin` CLI paired with a saved profile, or the Palladin MCP server',
  'started with `palladin mcp serve`.',
  '',
  canonicalSkill
    .slice(
      defaultAuthorizationStart + defaultAuthorizationMarkers[0].length,
      defaultAuthorizationEnd,
    )
    .trimEnd(),
  '',
].join('\n');

const metadata = {
  version,
  description: 'Preview of Palladin credential workflows and secure browser injection.',
  author: {
    name: 'Palladin.io',
    url: 'https://palladin.io',
  },
  homepage: 'https://palladin.io',
  repository: 'https://github.com/Palladin-io/palladin-agent',
  license: 'Apache-2.0',
  keywords: ['palladin', 'password-manager', 'browser-login', 'agent'],
};

const mcpCommand = {
  command: 'palladin',
  args: ['mcp', 'serve'],
};

const codexManifest = {
  name: 'palladin-agent',
  ...metadata,
  version: codexVersion,
  skills: './skills/',
  mcpServers: './.mcp.json',
  interface: {
    displayName: 'Palladin',
    shortDescription: 'Use granted credentials through Palladin',
    longDescription:
      'Palladin lets Codex discover granted credentials, deliberately retrieve them or use them in local execution when requested, and inject credentials into an exact browser tab through the paired Palladin extension.',
    developerName: 'Palladin.io',
    category: 'Productivity',
    capabilities: [
      'Credential discovery',
      'Explicit credential retrieval',
      'Local credential execution',
      'Browser credential injection',
    ],
    websiteURL: 'https://palladin.io',
    defaultPrompt: [
      'Sign me in to this website with Palladin.',
      'Find a credential I can use through Palladin.',
      'Run this command with a granted Palladin credential.',
    ],
    brandColor: '#E54645',
    composerIcon: './assets/icon.png',
    logo: './assets/icon.png',
  },
};

const claudeManifest = {
  name: 'palladin-agent',
  ...metadata,
};

const portableManifest = {
  $schema: 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json',
  name: 'palladin-agent',
  ...metadata,
};

const portableMcp = {
  $schema: 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json',
  mcpServers: {
    palladin: {
      type: 'stdio',
      ...mcpCommand,
    },
  },
};

const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
const targets = [
  {
    id: 'codex',
    manifestPath: '.codex-plugin/plugin.json',
    manifest: codexManifest,
    mcpPath: '.mcp.json',
    mcp: { mcpServers: { palladin: mcpCommand } },
    extraFiles: {
      'assets/icon.png': icon,
      'skills/palladin-browser-login/agents/openai.yaml': [
        'interface:',
        '  display_name: "Palladin Browser Login"',
        '  short_description: "Sign in and use credentials without exposing their values"',
        '  default_prompt: "Use $palladin-browser-login to sign in on the exact browser tab through Palladin."',
        '',
      ].join('\n'),
    },
  },
  {
    id: 'claude',
    manifestPath: '.claude-plugin/plugin.json',
    manifest: claudeManifest,
    mcpPath: '.mcp.json',
    mcp: { mcpServers: { palladin: mcpCommand } },
    extraFiles: {},
  },
  {
    id: 'openclaw',
    manifestPath: 'plugin.json',
    manifest: portableManifest,
    mcpPath: 'mcp.json',
    mcp: portableMcp,
    extraFiles: {},
  },
  {
    id: 'hermes',
    manifestPath: 'plugin.json',
    manifest: portableManifest,
    mcpPath: 'mcp.json',
    mcp: portableMcp,
    extraFiles: {},
  },
];

const mismatches = [];

async function reportUnexpectedArtifacts(root, expectedPaths) {
  for (const artifact of await listTargetArtifacts(root)) {
    if (!artifact.regularFile || !expectedPaths.has(artifact.relativePath)) {
      mismatches.push(`${artifact.path} (unexpected generated artifact)`);
    }
  }
}

async function listTargetArtifacts(root) {
  const artifacts = [];

  async function walk(directory) {
    const entries = await readdir(directory, { withFileTypes: true }).catch((error) => {
      if (error.code === 'ENOENT') return [];
      throw error;
    });

    for (const entry of entries) {
      const path = resolve(directory, entry.name);
      if (entry.isDirectory()) {
        await walk(path);
        continue;
      }
      artifacts.push({
        path,
        relativePath: relative(root, path).split(sep).join('/'),
        regularFile: entry.isFile(),
      });
    }
  }

  await walk(root);
  return artifacts;
}

async function materialize(path, content) {
  const expected = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
  if (checkOnly) {
    const current = await readFile(path).catch(() => undefined);
    if (!current?.equals(expected)) mismatches.push(path);
    return;
  }
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, expected);
}

for (const target of targets) {
  const root = resolve(pluginSourceRoot, `targets/${target.id}/palladin-agent`);
  const hostAdapter = await readFile(
    resolve(pluginSourceRoot, `core/adapters/${target.id}.md`),
    'utf8',
  );
  const files = {
    [target.manifestPath]: json(target.manifest),
    [target.mcpPath]: json(target.mcp),
    'palladin-provider-contract.json': providerContract,
    'skills/palladin-browser-login/SKILL.md': canonicalSkill,
    'skills/palladin-browser-login/references/provider-contract.md': providerReference,
    'skills/palladin-browser-login/references/connection-setup.md': connectionSetup,
    'skills/palladin-browser-login/references/host-browser.md': hostAdapter,
    ...target.extraFiles,
  };

  if (checkOnly) {
    await reportUnexpectedArtifacts(root, new Set(Object.keys(files)));
  } else {
    await rm(root, { recursive: true, force: true });
  }

  for (const [relativePath, content] of Object.entries(files)) {
    await materialize(resolve(root, relativePath), content);
  }
}

const genericRoot = resolve(pluginSourceRoot, 'targets/generic');
const genericRulesPath = 'palladin-default-authorization.md';
if (checkOnly) {
  await reportUnexpectedArtifacts(genericRoot, new Set([genericRulesPath]));
} else {
  await rm(genericRoot, { recursive: true, force: true });
}
await materialize(resolve(genericRoot, genericRulesPath), genericRules);

if (mismatches.length > 0) {
  throw new Error(`Generated plugin targets are stale:\n${mismatches.join('\n')}`);
}
