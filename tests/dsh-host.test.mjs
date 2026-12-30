import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { apply } from '../lib/index.mjs';

const require = createRequire(import.meta.url);
const manifest = require('../package.json');
const toolsMeta = require('@deepseek-ai/dsh-tools/package.json');

const DSH_VERSION = '>=0.4.0-alpha.3 <0.4.1-0';
import {
  evaluatePluginCompatibility,
  getDshRuntimeVersion,
} from '@deepseek-ai/dsh-app-boot';
const semver = createRequire(
  require.resolve('@deepseek-ai/dsh-app-boot'),
)('semver');

function assertHostRequirements(metadata) {
  assert.equal(
    metadata.engines?.node,
    '^24.22.3 || >=26.13.1',
    'engines.node must declare the supported Node.js range',
  );
  assert.equal(
    metadata.engines?.dsh,
    DSH_VERSION,
    'engines.dsh must declare the supported DSH version',
  );
  assert.deepEqual(
    metadata.peerDependencies,
    { '@deepseek-ai/dsh-tools': DSH_VERSION },
    'peerDependencies must pin @deepseek-ai/dsh-tools to the supported DSH version',
  );
}

function assertPluginDeclarations(metadata) {
  assert.equal(
    metadata.main,
    'lib/index.mjs',
    'plugin entry declaration must be lib/index.mjs',
  );
  assert.equal(
    metadata.dsh?.bundle?.patch,
    './cordis.patch.yml',
    'dsh.bundle.patch must declare the bundle patch',
  );
}

function assertPackagingWhitelist(metadata) {
  assert.ok(Array.isArray(metadata.files), 'files must be an array');
  assert.ok(
    metadata.files.includes('lib/index.mjs'),
    'files must include the plugin entry without ./',
  );
  assert.ok(
    metadata.files.includes('lib/confirm-1024.mjs'),
    'files must include the EN-PQ-1024 confirmation module without ./',
  );
  assert.ok(
    metadata.files.includes('cordis.patch.yml'),
    'files must include the bundle patch without ./',
  );
}

test('npm package version is 0.4.4', () => {
  assert.equal(manifest.version, '0.4.4');
});

test('manifest declares the approved DSH compatibility range', () => {
  assertHostRequirements(manifest);
});

test('installed DSH runtime and tools fit the declared peer', () => {
  const runtimeVersion = getDshRuntimeVersion();
  assert.equal(toolsMeta.version, runtimeVersion);
  assert.equal(
    manifest.peerDependencies['@deepseek-ai/dsh-tools'],
    DSH_VERSION,
  );
  assert.ok(semver.satisfies(runtimeVersion, DSH_VERSION));
  assert.equal(
    evaluatePluginCompatibility(manifest, {}, runtimeVersion),
    undefined,
  );
});

test('synthetic versions exercise the DSH evaluator and npm peer range', () => {
  const versions = [
    ['0.3.9', false],
    ['0.4.0-alpha.2', false],
    ['0.4.0-alpha.3', true],
    ['0.4.0-alpha.3+build.7', true],
    ['0.4.0-alpha.10', true],
    ['0.4.0-beta.1', true],
    ['0.4.0-rc.1', true],
    ['0.4.0-rc.2', true],
    ['0.4.0', true],
    ['0.4.0+build.7', true],
    ['0.4.1-0', false],
    ['0.4.1-alpha.1', false],
    ['0.4.1-rc.1', false],
    ['0.4.1', false],
    ['0.5.0', false],
  ];

  for (const [version, compatible] of versions) {
    const candidate = {
      ...manifest,
      engines: { ...manifest.engines, dsh: DSH_VERSION },
      peerDependencies: {
        ...manifest.peerDependencies,
        '@deepseek-ai/dsh-tools': DSH_VERSION,
      },
    };
    const evaluated = evaluatePluginCompatibility(candidate, {}, version);
    const peerCompatible = semver.satisfies(
      version,
      candidate.peerDependencies['@deepseek-ai/dsh-tools'],
    );
    assert.equal(evaluated === undefined, compatible, `evaluator ${version}`);
    assert.equal(peerCompatible, compatible, `peer ${version}`);
  }
});

test('DSH engine validation takes precedence over conflicting peers', () => {
  const version = '0.4.0-alpha.3';
  const engineWins = {
    ...manifest,
    engines: { ...manifest.engines, dsh: DSH_VERSION },
    peerDependencies: {
      ...manifest.peerDependencies,
      '@deepseek-ai/dsh-tools': '<0.4.0-alpha.3',
    },
  };
  assert.equal(evaluatePluginCompatibility(engineWins, {}, version), undefined);
  assert.equal(
    semver.satisfies(
      version,
      engineWins.peerDependencies['@deepseek-ai/dsh-tools'],
    ),
    false,
  );

  const invalidEngine = {
    ...engineWins,
    engines: { ...engineWins.engines, dsh: 'invalid' },
    peerDependencies: {
      ...engineWins.peerDependencies,
      '@deepseek-ai/dsh-tools': DSH_VERSION,
    },
  };
  assert.notEqual(
    evaluatePluginCompatibility(invalidEngine, {}, version),
    undefined,
  );
  assert.ok(
    semver.satisfies(
      version,
      invalidEngine.peerDependencies['@deepseek-ai/dsh-tools'],
    ),
  );
});

test('DSH checks every peer when engines.dsh is absent', () => {
  const version = '0.4.0-alpha.3';
  const engines = { ...manifest.engines };
  delete engines.dsh;
  const fallback = { ...manifest, engines };
  assert.equal(evaluatePluginCompatibility(fallback, {}, version), undefined);

  const incompatibleExtraPeer = {
    ...fallback,
    peerDependencies: {
      ...fallback.peerDependencies,
      '@deepseek-ai/dsh-app-boot': '<0.4.0-alpha.3',
    },
  };
  assert.notEqual(
    evaluatePluginCompatibility(incompatibleExtraPeer, {}, version),
    undefined,
  );
});

test('manifest declares the plugin entry and bundle patch', () => {
  assertPluginDeclarations(manifest);
});

test('packaging whitelist includes the entry and bundle patch', () => {
  assertPackagingWhitelist(manifest);
});

// This is a mocked context; the dsh-test CI job covers a real DSH cold start.
test('mock context via the real plugin entry registers all five tools', async () => {
  assert.equal(typeof apply, 'function');
  const names = [];
  await apply({
    effect: f => f(),
    logger: { info() {} },
    tools: { register: t => names.push(t.name) },
  });
  assert.deepEqual([...names].sort(), [
    'encrypted_file_pack',
    'encrypted_file_unpack',
    'sip_decrypt',
    'sip_encrypt',
    'sip_handshake',
  ]);
});

test('host requirements reject a changed Node.js engine range', () => {
  const variant = structuredClone(manifest);
  variant.engines.node = '*';
  assert.throws(() => assertHostRequirements(variant), /engines\.node/);
});

test('host requirements reject a changed DSH engine version', () => {
  const variant = structuredClone(manifest);
  variant.engines.dsh = '0.4.0-rc.0';
  assert.throws(() => assertHostRequirements(variant), /engines\.dsh/);
});

test('host requirements reject a changed dsh-tools peer version', () => {
  const variant = structuredClone(manifest);
  variant.peerDependencies['@deepseek-ai/dsh-tools'] = '0.4.0-rc.0';
  assert.throws(() => assertHostRequirements(variant), /peerDependencies/);
});

test('declaration checks reject a missing plugin entry', () => {
  const variant = structuredClone(manifest);
  delete variant.main;
  assert.throws(
    () => assertPluginDeclarations(variant),
    /plugin entry declaration/,
  );
});

test('declaration checks reject a missing bundle patch', () => {
  const variant = structuredClone(manifest);
  delete variant.dsh.bundle.patch;
  assert.throws(
    () => assertPluginDeclarations(variant),
    /dsh\.bundle\.patch/,
  );
});

test('whitelist checks reject removal of the plugin entry', () => {
  const variant = structuredClone(manifest);
  variant.files = variant.files.filter(file => file !== 'lib/index.mjs');
  assert.throws(
    () => assertPackagingWhitelist(variant),
    /files must include the plugin entry/,
  );
});

test('whitelist checks reject removal of the EN-PQ-1024 confirmation module', () => {
  const variant = structuredClone(manifest);
  variant.files = variant.files.filter(file => file !== 'lib/confirm-1024.mjs');
  assert.throws(() => assertPackagingWhitelist(variant));
});
test('whitelist checks reject removal of the bundle patch', () => {
  const variant = structuredClone(manifest);
  variant.files = variant.files.filter(file => file !== 'cordis.patch.yml');
  assert.throws(
    () => assertPackagingWhitelist(variant),
    /files must include the bundle patch/,
  );
});
