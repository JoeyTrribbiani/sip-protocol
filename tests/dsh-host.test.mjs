import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { apply } from '../lib/index.mjs';

const require = createRequire(import.meta.url);
const manifest = require('../package.json');
const toolsMeta = require('@deepseek-ai/dsh-tools/package.json');

const DSH_VERSION = '0.4.0-rc.1';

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

test('npm package version is 0.4.2', () => {
  assert.equal(manifest.version, '0.4.2');
});

test('manifest declares exact DSH 0.4.0-rc.1 host compatibility', () => {
  assertHostRequirements(manifest);
});

test('installed dsh-tools version matches the declared peer exactly', () => {
  assert.equal(toolsMeta.version, DSH_VERSION);
  assert.equal(
    manifest.peerDependencies['@deepseek-ai/dsh-tools'],
    toolsMeta.version,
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
