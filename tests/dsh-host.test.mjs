import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { apply } from '../lib/index.mjs';

const require = createRequire(import.meta.url);
const manifest = require('../package.json');
const toolsMeta = require('@deepseek-ai/dsh-tools/package.json');

test('manifest declares exact DSH 0.4.0-rc.1 host compatibility', () => {
  assert.equal(manifest.engines.dsh, '0.4.0-rc.1');
  assert.equal(manifest.engines.node, '^24.22.3 || >=26.13.1');
  assert.deepEqual(manifest.peerDependencies, { '@deepseek-ai/dsh-tools': '0.4.0-rc.1' });
});

test('installed dsh-tools version matches the declared peer exactly', () => {
  assert.equal(toolsMeta.version, '0.4.0-rc.1');
  assert.equal(manifest.peerDependencies['@deepseek-ai/dsh-tools'], toolsMeta.version);
});

test('cold start via real plugin entry registers all five tools', async () => {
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
