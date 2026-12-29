import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { apply } from '../lib/index.mjs';
import { confirm1024 } from '../lib/confirm-1024.mjs';

const registered = new Map();
apply({
  effect: callback => callback(), logger: { info() {} },
  tools: { register(tool) { registered.set(tool.name, tool); } },
});
const handshake = options => registered.get('sip_handshake').execute({
  psk: randomBytes(32).toString('hex'), ...options,
});
const onlySummary = response => assert.ok(Object.keys(response).every(
  field => ['ok', 'suite', 'algorithm', 'keys_match', 'steps', 'public_key_bytes', 'ciphertext_bytes'].includes(field),
));

test('five registered dsh tools, no implicit suite conversion', async () => {
  assert.equal(registered.size, 5);
  for (const suite of ['unsupported', '', 'EN-PQ-512']) {
    assert.equal((await handshake({suite})).ok, false);
  }
  await assert.rejects(handshake({suite: null}), {name: 'ToolArgsError'});
  await assert.rejects(handshake({suite: 'EN-PQ-1024', export_keys: 'true'}), {name: 'ToolArgsError'});
});

test('all five dsh renderers project public summaries only', () => {
  const privateFields = {
    plaintext: 'omit', encryption_key_hex: 'omit', auth_key_hex: 'omit', replay_key_hex: 'omit',
    hello_wire_hex: 'omit', auth_wire_hex: 'omit', error: 'omit', file_name: 'omit', output_path: 'omit',
  };
  for (const tool of registered.values()) {
    for (const ok of [false, true]) {
      const blocks = tool.output.render({psk: 'omit'}, {ok, ...privateFields});
      assert.deepEqual(blocks, [{type: 'text', text: JSON.stringify({ok})}]);
    }
  }
});

test('metadata check uses exact types and all five fields', () => {
  const m = {suite: 'EN-PQ-1024', keys_match: true, steps: 3, public_key_bytes: 1568, ciphertext_bytes: 1568};
  assert.equal(confirm1024(m), true);
  for (const k of Object.keys(m)) {
    const partial = {...m};
    delete partial[k];
    assert.equal(confirm1024(partial), false);
    assert.equal(confirm1024({...m,[k]: k === 'suite' ? 'EN-PQ' : String(m[k])}), false);
  }
});

test('new suite returns summary, opt-in keys work for a round trip', async () => {
  const suite = 'EN-PQ-1024';
  const summary = await handshake({suite});
  onlySummary(summary);
  assert.ok(summary.ok && confirm1024(summary));
  const exported = await handshake({suite, export_keys: true});
  assert.ok(exported.ok && confirm1024(exported));
  for (const name of ['hello', 'auth']) {
    assert.ok(exported[name + '_bytes'] === exported[name + '_wire_hex'].length / 2);
  }
  const blocks = registered.get('sip_handshake').output.render({}, exported);
  const {keys_match, steps, public_key_bytes, ciphertext_bytes} = summary;
  assert.deepEqual(JSON.parse(blocks[0].text), {ok: true, suite, keys_match, steps, public_key_bytes, ciphertext_bytes});
  const key_hex = exported.encryption_key_hex;
  assert.ok(typeof key_hex === 'string' && key_hex.length === 64);
  const plaintext = 'SIP · round trip ' + '中文往返'.repeat(24000);
  const box = await registered.get('sip_encrypt').execute({key_hex, plaintext});
  assert.equal(box.ok, true);
  assert.equal(box.algorithm, 'ChaCha20-Poly1305 AEAD');
  const {ciphertext_hex, nonce_hex, auth_tag_hex} = box;
  const result = await registered.get('sip_decrypt').execute({key_hex, ciphertext_hex, nonce_hex, auth_tag_hex});
  assert.ok(result.ok && result.plaintext === plaintext);
});

test('EN-PQ exposes public metadata and renders exactly six public fields', async () => {
  const result = await handshake({suite: 'EN-PQ', export_keys: false});
  onlySummary(result);
  assert.ok(result.ok);
  assert.equal(result.suite, 'EN-PQ');
  assert.equal(result.keys_match, true);
  assert.equal(result.steps, 3);
  assert.equal(result.public_key_bytes, 1184);
  assert.equal(result.ciphertext_bytes, 1088);

  const blocks = registered.get('sip_handshake').output.render({}, result);
  assert.equal(blocks[0].type, 'text');
  assert.deepEqual(JSON.parse(blocks[0].text), {
    ok: true,
    suite: 'EN-PQ',
    keys_match: true,
    steps: 3,
    public_key_bytes: 1184,
    ciphertext_bytes: 1088,
  });
});
for (const suite of [undefined, 'EN-PQ', 'ZH']) {
  test((suite ?? 'default EN') + ' retains its default and supports summary-only mode', async () => {
    const options = suite === undefined ? {} : {suite};
    const legacy = await handshake(options);
    assert.ok(legacy.ok && legacy.keys_match && legacy.suite === (suite ?? 'EN'));
    assert.ok(typeof legacy.encryption_key_hex === 'string' && legacy.hello_wire_hex && legacy.auth_wire_hex);
    const summary = await handshake({...options,export_keys:false});
    assert.ok(summary.ok && summary.keys_match && summary.suite === (suite ?? 'EN'));
    onlySummary(summary);
  });
}
