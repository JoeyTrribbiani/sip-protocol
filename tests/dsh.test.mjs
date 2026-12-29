import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { apply } from '../lib/index.mjs';
import { confirm1024 } from '../lib/confirm-1024.mjs';

import { createSipDefense } from '../lib/index.mjs';

const registered = new Map();
const testAgents = new Map();
let nextAgent = 0;
apply({
  effect: callback => callback(), logger: { info() {}, warn() {} },
  agents: { get: id => testAgents.get(id) },
  tools: { register(tool) {
    registered.set(tool.name, { ...tool, output: tool.output, async execute(args) {
      const agent = { id: String(++nextAgent) };
      testAgents.set(agent.id, agent);
      try {
        return await tool.execute(args, { agent, callId: 'call', signal: new AbortController().signal });
      } finally {
        testAgents.delete(agent.id);
      }
    } });
  } },
}, { allowKeyExport: true });

function sipCase(request, config) {
  const agent = { id: 'a' }, agents = new Map([['a', agent]]), logs = [];
  const ctx = { agents: { get: id => agents.get(id) }, approval: { request },
    logger: { warn: (...args) => logs.push(args) } };
  const exec = { agent, callId: 'call', signal: new AbortController().signal };
  return { ctx, exec, agents, logs, guard: createSipDefense(ctx, config) };
}
const sipError = error => ({ ok: false, error });

test('仅信任当前注册对象，所有套件默认只给摘要', async () => {
  const { guard, exec, ctx, agents, logs } = sipCase();
  const seen = [];
  const run = guard('sip_handshake', (args, e) => {
    assert.equal(e, exec);
    seen.push(args.export_keys);
    return { ok: true, data: 7 };
  });
  const forged = { agent: exec.agent, approved: true, allowKeyExport: true };
  for (const e of [{}, { agent: { id: 'a' } }, { agent: { id: '' } }]) {
    assert.deepEqual(await run(forged, e), sipError('identity_denied'));
  }
  agents.delete('a');
  assert.deepEqual(await run(forged, exec), sipError('identity_denied'));
  agents.set('a', exec.agent);
  for (const suite of ['EN', 'ZH', 'EN-PQ', 'EN-PQ-1024']) {
    assert.deepEqual(await run({ suite }, exec), { ok: true, data: 7 });
  }
  assert.deepEqual(await run({ ...forged, export_keys: true }, exec), sipError('isolated'));
  assert.deepEqual(seen, [false, false, false, false]);
  assert.deepEqual(logs.at(-1), ['isolated']);
  const other = createSipDefense(ctx, { allowKeyExport: true });
  await other('sip_handshake', a => ({ ok: true, value: seen.push(a.export_keys) }))({ export_keys: true }, exec);
  assert.equal(seen.at(-1), true);
});

test('异常立即跨工具隔离，审批单飞且获批后须显式重试', async () => {
  const pending = Promise.withResolvers();
  let calls = 0, requests = 0;
  const { guard, exec, agents, logs } = sipCase(async opts => {
    requests++;
    assert.equal(opts.agent, exec.agent);
    assert.equal(opts.toolName, 'encrypted_file_pack');
    assert.equal(opts.callId, 'call');
    assert.ok(opts.signal);
    return pending.promise;
  });
  const fail = guard('sip_encrypt', () => { throw Error('private'); });
  const run = guard('encrypted_file_pack', () => ({ ok: true, n: ++calls }));
  assert.deepEqual(await fail({}, exec), sipError('operation_failed'));
  assert.deepEqual(logs, [['operation_failed']]);
  const blocked = run({}, exec);
  assert.deepEqual(await run({}, exec), sipError('isolated'));
  assert.equal(requests, 1);
  const peer = { id: 'b' };
  agents.set('b', peer);
  assert.equal((await run({}, { agent: peer })).n, 1);
  pending.resolve('allowed-once');
  assert.deepEqual(await blocked, sipError('recovered_retry'));
  assert.equal(calls, 1);
  assert.equal((await run({}, exec)).n, 2);
});

test('取消、主体替换和较晚完成的失败均使审批失效', async () => {
  for (const mode of ['abort', 'replace', 'failure']) {
    const p = Promise.withResolvers(), late = Promise.withResolvers();
    const { guard, exec, agents } = sipCase(async () => p.promise);
    const ac = new AbortController();
    exec.signal = ac.signal;
    const job = guard('sip_encrypt', () => late.promise)({}, exec);
    const run = guard('sip_decrypt', () => ({ ok: false, error: 'private' }));
    assert.deepEqual(await run({}, exec), sipError('operation_failed'));
    const recovery = run({}, exec);
    if (mode === 'abort') ac.abort();
    if (mode === 'replace') agents.set('a', { id: 'a' });
    if (mode === 'failure') {
      late.resolve({ ok: false });
      assert.deepEqual(await job, sipError('operation_failed'));
    }
    if (mode !== 'abort') p.resolve('allowed-once');
    assert.deepEqual(await recovery, sipError('isolated'));
    late.resolve({ ok: true });
    await job;
  }
});

test('缺少审批、拒绝、预取消及无响应均不放行', async () => {
  const { ctx, guard, exec } = sipCase(undefined, { approvalTimeoutMs: 10 });
  const run = guard('sip_encrypt', () => ({ ok: false }));
  await run({}, exec);
  const blocked = async e => assert.deepEqual(await run({}, e), sipError('isolated'));
  delete ctx.approval;
  await blocked(exec);
  let n = 0;
  ctx.approval = { request: async () => { n++; return 'denied'; } };
  await blocked({ ...exec, signal: AbortSignal.abort() });
  assert.equal(n, 0);
  await blocked(exec);
  assert.equal(n, 1);
  ctx.approval.request = () => new Promise(() => {});
  await blocked(exec);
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
  test((suite ?? 'default EN') + ' defaults to summary and supports explicit export', async () => {
    const options = suite === undefined ? {} : {suite};
    const initial = await handshake(options);
    assert.ok(initial.ok && initial.keys_match && initial.suite === (suite ?? 'EN'));
    onlySummary(initial);
    const legacy = await handshake({...options,export_keys:true});
    assert.ok(legacy.ok && legacy.keys_match && legacy.suite === (suite ?? 'EN'));
    assert.ok(typeof legacy.encryption_key_hex === 'string' && legacy.hello_wire_hex && legacy.auth_wire_hex);
    const summary = await handshake({...options,export_keys:false});
    assert.ok(summary.ok && summary.keys_match && summary.suite === (suite ?? 'EN'));
    onlySummary(summary);
  });
}
