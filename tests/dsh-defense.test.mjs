import test from 'node:test';
import assert from 'node:assert/strict';
import { createSipDefense } from '../lib/index.mjs';

function rig(config, reply = 'denied') {
  const agent = { id: 'agent-a' };
  const warns = [];
  const ctx = {
    agents: { get: id => (id === 'agent-a' ? agent : undefined) },
    approval: { request: async () => reply },
    logger: { warn: m => warns.push(m) }
  };
  return {
    ctx, agent, warns,
    guard: createSipDefense(ctx, config),
    exec: { agent, callId: 'call-1', signal: new AbortController().signal }
  };
}

const fine = async args => ({ ok: true, echoed: args.export_keys === true });

test('identity_denied for missing registry, mismatched or empty identity', async () => {
  const r = rig();
  const call = r.guard('sip_handshake', fine);
  r.ctx.agents.get = () => undefined;
  assert.equal((await call({}, r.exec)).error, 'identity_denied');
  r.ctx.agents.get = () => ({ id: 'agent-a' });
  assert.equal((await call({}, r.exec)).error, 'identity_denied');
  r.ctx.agents.get = id => (id === 'agent-a' ? r.agent : undefined);
  assert.equal((await call({}, { ...r.exec, agent: { id: '' } })).error, 'identity_denied');
  assert.equal((await call({}, { ...r.exec, agent: undefined })).error, 'identity_denied');
  const good = await call({}, r.exec);
  assert.equal(good.ok, true);
  assert.equal(good.echoed, false);
});

test('export_keys defaults false, needs dual opt-in, and failures isolate with sanitized warnings', async () => {
  const seen = [];
  const on = rig({ allowKeyExport: true });
  const call = on.guard('sip_handshake', async args => { seen.push(args.export_keys); return { ok: true }; });
  assert.equal((await call({}, on.exec)).ok, true);
  assert.equal((await call({ export_keys: true }, on.exec)).ok, true);
  assert.deepEqual(seen, [false, true]);
  const off = rig();
  let ran = 0;
  const deny = off.guard('sip_handshake', async args => { ran++; seen.push(args.export_keys); return { ok: true }; });
  assert.equal((await deny({ export_keys: true }, off.exec)).error, 'isolated');
  assert.equal(ran, 0);
  const f = rig();
  const boom = f.guard('sip_text', async () => { throw new Error('raw-detail'); });
  assert.equal((await boom({}, f.exec)).error, 'operation_failed');
  assert.equal((await f.guard('sip_file', fine)({}, f.exec)).error, 'isolated');
  assert.ok(f.warns.length >= 1);
  assert.ok(f.warns.every(m => typeof m === 'string' && !/agent-a|call-1|raw-detail/.test(m)));
});

test('isolation blocks every tool, is single flight, and honors rejection, cancellation and other agents', async () => {
  const r = rig();
  let ran = 0;
  const trip = r.guard('sip_handshake', async () => { throw new Error('e'); });
  assert.equal((await trip({}, r.exec)).error, 'operation_failed');
  const block = r.guard('sip_text', async () => { ran++; return { ok: true }; });
  assert.equal((await block({ approved: true }, r.exec)).error, 'isolated');
  const reqs = [];
  r.ctx.approval.request = async o => { reqs.push(o); await new Promise(res => setTimeout(res, 5)); return 'denied'; };
  const duo = await Promise.all([block({}, r.exec), block({}, { ...r.exec, callId: 'call-2' })]);
  assert.deepEqual(duo.map(x => x.error), ['isolated', 'isolated']);
  assert.equal(reqs.length, 1);
  assert.equal(reqs[0].toolName, 'sip_text');
  assert.equal(reqs[0].agent, r.agent);
  const ac = new AbortController();
  ac.abort();
  assert.equal((await block({}, { ...r.exec, signal: ac.signal })).error, 'isolated');
  assert.equal(reqs.length, 1);
  const bee = { id: 'agent-b' };
  r.ctx.agents.get = id => (id === 'agent-b' ? bee : id === 'agent-a' ? r.agent : undefined);
  assert.equal((await r.guard('sip_file', fine)({}, { ...r.exec, agent: bee })).ok, true);
  assert.equal(ran, 0);
});

test('allowed-once recovers as recovered_retry without replay and rechecks identity and exact grant', async () => {
  const r = rig({}, 'allowed-once');
  let ran = 0;
  const work = r.guard('sip_file', async () => { ran++; if (ran === 1) throw new Error('e'); return { ok: true, n: ran }; });
  assert.equal((await work({}, r.exec)).error, 'operation_failed');
  assert.equal((await work({}, { ...r.exec, callId: 'call-2' })).error, 'recovered_retry');
  assert.equal(ran, 1);
  const done = await work({}, { ...r.exec, callId: 'call-3' });
  assert.equal(done.ok, true);
  assert.equal(ran, 2);
  const q = rig({}, 'allowed-once');
  const gate = q.guard('sip_text', async () => { throw new Error('e'); });
  assert.equal((await gate({}, q.exec)).error, 'operation_failed');
  q.ctx.approval.request = async () => { q.ctx.agents.get = () => ({ id: 'agent-a' }); return 'allowed-once'; };
  assert.equal((await gate({}, q.exec)).error, 'isolated');
  q.ctx.agents.get = id => (id === 'agent-a' ? q.agent : undefined);
  q.ctx.approval.request = async () => 'allowed-once ';
  assert.equal((await gate({}, q.exec)).error, 'isolated');
  q.ctx.approval.request = async () => 'allowed-once';
  assert.equal((await gate({}, q.exec)).error, 'recovered_retry');
});
