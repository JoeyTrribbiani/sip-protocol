// 由 scripts/check-dsh-package.sh 复制到临时宿主中运行，不能从源码树解析插件。
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { getDshRuntimeVersion, loadProfileDirectory } from '@deepseek-ai/dsh-app-boot';
import { createLaunchEnvironmentSnapshot } from '@deepseek-ai/dsh-launch-environment';
import { INSTALL_ANCHOR, runProfile } from '@deepseek-ai/dsh/profile-boot';

const require = createRequire(import.meta.url);
const plugin = require('dsh-sip-protocol/package.json');
const profile = loadProfileDirectory('dsh', process.cwd(), INSTALL_ANCHOR);
import { evaluatePluginCompatibility } from '@deepseek-ai/dsh-app-boot';
const semver = createRequire(
  require.resolve('@deepseek-ai/dsh-app-boot'),
)('semver');
const runtimeVersion = getDshRuntimeVersion();
const toolsMeta = require('@deepseek-ai/dsh-tools/package.json');
assert.equal(toolsMeta.version, runtimeVersion);
assert.ok(
  semver.satisfies(
    runtimeVersion,
    plugin.peerDependencies['@deepseek-ai/dsh-tools'],
  ),
);
assert.equal(
  evaluatePluginCompatibility(plugin, {}, runtimeVersion),
  undefined,
);
assert.equal(profile.skippedBundles.length, 0);
assert.deepEqual(profile.layers.map(layer => layer.packageName),
  ['@deepseek-ai/dsh-base', 'dsh-sip-protocol']);

const environment = createLaunchEnvironmentSnapshot([{ source: 'process', values: { ...process.env } }]);
const { ctx, shutdown } = await runProfile({
  profile: 'sip-check', resolvedProfile: { profile, installAnchor: INSTALL_ANCHOR },
  environment, args: [], patchFiles: [],
});
try {
  const tools = ctx.get('tools');
  const names = ['encrypted_file_pack', 'encrypted_file_unpack', 'sip_decrypt', 'sip_encrypt', 'sip_handshake'];
  const active = tools.getAll().map(tool => tool.name).filter(name => names.includes(name));
  assert.deepEqual(active.sort(), names);
  for (const name of names) {
    const tool = tools.get(name);
    assert.deepEqual(tool.output.render({}, { ok: false, error: 'fixture' }),
      [{ type: 'text', text: '{"ok":false}' }]);
    await assert.rejects(tool.execute({}), { name: 'ToolArgsError' });
  }
  // 仅检查公开摘要，避免断言失败时回显完整响应。
  const registry = ctx.get('agents');
  const owner = await registry.create({ meta: { cwd: process.cwd() } });
  try {
    assert.ok(registry.get(owner.agent.id) === owner.agent);
    const result = await tools.get('sip_handshake').execute({
      psk: randomBytes(32).toString('hex'), export_keys: false,
    }, { agent: owner.agent, signal: AbortSignal.timeout(120000), callId: 'sip-test' });
    assert.ok(result.ok === true && result.keys_match === true);
  } finally {
    await owner.dispose();
  }
} finally {
  await shutdown.shutdown(0);
}
console.log('Packed SIP plugin passed DSH startup, registration and handshake');
