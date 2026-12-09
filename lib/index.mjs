// dsh-sip-protocol host 入口 v0.2：零部署纯声明式
// 1. 不守护任何服务进程（对比 dsh-timesfm 的常驻 Python 服务）
// 2. agent tool：sip_encrypt / sip_decrypt / encrypted_file_pack / encrypted_file_unpack
//    注册进 dsh agent（defineTool + ctx.tools.register，生态公用姿势）
// 3. 每次调用一次性 spawn Python（SIP_PYTHON，默认 python3.11）执行 sip_protocol 原语
//    （crypto 消息原语 / filetransfer 流式加密文件工件），
//    请求经 stdin 传入（密钥不进 argv，避免进程列表泄漏），响应为 stdout 单行 JSON
// 姿势同 dsh-timesfm v0.2 / dsh-rag-knowledge v0.1（官方 API 实证见 RAG 知识库 "dsh 插件接入标准"）。

import { spawn } from 'node:child_process';
import { defineTool } from '@deepseek-ai/dsh-tools';

export const name = 'dsh-sip-protocol';
export const inject = ['tools'];
export const provide = [];

const PY_BIN = process.env.SIP_PYTHON ?? 'python3.11';

// 一次性 Python 片段：stdin JSON → stdout JSON；错误以 ok:false 返回（退出码恒 0，输出可预期）
const PY_SNIPPET = `
import sys, json
try:
    from sip_protocol.crypto.suite import SUITE_EN, SUITE_ZH, SUITE_EN_PQ, validate_suite
    from sip_protocol.crypto.xchacha20_poly1305 import (
        encrypt_xchacha20_poly1305,
        decrypt_xchacha20_poly1305,
        generate_nonce,
    )
    req = json.loads(sys.stdin.read())
    op = req.get("op")
    if op == "encrypt":
        suite = validate_suite(req.get("suite", "EN"))
        key = bytes.fromhex(req["key_hex"])
        nonce = generate_nonce()
        ct, tag = encrypt_xchacha20_poly1305(key, req["plaintext"].encode("utf-8"), nonce)
        out = {"ok": True, "algorithm": "XChaCha20-Poly1305 AEAD", "suite": suite,
               "nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex(), "auth_tag_hex": tag.hex()}
    elif op == "encrypt_zh":
        # ZH 套件 AEAD = SM4-GCM（dsh 侧必须双端同套件）
        from sip_protocol.crypto.sm4_gcm import encrypt_sm4_gcm
        key = bytes.fromhex(req["key_hex"])  # 16B
        nonce = generate_nonce()
        ct, tag = encrypt_sm4_gcm(key, req["plaintext"].encode("utf-8"), nonce)
        out = {"ok": True, "algorithm": "SM4-GCM AEAD", "suite": "ZH",
               "nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex(), "auth_tag_hex": tag.hex()}
    elif op == "decrypt":
        key = bytes.fromhex(req["key_hex"])
        pt = decrypt_xchacha20_poly1305(
            key,
            bytes.fromhex(req["ciphertext_hex"]),
            bytes.fromhex(req["nonce_hex"]),
            bytes.fromhex(req["auth_tag_hex"]),
        )
        out = {"ok": True, "plaintext": pt.decode("utf-8")}
    elif op == "handshake_full":
        # 单进程内完成三重 DH 握手双方（验证/密钥导出用；长会话走 MCP server）
        suite = validate_suite(req.get("suite", "EN"))
        psk = req["psk"].encode("utf-8")
        from sip_protocol.protocol.handshake import (
            initiate_handshake, respond_handshake, complete_handshake,
        )
        hello, ist = initiate_handshake(psk, suite=suite)
        auth, rst, rkeys = respond_handshake(hello, psk, suite=suite)
        ikeys, _ = complete_handshake(auth, ist)
        out = {
            "ok": True, "suite": suite,
            "algorithm": ("EN-PQ hybrid X25519+ML-KEM-768 (FIPS 203)" if suite == "EN-PQ"
                          else "triple DH X25519" if suite == "EN" else "triple DH SM2"),
            "keys_match": ikeys["encryption_key"] == rkeys["encryption_key"],
            "hello_wire_hex": json.dumps(hello, separators=(",", ":")).encode().hex(),
            "auth_wire_hex": json.dumps(auth, separators=(",", ":")).encode().hex(),
            "encryption_key_hex": ikeys["encryption_key"].hex(),
            "auth_key_hex": ikeys["auth_key"].hex(),
            "replay_key_hex": ikeys["replay_key"].hex(),
            "hello_bytes": len(json.dumps(hello)),
            "auth_bytes": len(json.dumps(auth)),
        }
    elif op == "file_pack":
        from sip_protocol.filetransfer import pack_file
        r = pack_file(
            req["input_path"],
            bytes.fromhex(req["key_hex"]),
            output_path=req.get("output_path") or None,
            chunk_size=int(req.get("chunk_size", 1048576)),
        )
        d = r.to_dict(); d["ok"] = True; d["algorithm"] = "SIPFT1.0 streaming AEAD"
        out = d
    elif op == "file_unpack":
        from sip_protocol.filetransfer import unpack_file
        r = unpack_file(
            req["artifact_path"],
            bytes.fromhex(req["key_hex"]),
            output_path=req.get("output_path") or None,
        )
        d = r.to_dict(); d["ok"] = True
        out = d
    else:
        out = {"ok": False, "error": "unknown op: %r" % (op,)}
except Exception as e:  # noqa: BLE001 - 统一转 JSON 错误返回
    out = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
print(json.dumps(out, ensure_ascii=False))
`;

/** 一次性调用 sip_protocol.crypto 原语。 */
function pySip(payload, timeoutMs = 15_000) {
  return new Promise((resolve) => {
    const child = spawn(PY_BIN, ['-c', PY_SNIPPET], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ ok: false, error: `spawn ${PY_BIN} 失败: ${e.message}（可用 SIP_PYTHON 指定解释器）` });
    });
    child.stdout.on('data', (c) => (stdout += c));
    child.stderr.on('data', (c) => (stderr += c));
    child.on('close', (code) => {
      clearTimeout(timer);
      try {
        resolve(JSON.parse(stdout.trim().split('\n').pop()));
      } catch {
        resolve({
          ok: false,
          error: `python 退出码 ${code}，输出不可解析（需在仓库根 pip install -e . 使 sip_protocol 可导入）: ${stderr.trim() || stdout.trim()}`,
        });
      }
    });
    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

const HANDSHAKE_OUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    ok: { type: 'boolean' },
    suite: { type: 'string', description: '密码套件（EN/ZH/EN-PQ）' },
    algorithm: { type: 'string', description: '算法描述' },
    keys_match: { type: 'boolean', description: '双方派生密钥是否一致' },
    hello_wire_hex: { type: 'string', description: 'Hello 消息 wire（hex）' },
    auth_wire_hex: { type: 'string', description: 'Auth 消息 wire（hex）' },
    encryption_key_hex: { type: 'string', description: '会话加密密钥（hex）' },
    auth_key_hex: { type: 'string', description: '会话认证密钥（hex）' },
    replay_key_hex: { type: 'string', description: '会话防重放密钥（hex）' },
    hello_bytes: { type: 'integer', description: 'Hello wire 字节数' },
    auth_bytes: { type: 'integer', description: 'Auth wire 字节数' },
    error: { type: 'string' },
  },
};

const ENCRYPT_OUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    ok: { type: 'boolean' },
    algorithm: { type: 'string' },
    nonce_hex: { type: 'string', description: '12 字节 nonce（hex）' },
    ciphertext_hex: { type: 'string', description: '密文（hex）' },
    auth_tag_hex: { type: 'string', description: '16 字节认证标签（hex）' },
    error: { type: 'string' },
  },
};

const DECRYPT_OUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    ok: { type: 'boolean' },
    plaintext: { type: 'string' },
    error: { type: 'string', description: '认证失败/参数错误时给出原因' },
  },
};

const FILE_PACK_OUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    ok: { type: 'boolean' },
    algorithm: { type: 'string' },
    file_name: { type: 'string', description: '原文件名' },
    file_id: { type: 'string', description: '工件文件标识（hex）' },
    total_size: { type: 'integer', description: '原文件字节数' },
    chunk_size: { type: 'integer', description: '分块大小（字节）' },
    total_chunks: { type: 'integer', description: '分块数' },
    artifact_path: { type: 'string', description: '加密工件路径（.sipft）' },
    artifact_size: { type: 'integer', description: '工件字节数' },
    error: { type: 'string', description: '源文件不存在/超限/参数错误时给出原因' },
  },
};

const FILE_UNPACK_OUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    ok: { type: 'boolean' },
    file_name: { type: 'string', description: '头部认证解出的原文件名' },
    total_size: { type: 'integer', description: '解出字节数' },
    chunks_verified: { type: 'integer', description: '校验通过的块数' },
    output_path: { type: 'string', description: '解出文件路径' },
    error: { type: 'string', description: '密钥错误/工件损坏/篡改拒判时给出原因' },
  },
};

export function apply(ctx, config) {
  const logger = ctx?.logger ?? console;
  logger?.info?.(
    '[dsh-sip-protocol] 注册 sip_encrypt / sip_decrypt / encrypted_file_pack / encrypted_file_unpack（零部署，按需一次性调用 Python）',
  );

  ctx.effect(() => {
    ctx.tools.register(
      defineTool({
        name: 'sip_handshake',
        description:
          'Run one full SIP triple-DH handshake between two parties in a single call (verification / key derivation helper). Suite EN = X25519, ZH = SM2/SM3/SM4, EN-PQ = hybrid post-quantum X25519 + ML-KEM-768 (FIPS 203) with dual-PRF combiner. Returns both wire messages and the derived session key triple; keys_match must be true. For long-lived agent channels use the SIP MCP server (python -m sip_protocol --suite EN-PQ) instead.',
        parameters: {
          psk: {
            type: 'string',
            required: true,
            description: '预共享密钥（PSK，字符串）',
          },
          suite: {
            type: 'string',
            description: "密码套件：EN（默认）/ ZH / EN-PQ（混合后量子）；省略即 EN",
          },
        },
        output: { schema: HANDSHAKE_OUT_SCHEMA },
        execute: async (args) =>
          pySip(
            { op: 'handshake_full', psk: args.psk, suite: args.suite ?? 'EN' },
            120_000,
          ),
      }),
    );

    ctx.tools.register(
      defineTool({
        name: 'sip_encrypt',
        description:
          'Encrypt UTF-8 text with SIP XChaCha20-Poly1305 AEAD (local, one-shot). Pass a 32-byte hex key and plaintext; get nonce/ciphertext/auth_tag hex fields. Ship all three fields together with the key designation to the decrypt side. For full handshake/rekey channels use the SIP MCP server instead.',
        parameters: {
          key_hex: {
            type: 'string',
            required: true,
            description: '32 字节密钥（64 个 hex 字符）',
          },
          plaintext: {
            type: 'string',
            required: true,
            description: '要加密的 UTF-8 明文',
          },
        },
        output: { schema: ENCRYPT_OUT_SCHEMA },
        execute: async (args) =>
          pySip({ op: 'encrypt', key_hex: args.key_hex, plaintext: args.plaintext }),
      }),
    );

    ctx.tools.register(
      defineTool({
        name: 'sip_decrypt',
        description:
          'Decrypt SIP XChaCha20-Poly1305 AEAD ciphertext (local, one-shot). Pass key/ciphertext/nonce/auth_tag hex fields from sip_encrypt; returns plaintext, or an auth error if the tag does not match (tampered or wrong key).',
        parameters: {
          key_hex: {
            type: 'string',
            required: true,
            description: '32 字节密钥（64 个 hex 字符）',
          },
          ciphertext_hex: {
            type: 'string',
            required: true,
            description: 'sip_encrypt 返回的密文（hex）',
          },
          nonce_hex: {
            type: 'string',
            required: true,
            description: 'sip_encrypt 返回的 nonce（hex）',
          },
          auth_tag_hex: {
            type: 'string',
            required: true,
            description: 'sip_encrypt 返回的认证标签（hex）',
          },
        },
        output: { schema: DECRYPT_OUT_SCHEMA },
        execute: async (args) =>
          pySip({
            op: 'decrypt',
            key_hex: args.key_hex,
            ciphertext_hex: args.ciphertext_hex,
            nonce_hex: args.nonce_hex,
            auth_tag_hex: args.auth_tag_hex,
          }),
      }),
    );

    ctx.tools.register(
      defineTool({
        name: 'encrypted_file_pack',
        description:
          'Pack (encrypt) a local file into a self-contained .sipft artifact (SIPFT1.0: streaming XChaCha20-Poly1305 AEAD, per-chunk HKDF keys, authenticated tag chain — constant memory for any file size). Pass a 32-byte hex key and the input file path; get the artifact path plus chunk metadata. The artifact travels over ANY channel (dsh, git, cloud drive) and unpacks only with the same key.',
        parameters: {
          key_hex: {
            type: 'string',
            required: true,
            description: '32 字节主密钥（64 个 hex 字符）',
          },
          input_path: {
            type: 'string',
            required: true,
            description: '要加密的源文件绝对路径',
          },
          output_path: {
            type: 'string',
            description: '工件输出路径（默认源文件路径 + .sipft）',
          },
          chunk_size: {
            type: 'integer',
            description: '分块大小（字节），默认 1048576（1KB..16MB）',
          },
        },
        output: { schema: FILE_PACK_OUT_SCHEMA },
        execute: async (args) =>
          pySip(
            {
              op: 'file_pack',
              key_hex: args.key_hex,
              input_path: args.input_path,
              output_path: args.output_path,
              chunk_size: args.chunk_size,
            },
            120_000,
          ),
      }),
    );

    ctx.tools.register(
      defineTool({
        name: 'encrypted_file_unpack',
        description:
          'Unpack (decrypt + verify) a .sipft artifact produced by encrypted_file_pack. Streaming per-chunk verification: any tampering, reordering, truncation or cross-artifact splicing is rejected at the offending chunk; a wrong key is rejected at the authenticated header. Output file name comes from the authenticated header (path traversal sanitized; name conflicts auto-renamed).',
        parameters: {
          key_hex: {
            type: 'string',
            required: true,
            description: '打包时使用的 32 字节主密钥（64 个 hex 字符）',
          },
          artifact_path: {
            type: 'string',
            required: true,
            description: 'encrypted_file_pack 产出的工件路径（.sipft）',
          },
          output_path: {
            type: 'string',
            description: '输出文件或目录路径（默认工件同目录 + 认证头部的原文件名）',
          },
        },
        output: { schema: FILE_UNPACK_OUT_SCHEMA },
        execute: async (args) =>
          pySip(
            {
              op: 'file_unpack',
              key_hex: args.key_hex,
              artifact_path: args.artifact_path,
              output_path: args.output_path,
            },
            120_000,
          ),
      }),
    );
    return () => {};
  }, 'dsh-sip-protocol: agent tools');
}
