# SIP 加密库

Secure Inter-agent Protocol 为两个 Agent 提供握手、加密消息和密钥轮换。宿主负责传输消息。
本协议与 RFC 3261 的同名会话发起协议无关。

当前源码对应 Python `sip-protocol` 2.8.0、dsh 插件 `dsh-sip-protocol` 0.4.4 和
[协议规范 v1.3](./docs/SPEC.md)。线协议版本仍为 `SIP-1.0`。

## 选择入口

| 需求 | 使用方式 | 进程与状态 |
|---|---|---|
| 在 Python 中连接两个 Agent | 完整 Python 包的 `EncryptedChannel` | 每个端点维护自己的通道 |
| 在 dsh 中核对握手、加解密文本或处理文件 | [dsh 五工具插件](./docs/dsh-integration.md) | 每次调用新建一个 Python 子进程 |
| 通过 stdio 跨请求保留会话 | 另装完整 Python 包，运行 MCP 四工具服务 | 双方分别保持各自服务进程 |

## 密码套件

| 双方选择 | 握手交换 | 消息加密 | 派生与认证 |
|---|---|---|---|
| `EN`（默认） | X25519 | ChaCha20-Poly1305 | HKDF-SHA256、HMAC-SHA256 |
| `ZH` | SM2 原始 ECDH | SM4-GCM | HKDF-SM3、HMAC-SM3 |
| `EN-PQ` | X25519 + ML-KEM-768 | 同 EN | 同 EN |
| `EN-PQ-1024` | X25519 + ML-KEM-1024 | 同 EN | 同 EN |

双方必须选择完全相同的套件。旧对端省略 `suite` 时按 `EN` 处理。新套件需要显式选择，
不会自动切换到其他参数集。EN、ZH 与 EN-PQ 保持现有线格式。四套件均使用 Argon2id 处理预共享密钥。

两个混合套件在三步握手中各使用三对独立 ML-KEM 密钥，由 `cryptography` 实现 ML-KEM。
EN-PQ-1024 的每份公钥和密文各 1568 字节。Rekey 沿用既有的临时 DH 轮换流程，
不会重复 ML-KEM 握手。混合组合器与适用限制见 [SPEC §4.8、§13 D11](./docs/SPEC.md)。
参数集名称不代表整套协议具有特定安全等级或通过了认证。

## 安装完整 Python 包

在源码仓库根目录的虚拟环境中执行以下命令。需要 Python 3.11 及以上版本、
`cryptography>=50.0.1` 和 `argon2-cffi>=23.0.0`。

```bash
python -m pip install .
python -m sip_protocol --help
```

开发环境可使用 `uv sync --frozen`。仅安装 npm 插件时，按 [dsh 接入说明](./docs/dsh-integration.md)
准备解释器和两个 Python 依赖。插件已附带一次性工具需要的 Python 源码子集。

从源码打包前，可运行 `node --test tests/dsh-package-audit.mjs`，检查 `package.json` 中指定 npm 打包范围的 `files` 清单。该测试允许通配符，只检查条目格式、路径和重复项，不验证文件是否存在或最终打包内容。
## 快速上手

以下示例在同一进程内创建两个端点。测试密钥只在内存中生成。实际部署时，请从宿主的受控秘密存储分别提供相同的预共享密钥。

```python
import secrets
from sip_protocol.transport import EncryptedChannel

psk = secrets.token_bytes(32)
suite = "EN-PQ-1024"
sender = EncryptedChannel("sender", psk, suite=suite)
receiver = EncryptedChannel("receiver", psk, suite=suite)
hello = sender.initiate()
auth = receiver.respond_to_handshake(hello)
sender.complete_handshake(auth)
message = sender.send("ping", "receiver")
assert receiver.receive(message) == "ping"
```

要使用默认套件，可在两个构造函数中同时省略 `suite`。选择 `ZH` 或 `EN-PQ` 时同样需要两端配置一致。

### 加密文件（大 payload 场景）

`EncryptedChannel` 加密的是单条消息（全量内存），文件场景用 `filetransfer/`：
流式分块、常量内存、每块独立密钥、AEAD tag 链防篡改/重排/拼接/截断。
工件（`.sipft`）自包含，可走任意通道（dsh / git / 网盘），离线解包。

```python
import os
from sip_protocol.filetransfer import pack_file, unpack_file

master_key = os.urandom(32)  # 也可复用握手派生的会话密钥

result = pack_file("report.zip", master_key)          # → report.zip.sipft
out = unpack_file(result.artifact_path, master_key)   # 校验全链后才落盘
# 篡改/乱序/截断/错密钥 → ChunkIntegrityError / ArtifactCorruptedError，fail-fast
```

## API 参考

> 分层依赖（自上而下单向）：`filetransfer/`（应用层）与 `transport/` → `protocol/` →
> `crypto/`；`managers/` 提供会话状态与防重放，被 `protocol/` 与 `transport/` 复用；
> `exceptions.py` 为全局异常体系。
> 下表列出完整 Python 包的模块。

| 模块 | 主要入口 | 说明 |
|------|---------|------|
| `crypto/` | `encrypt_xchacha20_poly1305` / `generate_keypair` / `hkdf` / `hash_psk` | 加密原语，可独立使用 |
| `protocol/` | `initiate_handshake` / `encrypt_message` / `RekeyManager` | 三重 DH、消息加解密、密钥轮换 |
| `managers/` | `SessionState` / `NonceManager` | 会话状态、防重放 |
| `transport/` | `EncryptedChannel` / `AgentMessage` / `SipMcpServer` | 加密通道、消息格式、MCP Server |
| `filetransfer/` | `pack_file` / `unpack_file` | 加密文件工件（应用层，仅依赖 crypto 原语） |
| `exceptions.py` | `SIPError` 及分层子类 | 全局异常体系 + 错误注册表 |

**线格式权威规范见 [docs/SPEC.md](./docs/SPEC.md)**
（字节级消息定义、密钥调度、错误码全表、版本演进策略、规范↔测试交叉索引）。

### MCP Server（四工具）

完整 Python 包提供 stdio JSON-RPC 服务。用 `python -m sip_protocol --help` 查看参数。
用 `python -m sip_protocol --version` 查看本机 Python 包版本，无需提供 PSK，也不会启动服务。
启动服务仍需显式提供 `--psk`，可选 `--agent-id` 与 `--suite EN-PQ-1024`。参数可能出现在进程列表中。
不要把真实密钥写进配置、命令历史或示例。需要避免命令行传递时，可用宿主在进程内调用
`sip_protocol.transport.sip_mcp_server.run_stdio_server`，从安全存储传入字节形式的 PSK。

| 工具 | 职责 |
|------|------|
| `sip_handshake` | 三重 DH 握手（initiator / responder / complete 三角色） |
| `sip_encrypt` | 加密消息（要求通道已建立） |
| `sip_decrypt` | 解密消息（要求通道已建立） |
| `sip_rekey` | 密钥轮换（initiator / responder 两角色） |

注意：握手 `complete` 依赖同进程的 `initiator` 状态，宿主应使用长驻进程逐条收发请求。

## 互通 CLI 工具

标准协议互通调试（应用层，不涉 SIP-1.0 线协议；stdout 机器友好，退出码承载结论）：

```bash
# SM2 加密密文五格式互转与 C3 校验（GM/T 0003.5 工程互通层）
sip-sm2cvt detect <hex>                        # 启发式判别线格式（四裸格式 + ASN.1 DER）
sip-sm2cvt convert --from C1C2C3 --to DER <hex>   # 五格式无损互转（--b64 入 / --out-b64 出）
sip-sm2cvt verify --fmt C1C3C2 --privkey <hex> <hex>   # 重算 C3，收口静默错解（rc 0/1）
sip-sm2cvt decrypt --fmt DER --privkey <hex> <b64> --b64 --out-b64
                                               # GM/T 0003.4/.5 标准解密：KDF-SM3 还原明文
                                               # 后强制复算 C3，通过才输出（rc 0 解出/1 C3 不一致/2 输入错误）

# 国密杂凑/派生互通计算（GM/T 0004 / RFC 2104 / RFC 5869）
sip-gmcvt sm3 <text>                           # 缺省文本输入（--hex/--b64 切编码通道）
sip-gmcvt hmac-sm3 --key <hex> <text>
sip-gmcvt hkdf-sm3 --salt <hex> --info <hex> --len 32 <text>
```

两个工具亦可以模块方式运行（`python -m sip_protocol.tools.sm2cvt` / `...gmcvt`）；
sm2cvt 的密文/私钥 hex 容忍 `0x` 前缀与空白，`--file`/stdin 输入同支持。

## dsh 接入

`dsh-sip-protocol` 0.4.4 的 `sip_handshake` 在一次本地调用中模拟双方，执行实际握手并核对派生结果。
在 0.4.4 中，`EN-PQ` 和 `EN-PQ-1024` 均提供字段结构相同的三步握手摘要。
成功摘要包含 `ok`、`suite`、`algorithm` 和 `keys_match`。两个混合套件的摘要及显式导出还包含 `steps`、`public_key_bytes` 和 `ciphertext_bytes`。
- `EN-PQ`（ML-KEM-768）共 3 步，每步公钥 1184 字节、密文 1088 字节。
- `EN-PQ-1024`（ML-KEM-1024）共 3 步，每步公钥 1568 字节、密文 1568 字节。

0.4.4 的所有套件默认仅返回确认摘要。导出密钥和握手报文须由受信宿主设置 `config.allowKeyExport = true`，并在调用时显式传入布尔值 `export_keys: true`。摘要模式不会隐藏宿主记录的输入。禁止记录密钥和握手报文。

五个工具只接受 DSH 注册表中的当前 Agent 活对象，本机核验不证明远端身份。未授权导出或执行失败立即触发脱敏告警并隔离该 Agent 在当前插件实例中的五个工具。其他 Agent 不受影响。
隔离后的下一次有效调用仅申请 DSH 一次性恢复审批。缺少审批服务、拒绝、超时、取消或审批失效均保持隔离。收到 `recovered_retry` 后请手动重试，插件不会自动重放。
工具清单、依赖、配置与返回字段见 [dsh 接入说明](./docs/dsh-integration.md)。

## 安全注意事项

- 预共享密钥、会话密钥和明文只交给可信端点。禁止将工具的敏感参数或原始响应写入日志、对话和报告。
- 会话轮换后，Python 不可变字节对象无法保证从内存中彻底擦除。
- 文件层按调用方约定使用对称算法，工件不携带套件标识。文件打包不会自动发起混合握手。
- 已知限制见 [SPEC §12、§13](./docs/SPEC.md)。安全问题的报告流程见源码仓库的 `SECURITY.md`。

## 治理

**规范优先**：协议行为变更（wire 格式/密钥调度/错误语义）必须先改
[SPEC.md](./docs/SPEC.md) 并同步交叉索引（`tests/test_spec_index.py` 机器校验），
互操作测试向量随之再生成——规范、实现、测试三方一致才算数。

- **维护承诺** — 主线维护 encryption-only 架构（v2.0 起）；CI 五层（uv 锁定安装 /
  Black+Pylint 10.00 / MyPy / pytest+覆盖率 / pip-audit）+ wheel 清单核验全绿才可合入；
  安全问题响应时限见 源码仓库的 `SECURITY.md`
- **路线图** — SPEC §13 登记项的渐进收敛（AEAD 命名与实现对齐、NonceManager 接线
  或移除、协议路径错误码化）；真 XChaCha20（随 SIP-2.0 评估）
- **非目标** — 不做消息内容解析/业务编排/平台适配/群组/分片（v2.0 已移除，git 历史
  ≤ v1.4.0 可回溯）；不做传输层本身（TCP/WS/消息队列由宿主选型）
- **互操作** — `scripts/interop/reference_impl.py` 为规范级第二实现（不读主库源码），
  `tests/vectors/` 测试向量仅覆盖 EN 和 ZH，供第三方实现自验；欢迎其它语言的独立实现接入向量集

## 验证范围

Python 2.8.0 本地完整回归通过 579 项。新增 14 项覆盖 ML-KEM-1024 双向库互操作、
参数集与线格式、握手匹配、通道消息、轮换、MCP 响应结构和 CLI 选择。
此处记录本地测试结果，发布状态请另行核对。

## 贡献

详见 源码仓库的 `CONTRIBUTING.md`。开发规范：Black + Pylint 10.00 + MyPy + pytest。

## 许可证

Apache License 2.0 — 详见 [LICENSE](./LICENSE)

## 致谢

- Signal Protocol: https://signal.org/docs/
- X25519: https://cr.yp.to/ecdh.html
- ChaCha20-Poly1305 (RFC 8439): https://datatracker.ietf.org/doc/html/rfc8439
- XChaCha20 draft（未采用，见 SPEC D1）: https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/
- Argon2: https://github.com/P-H-C/phc-winner-argon2
