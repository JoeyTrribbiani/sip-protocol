# AGENTS.md

> SIP 加密库项目结构与模块职责速览（Python 2.8.0 / npm 0.4.4 / SPEC v1.3）

## 目录结构

```
sip-protocol/                     # 根级单包布局（2026-09-11 扁平化，对齐 rf 家族分发库标准）
├── src/sip_protocol/
│   ├── __init__.py                # 包入口，__version__ = 2.8.0
│   ├── __main__.py                # MCP 入口（python -m sip_protocol，--suite EN|ZH|EN-PQ|EN-PQ-1024 可选）
│   ├── exceptions.py              # 全局异常体系（分层异常 + 错误注册表）
│   ├── crypto/                    # 加密原语层（EN: X25519/ChaCha/HKDF-SHA256 + ZH: SM2/SM3/SM4-GCM）
│   ├── protocol/                  # 协议层（握手/消息/Rekey，套件协商贯通）
│   ├── managers/                  # 会话与 nonce 管理
│   ├── transport/                 # 加密通道与 MCP Server（suite 构造参数）
│   ├── filetransfer/              # 加密文件工件（应用层，.sipft，套件带外约定）
│   └── tools/                     # CLI 工具（应用层：sm2cvt SM2 密文互转/C3 校验/标准解密 + gmcvt SM3/HMAC-SM3/HKDF-SM3 互通计算，不涉线协议）
├── tests/                         # pytest 测试（579 用例，含 14 项 EN-PQ-1024 专项测试；含 interop/规范索引校验）
│   └── vectors/                   # 互操作测试向量（EN + ZH 两份，主库导出，参考实现消费）
├── scripts/interop/               # 独立参考实现（仅依 SPEC，零 import 主库；EN+ZH 双套件）+ 向量生成
├── lib/index.mjs + package.json   # dsh 壳插件（dsh-sip-protocol，根级并存）
├── docs/
│   ├── SPEC.md                    # SIP-1.0 线格式权威规范（v1.3：四套件 + 交叉索引 + 偏差登记 D1-D11）
│   ├── adr/001-sm-crypto-lib.md   # 国密原语选型决策记录（ADR-001）
│   ├── architecture.md / e2ee-protocol.md（历史设计稿，被 SPEC 取代）/ 3 个设计稿
├── pyproject.toml + uv.lock       # 打包与依赖锁定（根级；cryptography>=50.0.1，gmssl 仅 dev 组）
├── CHANGELOG.md                   # 变更日志
├── CONTRIBUTING.md                # 贡献指南
├── SECURITY.md                    # 安全策略（披露入口/攻击面/支持版本）
└── README.md                      # 项目简介（含治理节 + 四套件算法表）
```

## 模块职责

### `exceptions.py` — 全局异常体系
- SIPError 基类（dataclass + Exception），to_dict / from_dict 序列化
- 分层异常：CryptoError, ProtocolError, TransportError 等
- _register_error 装饰器 + _ERROR_REGISTRY 错误注册表
- **下游依赖：** 被所有模块引用，不依赖任何业务模块

### `crypto/` — 加密原语层（四套件分派，接口签名不变，缺省 EN）
| 文件 | 职责 |
|------|------|
| `suite.py` | 套件常量（EN/ZH/EN-PQ/EN-PQ-1024）/校验/digestmod 工厂/公钥与密钥长度表 |
| `xchacha20_poly1305.py` | AEAD 分派：EN → ChaCha20-Poly1305（RFC 8439）；ZH → SM4-GCM（偏差 D1 模块双承载） |
| `mlkem.py` | 按已选套件调用 cryptography 的 ML-KEM-768 或 ML-KEM-1024，保留旧辅助函数的 768 默认值 |
| `hybrid_kem.py` | 两种混合套件共用的组合器和握手摘要，限制见 SPEC §13 D11 |
| `sm4_gcm.py` | SM4-GCM AEAD（RFC 8998 形态，偏差 D10；cryptography/OpenSSL C 实现） |
| `aes_gcm.py` | AES-256-GCM 加密/解密（备选算法，无 wire 路径） |
| `dh.py` | 密钥交换分派：EN → X25519（RFC 7748）；ZH → SM2；序列化/解析辅助（长度不符→SuiteNegotiationError） |
| `sm2.py` | SM2 曲线运算（GM/T 0003.5，自研仿射点乘；原始 ECDH 取 x 坐标，偏差 D9；与 gmssl 交叉验证） |
| `sm2_ciphertext.py` | SM2 加密密文五格式互转（四裸格式 + ASN.1 DER，GM/T 0009 结构，变长 INTEGER 剥前导零/左补零对齐）+ C3 校验 + 标准解密 `sm2_decrypt(privkey_int, c1_point, c2, c3)`/`decrypt_ciphertext(ct, fmt, privkey_int)`（KDF-SM3 还原明文后强制复算 C3，不一致抛 Sm2DecryptError SIP-CRYPTO-005，绝不返回未认证明文；外部系统互通工具，不涉 SIP 线协议；Sm2CiphertextFormatError SIP-CRYPTO-004） |
| `hkdf.py` | HKDF 分派：EN → HKDF-SHA256；ZH → HKDF-SM3（ZH 三元组 16+32+32） |
| `sm3.py` | SM3 杂凑（GM/T 0004）+ hashlib 风格适配器（HMAC-SM3 经标准库 hmac） |
| `argon2.py` | Argon2id PSK 哈希（**套件无关**，ADR-001 决策 5） |
- **依赖：** Python 3.11+、cryptography>=50.0.1、argon2-cffi>=23.0.0；gmssl 仅 dev 组（测试交叉验证，非运行时）
- **被依赖：** protocol/

### `protocol/` — 协议层
| 文件 | 职责 |
|------|------|
| `handshake.py` | 三重 DH 握手、精确套件匹配与三步混合握手 |
| `message.py` | 加密消息构建与解析（payload + replay tag） |
| `rekey.py` | 密钥轮换（request→response→apply 闭环 + _secure_wipe） |
- **依赖：** crypto/, managers/
- **被依赖：** transport/

### `managers/` — 会话与 nonce 管理
| 文件 | 职责 |
|------|------|
| `session.py` | 会话状态管理（序列化/反序列化/过期检查） |
| `nonce.py` | Nonce 管理器（OrderedDict FIFO 淘汰，防重放攻击） |
- **依赖：** 无业务依赖
- **被依赖：** protocol/, transport/

### `transport/` — 传输层
| 文件 | 职责 |
|------|------|
| `encrypted_channel.py` | 加密通道（生命周期管理 + Rekey 闭环 + 接收端触发） |
| `message.py` | Agent 消息格式（TEXT/ENCRYPTED/CONTROL） |
| `sip_mcp_server.py` | MCP Server（stdio JSON-RPC，四个工具） |
- **依赖：** protocol/, crypto/, managers/
- **被依赖：** 上层应用

### `filetransfer/` — 加密文件工件（应用层，v2.1 重建）
| 文件 | 职责 |
|------|------|
| `format.py` | SIPFT1.0 工件布局 + 密钥调度（HKDF 头/块独立密钥）+ AAD 构造 |
| `packer.py` | pack_file：流式分块加密（常量内存，tmp+原子替换） |
| `unpacker.py` | unpack_file：逐块认证 fail-fast + 路径防穿越 + 冲突重命名 |
- **依赖：** crypto/（hkdf, xchacha20_poly1305）+ exceptions.py；不依赖 transport/protocol
- **被依赖：** dsh 壳 encrypted_file_pack / encrypted_file_unpack
- **背景：** v1.x file_transfer（明文落盘引用式）评估后按 dsh 公制重做，非原样恢复

### `tools/` — 命令行工具（标准协议互通调试，应用层）
| 文件 | 职责 |
|------|------|
| `sm2cvt.py` | SM2 密文互通 CLI：`sip-sm2cvt`（console script）或 `python -m sip_protocol.tools.sm2cvt`；子命令 detect/convert/verify/decrypt（GM/T 0003.4/.5 标准解密，stdout 单行明文 hex 或 base64，C3 不一致 rc=1 文案同 verify），输入支持 hex 位置参数/`--file` 文本/stdin（容忍空白与 0x 前缀），`--b64` 切 base64 通道（base64/base64url 自动判别、容忍换行与省略 padding），convert/decrypt `--out-b64` 输出 base64，stdout 恒机器友好（格式标识/转换或明文 hex/base64），退出码 0/1（verify 通过·decrypt 解出/verify·decrypt C3 失败）/2（输入错误） |
| `gmcvt.py` | 国密杂凑/派生互通 CLI：`sip-gmcvt`（console script）或 `python -m sip_protocol.tools.gmcvt`；子命令 sm3（GM/T 0004 杂凑）/hmac-sm3（`--key` hex，RFC 2104）/hkdf-sm3（`--salt --info --len`，RFC 5869、SM3 作 PRF，复用 crypto/hkdf ZH 路径）；输入缺省文本（UTF-8 字节，剥单个尾换行，空输入=空消息），`--hex`/`--b64`（互斥）切编码通道，另支持 `--file`/stdin；hkdf 缺省盐/info 空（RFC 5869 全零盐等价）、`--len` 缺省 32 上界 8160；stdout 恒机器友好（digest/MAC/OKM hex），退出码 0/2 |
- **依赖：** crypto/（sm2, sm2_ciphertext, sm3, hkdf, suite）；不依赖 transport/protocol
- **被依赖：** pyproject `[project.scripts]`；外部系统互通调试（GM/T 0003.5 / GM/T 0004 / RFC 5869 工具范畴，不涉 SIP 线协议）

## 模块依赖关系

```
filetransfer/ ──→ crypto/            （应用层，仅复用原语）
tools/ ──→ crypto/                   （应用层，仅复用原语）
transport/ ──→ protocol/ ──→ crypto/
    │              │
    │              └──→ managers/
    └──→ exceptions.py（全局）
```

## 关键约定

- **纯同步 API** — 无 async/await
- **纯 stdlib** — dataclasses + enum，无 pydantic
- **注释中文，标识符英文**
- **异常继承链** — kwargs.setdefault() 避免序列化冲突
- **Pylint 10.00/10** — max-args=7，用 MessageOptions 绕过
- **MCP 四工具行为冻结** — sip_handshake/sip_encrypt/sip_decrypt/sip_rekey 不得变更响应结构（黄金基线管控）
- **规范优先（SPEC-first）** — wire 格式/密钥调度/错误语义变更必须先改 docs/SPEC.md 并同步
  §14 交叉索引（tests/test_spec_index.py 机器校验）与互操作向量（scripts/interop/generate_vectors.py，
  EN 与 --suite zh 两份）；规范↔代码偏差登记在 SPEC §13（D1-D11），如实记述不擅改
- **四套件** — EN（缺省）、ZH（国密）、EN-PQ（ML-KEM-768）与 EN-PQ-1024（ML-KEM-1024）。
  混合套件都使用 X25519。只按显式名称分派，禁止按字段长度选择套件。
  协商为单选无降级（SuiteNegotiationError SIP-PROTO-005，缺 suite 字段=EN 向后兼容）；
  EN 的 wire/序列化不得携带 suite 字段（tests/test_sm_suite.py::TestENWireUnchanged 红线盯着）
- **SIP = Secure Inter-agent Protocol** — 与 RFC 3261 (VoIP SIP) 无关；历史展开 "Secure Intelligence Protocol" 停用
- **版本字段强制** — SIP-1.0 / SIP-TRANSPORT-1.0 / SIPFT1.0 三层版本不匹配一律拒绝（SPEC §11.2）；
  套件演进不改线协议版本（suite 是 §11.3 可选字段先例）
- **MCP 入口** — `python3.11 -m sip_protocol --help` 可查看参数。启动服务时须通过 `--psk` 传入从安全来源获取的预共享密钥。
  `--suite` 默认为 `EN`，也可显式选择 `ZH`、`EN-PQ` 或 `EN-PQ-1024`。
- **v2.0 已移除** — schema/discovery/group/decision/fragment/offline_queue/persistence/resume/version/各平台适配器/javascript（git 历史 ≤ v1.4.0 可回溯）；file_transfer 已于 v2.1 以 `filetransfer/` 按新架构重建

## dsh 工具与完整 MCP 的边界

- `dsh-sip-protocol` 0.4.4 依赖 Node.js `^24.22.3 || >=26.13.1` 与上述 Python 环境。DSH 与 `@deepseek-ai/dsh-tools` 的兼容范围均为 `>=0.4.0-alpha.3 <0.4.1-0`。真实宿主回归覆盖 `0.4.0-alpha.3` 和 `0.4.0-rc.1`，各自搭配同版本工具包。npm 包只携带一次性工具所需的 Python 源码子集。修改打包清单后，用本地安装包验证工具加载与握手，避免从源码仓库误导入模块。模拟上下文的注册测试与真实 DSH 冷启动集成测试需分别验证。
- `lib/index.mjs` 每次启动独立 Python 子进程，`SIP_PYTHON` 可选解释器。五工具为 `sip_handshake`、`sip_encrypt`、`sip_decrypt`、`encrypted_file_pack`、`encrypted_file_unpack`。
- 所有套件默认摘要。导出须同时满足宿主 `config.allowKeyExport === true` 和请求 `export_keys === true`。不得将密钥或握手报文写入日志、测试输出和交付报告。
- 每次 `apply` 的五工具共用一个防护实例。核验宿主注册表中的活对象，禁止参数自证。未授权导出及执行失败立即隔离，告警仅含固定类别。一次性审批须核验身份、取消状态和隔离代次，恢复后由用户重试。保留参数校验与原有成功结果。
- RSI 仅规划离线评估。独立回归检查可否决候选变更，须经人工审核。模型不得自行修改授权、执行发布或绕过审批。
- 长会话另装完整 Python 包。MCP 四工具响应冻结，不加入 dsh 导出选项。单独验证两种入口。参考 `docs/dsh-integration.md` 与 `tests/test_enpq_1024.py`。

## CI 与发版

- CI（`.github/workflows/ci.yml`）：python-test（L1-L4 + wheel 清单核验）+
  dsh-test（真实 DSH 加载已安装的打包件并核验五项工具注册）+ security-audit（L5 pip-audit）+ release（仅 tag 触发：全绿后自动发）。
- 发版标准（tag `vX.Y.Z`）：
  1. python-test + dsh-test + security-audit 全绿（CI 佐证）
  2. `CHANGELOG.md` 已写该版本定版节（`## [X.Y.Z] - 日期`）
  3. SPEC-first 完整性：协议行为变更已同步 SPEC（含 §14 交叉索引）与
     互操作向量（EN + ZH 两份），发布说明引用 SPEC 版本号
  4. tag 格式 `vX.Y.Z`，打 tag 的 commit 必须是绿 CI 的 main HEAD
  5. tag 推送后 CI 全绿 → release job 自动发 GitHub Release（标题取 tag 名
     如 v2.3.0，notes 取 CHANGELOG 对应 tag 定版节）；若自动发布失败，
     手工补发路径：`gh release create vX.Y.Z --title vX.Y.Z --notes-file
     <定版节内容文件>`（--title 与自动行为一致）
- 触发链条：push tag `v*` → CI（python-test + dsh-test + security-audit + release
  job）→ 全绿即 GitHub Release 就位。release job 防呆：tag 格式不符
  即红；CHANGELOG 无对应定版节/空节即红（不发空 notes）；同名 Release
  已存在则跳过（手工补发后重跑不冲突）。分支 push/PR 触发条件与原先
  完全一致。
