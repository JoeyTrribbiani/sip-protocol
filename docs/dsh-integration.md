# 在 dsh 中使用 SIP

`dsh-sip-protocol` 0.4.4 提供五个一次性工具。需要两端分别保持会话时，请另装完整的
Python `sip-protocol` 2.8.0，使用 stdio MCP 服务。两种入口的同名工具有不同的参数与生命周期。

## 安装一次性工具

从源码打包前，在插件源码根目录运行 `node --test tests/dsh-package-audit.mjs`，检查 `package.json` 中指定 npm 打包范围的 `files` 清单。该测试只检查条目格式、路径和重复项，允许通配符，不检查文件是否存在，也不能替代实际打包和双宿主验证。
1. 使用 Node.js `^24.22.3 || >=26.13.1`，安装 DSH 和同版本的 `@deepseek-ai/dsh-tools`，两者的兼容范围均为 `>=0.4.0-alpha.3 <0.4.1-0`。安装依赖后，在插件源码根目录运行 `node --test tests/dsh-host.test.mjs` 进行快速自检。该自检不能替代真实宿主的冷启动验证。
   在插件源码根目录运行 `bash scripts/check-dsh-package.sh`，分别在独立环境中安装真实宿主 `0.4.0-alpha.3` 和 `0.4.0-rc.1` 及各自同版本的工具包，用同一份 npm 安装包验证冷启动、五工具挂载、握手和回归。其他版本仅用于模拟 SemVer 判断。
   市场索引可能滞后于 npm 发布，发布版本和依赖声明请查阅 npm 元数据。npm 安装时独立校验 `@deepseek-ai/dsh-tools` 的 peer 范围。DSH 加载时优先使用 `engines.dsh`，仅在该字段缺失时回退到同族 peer 声明。
   预发布序号按数字比较，`alpha.10` 排在 `alpha.3` 之后，构建元数据 `+build.7` 不影响版本优先级。这些模拟输入不能替代真实宿主的冷启动验证。
2. 在独立的 Python 3.11+ 环境中安装两个运行时依赖。插件默认启动 `python3.11`。
   如使用其他解释器，在启动 dsh 前设置 `SIP_PYTHON` 指向该解释器。
3. 在插件源码根目录生成本地安装包。将安装包加入使用该插件的 dsh 宿主，并通过随包的
   `cordis.patch.yml` 启用 `dsh-sip-protocol`。重启该配置下的宿主并核对工具列表。

```bash
python3.11 -m pip install 'cryptography>=50.0.1' 'argon2-cffi>=23.0.0'
python3.11 -I -B -c 'import argon2; from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey'
npm pack
```

`npm pack` 生成 `dsh-sip-protocol-0.4.4.tgz`。在宿主项目中可用
`npm install ./dsh-sip-protocol-0.4.4.tgz` 安装已放在当前目录的包。
仅安装 npm 依赖不会修改现有 dsh 配置。插件按次以 `-I -B` 启动 Python，读取包内
`src/sip_protocol` 的原语、协议和文件模块。无需额外安装 Python SIP 包即可使用这五个工具。
包内不包含 Python 解释器、第三方 Python 依赖或完整 MCP 服务。

| 工具 | 行为 |
|---|---|
| `sip_handshake` | 在同一子进程中执行双方握手并核对三把派生密钥 |
| `sip_encrypt` / `sip_decrypt` | 使用调用方提供的密钥对 UTF-8 文本做一次性加解密 |
| `encrypted_file_pack` / `encrypted_file_unpack` | 创建或校验并解包 SIPFT1.0 文件工件 |

各次调用不共享握手状态。文本与文件工具不会自动继承 `sip_handshake` 的派生结果或套件选择。

## 核对握手

`psk` 是必填字符串，由受信任的宿主在运行时提供。以下表格列出可选参数。

| 参数 | 取值和行为 |
|---|---|
| `suite` | 省略时为 `EN`，也可显式选择 `ZH`、`EN-PQ` 或 `EN-PQ-1024`。未知标识会被拒绝 |
| `export_keys` | 只接受布尔值。全部套件默认 `false`。导出须宿主 `config.allowKeyExport` 与请求 `export_keys` 同时为 `true` |

选择 `EN-PQ-1024` 且不导出时，成功响应仅含下列字段。长度表示单步原始字节数。

```json
{
  "ok": true,
  "suite": "EN-PQ-1024",
  "algorithm": "EN-PQ-1024 hybrid X25519+ML-KEM-1024 (FIPS 203)",
  "keys_match": true,
  "steps": 3,
  "public_key_bytes": 1568,
  "ciphertext_bytes": 1568
}
```

`dsh-sip-protocol` 0.4.4 为 `EN-PQ` 和 `EN-PQ-1024` 两个套件均提供三步握手摘要。
所有套件的成功摘要都包含 `ok`、`suite`、`algorithm` 和 `keys_match`。`EN`、`ZH` 的摘要仅含这四个字段。
两个混合套件的摘要和显式导出还包含以下三项，长度按每步的原始字节数计算。

| 套件 | `steps` | `public_key_bytes` | `ciphertext_bytes` |
|------|--------:|-------------------:|-------------------:|
| `EN-PQ`（ML-KEM-768） | 3 | 1184 | 1088 |
| `EN-PQ-1024`（ML-KEM-1024） | 3 | 1568 | 1568 |

所有套件默认只返回摘要。确需导出时，由受信宿主设置 `config.allowKeyExport = true`，调用方同时传入布尔值 `export_keys: true`。请勿将宿主授权配置交给模型或请求参数控制。
导出响应还包含三把会话密钥、Hello 与 Auth 报文及其长度。禁止记录或转发这些字段。

五个工具在 DSH 参数校验通过后核验 `exec.agent`。宿主注册表必须按非空 ID 返回同一活对象。缺失、退役或同名替换均返回 `identity_denied`。参数中的身份、批准标记和调用编号无授权作用。本机核验不证明远端身份。

未获许可的导出在执行前返回 `isolated`。执行失败或异常返回 `operation_failed`。两者立即隔离该对象的全部五个工具。`logger.warn` 仅接收固定事件类别。隔离只存在于当前插件实例的内存中，其他 Agent 独立，重启后不保留。

排查原因后重新调用任一工具，DSH 会为当前工具请求一次性恢复审批，原操作不会执行。审批服务缺失不影响工具注册。拒绝、服务异常、超时、并发申请、取消、身份变化或新的执行失败均无法解除隔离。审批默认最多等待 30 秒，宿主可用 `config.approvalTimeoutMs` 缩短等待时间。
仅 `allowed-once` 且身份、信号和隔离代次仍有效时返回 `recovered_retry`。此时请检查参数并手动重试，插件不会自动重放。防护错误统一返回 `{ok:false,error:code}`，参数格式错误仍由 DSH 报告。
摘要模式只控制返回值。若宿主会把参数写入日志或转发给模型，请勿使用真实密钥。
遇到 `ok: false` 时先核对解释器、依赖版本和套件名，不自动改用其他套件。

## 长会话 MCP

在完整 Python 源码仓库中用 `python -m pip install .` 安装 Python 包，用
`python -m sip_protocol --help` 查看入口。每个端点保留一个 stdio 进程。双方使用相同的
预共享密钥和套件。显式参数 `--suite EN-PQ-1024` 选择新套件，省略时选择 EN。
服务提供 `sip_handshake`、`sip_encrypt`、`sip_decrypt` 与 `sip_rekey`。
`export_keys` 只属于一次性 dsh 插件。MCP 四工具的响应结构保持原样。

命令行参数 `--psk` 可能出现在进程列表中。不要把密钥写进配置或命令历史。需要避免命令行传递时，
可在宿主控制的 Python 入口中从秘密存储获取 PSK，再调用
`sip_protocol.transport.sip_mcp_server.run_stdio_server`。保持标准输出专用于 JSON-RPC。

### 旧版 dsh 的 MCP 接入参考

以下为旧版配置结构索引，版本号属于 dsh 宿主。请按所用宿主版本选择 stdio 接入点。

| DSH 版本 | MCP 服务器接入方式 | 关键字段 | SIP 适配 |
|---|---|---|---|
| 0.2.1（含全 rc） | **mcp-client 命名空间插件**：cordis.yml 每实例一个 server，无 mcp-manager | `serverName`（≤32 字符 `[A-Za-z0-9_-]`）/`transport`/`command`/`args`/`env`/`cwd`/`failOnStartupError` | ✅ stdio 直挂 |
| 0.2.2-rc.2 起 | **mcp-manager 出现**：`servers` 字典（volatile Config） | 字典 entry：`transport/command/args/env/cwd/enabled/startupTimeoutMs/closeTimeoutMs/toolCallTimeoutMs/reconnect`（**无 oauth、无 toolLoading**） | ✅ |
| 0.2.3-alpha.1 起 | + **on-demand 工具加载**（`toolLoading: eager\|on-demand`） | entry 加 `toolLoading` | ✅ 默认 eager |
| 0.2.3-alpha.3 起 | + **server row 独立插件行**（`@deepseek-ai/dsh-mcp-manager/server`）+ **SDK profile 内建 mcp-manager** + initialize 等待 MCP 就绪 + env 模板 `${credential:…}` | row：`serverName` + entry 字段（**拒绝 `enabled`，用 row 的 `disabled`**） | ✅ 推荐 |
