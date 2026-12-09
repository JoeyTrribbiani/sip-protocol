# 0.2.1 → 0.2.3 各版本接入姿势（实测 2026-12-09，dsh @ 0.2.3-alpha.4）

> 实测证据：dsh-mcp-client → SIP stdio server 的 JSON-RPC 序列
> `server/discover → initialize → notifications/initialized → tools/list` 全部完成，
> disposal 后 SIP python 子进程零残留。

## 版本能力矩阵（git tag 考古 + 源码验证）

| DSH 版本 | MCP 服务器接入方式 | 关键字段 | SIP 适配 |
|---|---|---|---|
| 0.2.1（含全 rc） | **mcp-client 命名空间插件**：cordis.yml 每实例一个 server，无 mcp-manager | `serverName`（≤32 字符 `[A-Za-z0-9_-]`）/`transport`/`command`/`args`/`env`/`cwd`/`failOnStartupError` | ✅ stdio 直挂 |
| 0.2.2-rc.2 起 | **mcp-manager 出现**：`servers` 字典（volatile Config） | 字典 entry：`transport/command/args/env/cwd/enabled/startupTimeoutMs/closeTimeoutMs/toolCallTimeoutMs/reconnect`（**无 oauth、无 toolLoading**） | ✅ |
| 0.2.3-alpha.1 起 | + **on-demand 工具加载**（`toolLoading: eager\|on-demand`） | entry 加 `toolLoading` | ✅ 默认 eager |
| 0.2.3-alpha.3 起 | + **server row 独立插件行**（`@deepseek-ai/dsh-mcp-manager/server`）+ **SDK profile 内建 mcp-manager** + initialize 等待 MCP 就绪 + env 模板 `${credential:…}` | row：`serverName` + entry 字段（**拒绝 `enabled`，用 row 的 `disabled`**） | ✅ 推荐 |

## 三种姿势（0.2.3 验证过的写法）

### A. server row（0.2.3a3+，推荐——单 server 增删改不动其他行）

```yaml
- insert:
    - id: mcp-sip-enpq
      name: '@deepseek-ai/dsh-mcp-manager/server'
      config:
        serverName: sip-enpq        # 工具命名空间 mcp__sip-enpq__*
        transport: stdio
        command: /path/to/venv/bin/python
        args: ['-m', 'sip_protocol', '--psk', '<PSK>', '--agent-id', 'dsh-agent', '--suite', 'EN-PQ']
        env: {}
        cwd: ''
```

注意：row 上写 `enabled` 会被 schema 拒绝（`z.never()`）——开关用 row 级 `disabled`。

### B. servers 字典（0.2.2-rc.2+，兼容到 0.2.3）

```yaml
- id: mcp-manager
  config:
    servers:
      sip-enpq:
        transport: stdio
        command: /path/to/venv/bin/python
        args: ['-m', 'sip_protocol', '--psk', '<PSK>', '--suite', 'EN-PQ']
```

### C. mcp-client 独立插件（0.2.1 全版本，最老姿势）

```yaml
- insert:
    - id: sip-enpq
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        transport: stdio
        serverName: sip-enpq
        command: /path/to/venv/bin/python
        args: ['-m', 'sip_protocol', '--psk', '<PSK>', '--suite', 'EN-PQ']
```

## 依赖前提

- SIP ≥ 2.7.0（EN-PQ 套件 + CLI `--suite EN-PQ`）
- Python `cryptography>=43`（ML-KEM-768，OpenSSL 3.5+）
- 0.2.1 用户：PSK 走 argv（进程列表可见）；0.2.3a3+ 可用 env 模板 `${credential:…}` 注入 credentials
