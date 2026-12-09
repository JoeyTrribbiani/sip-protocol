# 抗量子密钥交换设计文档

> 版本: v2.0
> 日期: 2026-12-09（v1.0: 2026-04-22）
> 状态: **已实现**（EN-PQ 套件，SPEC v1.2 §4.8，对抗式审查通过后发布）
> 关联: L6 (sip-protocol-report.md Section 8.5.3 L6)；实现见 `crypto/mlkem.py` + `crypto/hybrid_kem.py`

## 1. 问题陈述

当前SIP使用X25519（ECDH），在量子计算机面前不安全（Shor算法可破解椭圆曲线）。需要研究抗量子密钥交换算法。

## 2. 候选算法

| 算法 | 类型 | NIST状态 | 密钥大小 | 速度 |
|------|------|---------|---------|------|
| CRYSTALS-Kyber | KEM（密钥封装） | ✅ 标准化 | 768/1024/1568 bytes | 快 |
| CRYSTALS-Dilithium | 数字签名 | ✅ 标准化 | 1312/1952/2592 bytes | 中 |
| SPHINCS+ | 哈希签名 | ✅ 标准化 | 32/64/128 bytes | 慢 |

## 3. 混合方案（推荐）

```
当前: X25519 (ECDH)
未来: X25519 + CRYSTALS-Kyber (Hybrid KEM)

握手流程:
1. Agent A 生成 X25519 + Kyber 公钥对
2. Agent B 生成 X25519 + Kyber 公钥对
3. 双方交换公钥
4. 每方计算:
   - shared_secret_1 = X25519(priv_A, pub_B)
   - shared_secret_2 = Kyber.Encaps(priv_A, pub_B)
   - final_secret = HKDF(shared_secret_1 || shared_secret_2)
```

**优势**：只要X25519或Kyber其中一个不被破解，密钥就是安全的。

## 4. 对现有协议的影响

- Triple DH握手 → Triple Hybrid DH（每次DH增加一次Kyber操作）
- 消息格式 → 公钥大小增加（X25519 32字节 → Kyber-768 768字节）
- 性能 → Kyber操作比X25519慢10-100倍（仍在毫秒级）
- 密钥存储 → 密钥体积增大3-5倍

## 5. 实现路径

```
Phase 1 (准备):
  - 评估 Python Kyber 库（首选：`liboqs-python`，Open Quantum Safe项目的参考实现；备选：pycryptodome）
  - 确认 CI 环境（Python 3.11）兼容性

Phase 2 (PoC):
  - 实现 Hybrid KEM 函数
  - 修改 handshake.py 支持混合握手
  - 性能基准测试

Phase 3 (生产):
  - 协议版本协商（SIP-2.0 = hybrid, SIP-1.x = classical）
  - 默认启用混合模式
```

## 6. 实现前置条件

| 前置 | 状态 |
|------|------|
| Python Kyber 库评估 | ✅ 已定：`cryptography>=43`（OpenSSL 3.5+ 内建 ML-KEM-768，FIPS 203；实测 encap 85μs/decap 122μs）——比 v1.0 设想的 liboqs-python 更简（零新依赖） |
| 有抗量子合规需求 | ✅ 2026-12 落地（EN-PQ 套件） |
| NIST后量子标准最终化 | ✅ (FIPS 203/204/205) |

## 7. 模块位置（v2.0 实际落地）

```
src/sip_protocol/
├── crypto/
│   ├── mlkem.py          # ✅ ML-KEM-768 KEM（cryptography 封装，FIPS 203 尺寸校验）
│   ├── hybrid_kem.py     # ✅ dual-PRF 组合器 + 三步聚合 + transcript 哈希
│   └── suite.py          # ✅ SUITE_EN_PQ 常量 + KEY_LAYOUT 显式布局表
└── protocol/
    └── handshake.py      # ✅ 三重混合 DH 分支 + transcript_mac 校验
```

与 v1.0 设想的差异（如实记述）：Kyber → ML-KEM-768（NIST 标准化后更名+定稿参数）；
组合器从朴素 `HKDF(ss1‖ss2)` 升级为 dual-PRF（标准模型 IND-CCA 证明形态，SPEC §4.8.1/D11）；
每步独立 KEM 密钥对（v1.0 画的是单密钥对）。

## 8. 落地验证（2026-12-09）

- 562 测试全过（+21 EN-PQ 专项：原语/组合器域分离/握手/回归红线/rekey 全链路/输入校验/性能）
- 对抗式独立审查：6 类 MITM/降级探测全部 fail-closed；审查发现的 3 个集成缺陷（rekey 布局错配/CLI choices/输入校验）已修复并有回归锚点
- EN 逐字节 wire 不变（向后兼容红线）
