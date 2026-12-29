"""密码套件定义与公共分派辅助（SPEC v1.3 §3）

SIP 支持四套密码套件，握手时经 Hello 的可选 suite 字段协商（§4.2）：
- EN（默认，国际套件）：X25519 / ChaCha20-Poly1305 / HKDF-SHA256 / HMAC-SHA256
- ZH（国密套件）：SM2 / SM4-GCM / HKDF-SM3 / HMAC-SM3（ADR-001 选型）
- EN-PQ / EN-PQ-1024：X25519 与 ML-KEM-768 / ML-KEM-1024 混合握手，见 §4.8

PSK 拉伸（Argon2id）为套件无关组件（ADR-001 决策 5，红线：PSK 路径不动）。
向后兼容：协议消息中 suite 字段缺省视为 EN。
"""

import hashlib

from .sm3 import SM3Hash

SUITE_EN = "EN"
SUITE_ZH = "ZH"
# EN-PQ：混合后量子套件（SPEC v1.2 §4.8）——X25519 + ML-KEM-768（FIPS 203）三步并行，
# dual-PRF 组合（Bindel et al. PQCrypto 2019 形态），AEAD/KDF/认证与 EN 一致。
SUITE_EN_PQ = "EN-PQ"
SUITE_EN_PQ_1024 = "EN-PQ-1024"
HYBRID_SUITES = (SUITE_EN_PQ, SUITE_EN_PQ_1024)
SUPPORTED_SUITES = (SUITE_EN, SUITE_ZH, *HYBRID_SUITES)

# 各套件 DH 公钥的 Raw 线格式字节长度（X25519 32B / SM2 非压缩点 65B）。
# 两种混合套件的 X25519 部分与 EN 相同（32B）；ML-KEM 公钥另走 kem_pubkeys 字段。
PUBLIC_KEY_LENGTH = {SUITE_EN: 32, SUITE_ZH: 65, SUITE_EN_PQ: 32, SUITE_EN_PQ_1024: 32}
# 各套件 AEAD 密钥字节长度（ChaCha20 32B / SM4-128 16B / 混合套件同 EN 32B）
AEAD_KEY_LENGTH = {SUITE_EN: 32, SUITE_ZH: 16, SUITE_EN_PQ: 32, SUITE_EN_PQ_1024: 32}

# 会话密钥三元组布局（rekey/派生通用：偏移切分表）
# EN 与两种混合套件：3 × 32B（32+32+32=96）；ZH：SM4-128 16B + 2 × HMAC-SM3 32B（16+32+32=80）
KEY_LAYOUT = {
    SUITE_EN: (96, 32, 32, 32),
    SUITE_EN_PQ: (96, 32, 32, 32),
    SUITE_EN_PQ_1024: (96, 32, 32, 32),
    SUITE_ZH: (80, 16, 32, 32),
}


def key_lengths(suite: str):
    """返回 (总输出长, encryption_key 长, auth_key 长, replay_key 长)

    显式布局表取代散落各处的 `!= SUITE_EN` 位置派生——新增套件只改这里。
    """
    validate_suite(suite)
    return KEY_LAYOUT[suite]


def validate_suite(suite: str) -> str:
    """校验套件取值，非法即抛 ValueError（明确报错，不静默回退）"""
    if suite not in SUPPORTED_SUITES:
        raise ValueError(f"未知的密码套件: {suite!r}（支持: {', '.join(SUPPORTED_SUITES)}）")
    return suite


def digestmod(suite: str):
    """返回套件对应的 HMAC 摘要构造器：EN 与两种混合套件 → hashlib.sha256，ZH → SM3Hash"""
    validate_suite(suite)
    if suite == SUITE_ZH:
        return SM3Hash
    return hashlib.sha256
