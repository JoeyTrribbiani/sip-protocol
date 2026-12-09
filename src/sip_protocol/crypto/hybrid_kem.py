"""混合 KEM 组合器（EN-PQ 套件，spec §4.2/§5.1）

dual-PRF 组合器（Bindel, Brendel, Fischlin, Goncalves, Stebila — PQCrypto 2019）：
首个标准模型（无随机预言机）IND-CCA 安全的混合 KEM 组合器形态。
实现采用其 dual-PRF 构造的两个 PRF 实例化（均以 HKDF-SHA256 承载）：

    out = PRF_1(ss_classical, label) XOR PRF_2(ss_pq, label)

安全直觉：只要 PRF_1 或 PRF_2 中至少一个保持 PRF 安全（即对应困难性未破），
输出与随机不可区分；两域输入以不同角色进入两个独立 PRF，单侧替换不影响输出分布。

部署侧注意（如实记述，SPEC §13）：dual-PRF 无生产参考实现（SoK 定位 "Research"），
本实现从研究文献出发自写并配测试与域分离校验；
后续可选工程降级路径 = 迁移到有生产参考的组合器（如 HKDF 单域）。

三步聚合（Triple Hybrid DH）：
    ss_i = hybrid_shared_secret(x25519_ss_i, mlkem_ss_i, step=i)
    IKM = ss_1 || ss_2 || ss_3  → 交由既有 HKDF 三元组派生（crypto/hkdf.py）
"""

import hashlib

# dual-PRF 的两个 PRF 实例化均走 HKDF-Extract+Expand（SHA-256），
# 但以不同的固定盐分离域：PRF_1 看经典份，PRF_2 看 PQ 份。
_PRF1_SALT = b"SIP-dualPRF-classical"
_PRF2_SALT = b"SIP-dualPRF-postquantum"

# 三步各自的信息标签（域分离：改 step 必产出不同密钥）
_STEP_LABELS = (b"SIP-hybrid-step-1", b"SIP-hybrid-step-2", b"SIP-hybrid-step-3")


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256（RFC 5869）——组合器内部 PRF 实例化"""
    # extract
    prk = hmac_key = None
    prk = _hmac_sha256(salt, ikm)
    # expand
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = _hmac_sha256(prk, t + info + bytes([counter]))
        okm += t
        counter += 1
    return okm[:length]


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    import hmac

    return hmac.new(key, data, hashlib.sha256).digest()


def dual_prf_combine(ss_classical: bytes, ss_pq: bytes, label: bytes) -> bytes:
    """dual-PRF 组合：out = PRF_1(ss_classical, label) XOR PRF_2(ss_pq, label)

    Args:
        ss_classical: 经典 KEM 共享秘密（X25519 输出，32B）
        ss_pq: 后量子 KEM 共享秘密（ML-KEM-768 输出，32B）
        label: 域分离标签（调用方保证不同用途不同标签）

    Returns:
        bytes: 32B 组合共享秘密
    """
    prf1 = _hkdf_sha256(ss_classical, _PRF1_SALT, label)
    prf2 = _hkdf_sha256(ss_pq, _PRF2_SALT, label)
    return bytes(a ^ b for a, b in zip(prf1, prf2))


def hybrid_shared_secret(ss_classical: bytes, ss_pq: bytes, step: int) -> bytes:
    """第 step 步（1/2/3）的混合共享秘密

    Args:
        ss_classical: 该步 X25519 共享秘密
        ss_pq: 该步 ML-KEM-768 共享秘密
        step: 三重 DH 步序（1、2、3）

    Returns:
        bytes: 32B 该步组合秘密
    """
    if step not in (1, 2, 3):
        raise ValueError(f"三重混合 DH 步序必须为 1/2/3，收到 {step}")
    return dual_prf_combine(ss_classical, ss_pq, _STEP_LABELS[step - 1])


def transcript_hash(kem_pubs: list, kem_cts: list, x25519_pubs: list) -> bytes:
    """三步握手 transcript 绑定哈希（论文 §4.2 transcript MAC 输入）

    hash(pk_1 || ct_1 || pk_2 || ct_2 || pk_3 || ct_3 || x25519_pub_i || x25519_pub_r)

    Args:
        kem_pubs: 三步 ML-KEM 公钥 Raw 字节列表
        kem_cts: 三步 ML-KEM 密文字节列表
        x25519_pubs: [发起方 identity_pub, 发起方 ephemeral_pub,
                       响应方 identity_pub, 响应方 ephemeral_pub] Raw 32B

    Returns:
        bytes: 32B SHA-256 transcript 哈希
    """
    import hashlib

    h = hashlib.sha256()
    for pk, ct in zip(kem_pubs, kem_cts):
        h.update(pk)
        h.update(ct)
    for pub in x25519_pubs:
        h.update(pub)
    return h.digest()
