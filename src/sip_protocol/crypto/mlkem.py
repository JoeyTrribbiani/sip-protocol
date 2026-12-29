"""混合套件的 ML-KEM 适配层（SPEC §4.8）。

原语由 cryptography 提供。无参数的旧调用始终使用 ML-KEM-768。
封装结果维持 SIP 的 (ciphertext, shared_secret) 顺序。
"""

from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)

from .suite import SUITE_EN_PQ, SUITE_EN_PQ_1024

# 兼容既有 EN-PQ 调用方的常量。
KEM_PUBLIC_KEY_LENGTH = 1184
KEM_CIPHERTEXT_LENGTH = 1088
KEM_SHARED_SECRET_LENGTH = 32

PrivateKey = MLKEM768PrivateKey | MLKEM1024PrivateKey
PublicKey = MLKEM768PublicKey | MLKEM1024PublicKey


class KemParameters(NamedTuple):
    """参数集的库类型及 Raw 字段长度。"""

    private_key: type[PrivateKey]
    public_key: type[PublicKey]
    public_length: int
    ciphertext_length: int


_PARAMETERS = {
    SUITE_EN_PQ: KemParameters(
        MLKEM768PrivateKey, MLKEM768PublicKey, KEM_PUBLIC_KEY_LENGTH, KEM_CIPHERTEXT_LENGTH
    ),
    SUITE_EN_PQ_1024: KemParameters(MLKEM1024PrivateKey, MLKEM1024PublicKey, 1568, 1568),
}


def kem_parameters(suite: str) -> KemParameters:
    """按显式套件选择参数，禁止根据输入字节数推测参数集。"""
    if suite not in _PARAMETERS:
        raise ValueError("该套件不支持 ML-KEM")
    return _PARAMETERS[suite]


def generate_kem_keypair(suite: str = SUITE_EN_PQ) -> tuple[PrivateKey, PublicKey]:
    """生成所选参数集的一对独立密钥。"""
    private_key = kem_parameters(suite).private_key.generate()
    return private_key, private_key.public_key()


def encapsulate(public_key: PublicKey) -> tuple[bytes, bytes]:
    """将底层库返回的共享秘密与密文调整为既有接口的顺序。"""
    ss, ct = public_key.encapsulate()
    return ct, ss


def decapsulate(private_key: PrivateKey, ciphertext: bytes) -> bytes:
    """由所选参数集对应的私钥执行解封装。"""
    return private_key.decapsulate(ciphertext)


def parse_kem_public_key(raw: bytes, suite: str = SUITE_EN_PQ) -> PublicKey:
    """按已协商的参数集检查公钥长度并交给底层库解析。"""
    params = kem_parameters(suite)
    if len(raw) != params.public_length:
        raise ValueError(f"{suite} ML-KEM 公钥长度不符，期望 {params.public_length} 字节")
    return params.public_key.from_public_bytes(raw)


def serialize_kem_public_key(public_key: PublicKey) -> bytes:
    """返回 ML-KEM 公钥的 Raw 格式。"""
    return public_key.public_bytes_raw()
