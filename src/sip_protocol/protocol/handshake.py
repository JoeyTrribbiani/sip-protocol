"""
握手协议模块
实现SIP握手流程（三重DH + HMAC签名）

v1.1 起支持密码套件协商（SPEC §4.2/§4.5）：suite=ZH 走国密套件
（SM2 / HKDF-SM3 / HMAC-SM3），缺省 EN 行为与历史版本逐位一致。

EN-PQ 与 EN-PQ-1024（SPEC §4.8）在三重 DH 的每一步并行
执行 X25519 与所选 ML-KEM 参数集，每步独立 ML-KEM 密钥对，
dual-PRF 组合单步共享秘密，最终密钥确认携带 transcript 绑定 MAC
（hash(pk_1||ct_1||...||ct_3||x25519_pubs)）。
"""

import json
import os
import time
import hmac
import base64
from ..crypto.dh import (
    dh_exchange,
    generate_keypair,
    parse_public_key,
    serialize_public_key,
)
from ..crypto.argon2 import hash_psk
from ..crypto.hkdf import derive_keys_triple_dh
from ..crypto.suite import HYBRID_SUITES, SUPPORTED_SUITES, SUITE_EN, digestmod, validate_suite
from ..exceptions import SuiteNegotiationError, VersionNegotiationError
from ..crypto.mlkem import (
    kem_parameters,
    decapsulate,
    encapsulate,
    generate_kem_keypair,
    parse_kem_public_key,
    serialize_kem_public_key,
)
from ..crypto.hybrid_kem import hybrid_shared_secret, transcript_hash

HANDSHAKE_NONCE_LENGTH = 16
PROTOCOL_VERSION = "SIP-1.0"


def negotiate_suite(offered: str, local: str) -> str:
    """套件协商（SPEC §4.5）：对端 offered 与本地 local 必须一致

    offered 取自 Hello 的可选 suite 字段（缺省 EN=向后兼容，旧 peer 无此字段）。
    单选语义、无降级回退——与 §11.2 版本拒绝的防降级哲学一致；
    不一致/未知值在任何密码学计算之前抛 SuiteNegotiationError。
    两种混合套件遵循同一规则：对端必须显式声明且与本地一致。
    """
    validate_suite(local)
    if offered not in SUPPORTED_SUITES:
        raise SuiteNegotiationError(
            message=f"未知的密码套件: {offered!r}（支持: {', '.join(SUPPORTED_SUITES)}）"
        )
    if offered != local:
        raise SuiteNegotiationError(
            message=f"密码套件协商失败: 对端要求 {offered}，本地配置 {local}（无降级回退）"
        )
    return local


def _handshake_suite(message: dict, local: str) -> str:
    """握手中的混合字段必须对应显式选择的混合套件。"""
    suite = negotiate_suite(message.get("suite", SUITE_EN), local)
    if suite not in HYBRID_SUITES and any(
        key in message for key in ("kem_pubkeys", "kem_ciphertexts", "transcript_mac")
    ):
        raise SuiteNegotiationError(message="非混合套件不能携带混合握手字段")
    return suite


def initiate_handshake(
    psk: bytes, identity_private_key=None, identity_public_key=None, suite: str = SUITE_EN
):
    """
    发起握手（三重DH + 身份密钥对）

    Args:
        psk: 预共享密钥
        identity_private_key: 身份私钥（可选，用于持久化）
        identity_public_key: 身份公钥（可选，用于持久化）
        suite: 密码套件（EN=国际默认；非默认套件 Hello 携带 suite 字段）

    Returns:
        Tuple[dict, dict]: (handshake_hello, agent_state)
    """
    validate_suite(suite)

    # 生成或使用身份密钥对（持久化）
    if identity_private_key is None or identity_public_key is None:
        identity_private_key, identity_public_key = generate_keypair(suite)

    # 生成临时密钥对（每次握手不同）
    ephemeral_private_key, ephemeral_public_key = generate_keypair(suite)

    # 生成Nonce
    nonce = os.urandom(HANDSHAKE_NONCE_LENGTH)

    # 序列化公钥（EN → X25519 Raw 32B；ZH → SM2 非压缩点 65B）
    identity_pub_bytes = serialize_public_key(identity_public_key)
    ephemeral_pub_bytes = serialize_public_key(ephemeral_public_key)

    # 构建Handshake_Hello消息（EN 不携带 suite 字段——wire 逐字节不变；其他套件显式声明）
    handshake_hello = {
        "version": PROTOCOL_VERSION,
        "type": "handshake",
        "step": "hello",
        "timestamp": int(time.time() * 1000),
        "identity_pub": identity_pub_bytes.hex(),
        "ephemeral_pub": ephemeral_pub_bytes.hex(),
        "nonce": nonce.hex(),
    }
    if suite != SUITE_EN:
        handshake_hello["suite"] = suite

    # 混合套件的三步独立密钥对，公钥随 Hello 携带
    kem_privates = []
    kem_pubs_hex: list[str] = []
    if suite in HYBRID_SUITES:
        for _ in range(3):
            kem_priv, kem_pub = generate_kem_keypair(suite)
            kem_privates.append(kem_priv)
            kem_pubs_hex.append(serialize_kem_public_key(kem_pub).hex())
        handshake_hello["kem_pubkeys"] = kem_pubs_hex

    # 保存Agent状态
    agent_state = {
        "identity_private_key": identity_private_key,
        "identity_public_key": identity_public_key,
        "ephemeral_private_key": ephemeral_private_key,
        "ephemeral_public_key": ephemeral_public_key,
        "psk": psk,
        "nonce": nonce,
        "role": "initiator",
        "suite": suite,
    }
    if kem_privates:
        agent_state["kem_private_keys"] = kem_privates
        agent_state["kem_pubkeys_wire"] = kem_pubs_hex

    return handshake_hello, agent_state


def _kem_parts(message: dict, field: str, size: int) -> list[bytes]:
    """先完整校验三步的输入格式，错误信息中不包含输入。"""
    parts = message.get(field)
    if not isinstance(parts, list) or len(parts) != 3:
        raise SuiteNegotiationError(message=f"{field} 必须为三项列表")
    if not all(isinstance(item, str) and len(item) == size * 2 for item in parts):
        raise SuiteNegotiationError(message=f"{field} 每项必须为 {size} 字节的 hex")
    try:
        raw = [bytes.fromhex(item) for item in parts]
    except ValueError:
        raise SuiteNegotiationError(message=f"{field} 必须使用 hex 编码") from None
    if any(len(item) != size for item in raw):
        raise SuiteNegotiationError(message=f"{field} 每项必须为 {size} 字节")
    return raw


def _encapsulate_hello_kems(handshake_hello: dict, suite: str):
    """响应方按已协商参数校验并封装三把独立公钥。"""
    raw = _kem_parts(handshake_hello, "kem_pubkeys", kem_parameters(suite).public_length)
    if len(set(raw)) != 3:
        raise SuiteNegotiationError(message=f"{suite} 三把 ML-KEM 公钥必须互不相同")
    try:
        kem_pubs = [parse_kem_public_key(item, suite) for item in raw]
    except ValueError:
        raise SuiteNegotiationError(message=f"{suite} ML-KEM 公钥格式不符") from None
    kem_ciphertexts_hex = []
    kem_pq_secrets = []
    for kem_pub in kem_pubs:
        ct, ss_pq = encapsulate(kem_pub)
        kem_ciphertexts_hex.append(ct.hex())
        kem_pq_secrets.append(ss_pq)
    return kem_ciphertexts_hex, kem_pq_secrets


def respond_handshake(
    handshake_hello: dict,
    psk: bytes,
    identity_private_key=None,
    identity_public_key=None,
    suite: str = SUITE_EN,
):
    """
    响应握手（三重DH + HMAC签名）

    Args:
        handshake_hello: Handshake_Hello消息
        psk: 预共享密钥
        identity_private_key: 身份私钥（可选，用于持久化）
        identity_public_key: 身份公钥（可选，用于持久化）
        suite: 本地密码套件配置（与 Hello 声明不一致即协商失败）

    Returns:
        Tuple[dict, dict, dict]: (handshake_auth, agent_state, session_keys)
    """
    # 版本校验（SPEC §11.2：不认识的版本在任何密码学计算之前拒绝）
    if handshake_hello.get("version") != PROTOCOL_VERSION:
        raise VersionNegotiationError(
            message=f"不支持的协议版本: {handshake_hello.get('version')}（期望 {PROTOCOL_VERSION}）"
        )

    # 套件协商（SPEC §4.5：缺省字段=EN 向后兼容；不一致/未知值在任何密码学计算之前拒绝）
    suite = _handshake_suite(handshake_hello, suite)

    # 验证时间戳（±5分钟）
    if abs(int(time.time() * 1000) - handshake_hello["timestamp"]) > 5 * 60 * 1000:
        raise ValueError("时间戳验证失败：消息过期")

    # 解析Handshake_Hello（长度与套件不符给出协商向明确错误——含 suite 字段被剥离的跨套件握手）
    remote_identity_pub = parse_public_key(bytes.fromhex(handshake_hello["identity_pub"]), suite)
    remote_ephemeral_pub = parse_public_key(bytes.fromhex(handshake_hello["ephemeral_pub"]), suite)
    remote_nonce = bytes.fromhex(handshake_hello["nonce"])

    # 生成或使用身份密钥对（持久化）
    if identity_private_key is None or identity_public_key is None:
        identity_private_key, identity_public_key = generate_keypair(suite)

    # 生成临时密钥对（每次握手不同）
    ephemeral_private_key, ephemeral_public_key = generate_keypair(suite)

    nonce = os.urandom(HANDSHAKE_NONCE_LENGTH)

    # 序列化本地公钥
    identity_pub_bytes = serialize_public_key(identity_public_key)
    ephemeral_pub_bytes = serialize_public_key(ephemeral_public_key)

    # 三重DH密钥交换（响应方视角；shared_1: identity_local × remote_ephemeral、
    # shared_2: ephemeral_local × remote_identity、shared_3: ephemeral_local × remote_ephemeral）
    shared_1, shared_2, shared_3 = (
        dh_exchange(identity_private_key, remote_ephemeral_pub),
        dh_exchange(ephemeral_private_key, remote_identity_pub),
        dh_exchange(ephemeral_private_key, remote_ephemeral_pub),
    )

    # PSK哈希
    psk_hash, _ = hash_psk(psk)

    # 混合套件对 Hello 三步 ML-KEM 公钥逐一封装，
    # PQ 共享秘密进入每步组合；密文随 Auth 返回给发起方解封装
    kem_ciphertexts_hex = None
    if suite in HYBRID_SUITES:
        # 校验+封装抽 _encapsulate_hello_kems（结构校验在 KEM 封装之前，§4.8）
        kem_ciphertexts_hex, kem_pq_secrets = _encapsulate_hello_kems(handshake_hello, suite)
        mixed_1 = hybrid_shared_secret(shared_2, kem_pq_secrets[0], step=1)
        mixed_2 = hybrid_shared_secret(shared_1, kem_pq_secrets[1], step=2)
        mixed_3 = hybrid_shared_secret(shared_3, kem_pq_secrets[2], step=3)
        # 注意顺序：响应方视角交换 shared_1/shared_2 匹配发起方视角（见下方注释）
        session_keys = derive_keys_triple_dh(
            mixed_1, mixed_2, mixed_3, psk_hash, remote_nonce, nonce, SUITE_EN
        )
    else:
        # 注意：由于DH的对称性，shared_1和shared_2在双方视角下是交换的。
        # 为了派生相同的会话密钥，响应方需要交换shared_1和shared_2的顺序，以匹配发起方的视角。
        # 发起方（A）计算：shared_1 (identity_a × eph_b), shared_2 (eph_a × identity_b), shared_3 (eph_a × eph_b)
        # 响应方（B）计算：shared_1 (identity_b × eph_a), shared_2 (eph_b × identity_a), shared_3 (eph_b × eph_a)
        # 由于identity_b × eph_a = eph_a × identity_b，所以shared_1和shared_2在双方是交换的。
        # 响应方需要按照发起方的视角重新排列：shared_1'=shared_2, shared_2'=shared_1, shared_3'=shared_3
        session_keys = derive_keys_triple_dh(
            shared_2, shared_1, shared_3, psk_hash, remote_nonce, nonce, suite
        )
    encryption_key = session_keys[0]
    auth_key = session_keys[1]
    replay_key = session_keys[2]

    # 构建并签名 Auth 消息（含混合套件密文与 transcript_mac）——抽 _build_auth_message
    timestamp = int(time.time() * 1000)
    handshake_auth = _build_auth_message(
        suite,
        auth_key,
        {"identity": identity_pub_bytes, "ephemeral": ephemeral_pub_bytes, "nonce": nonce},
        timestamp,
        handshake_hello,
        kem_ciphertexts_hex,
    )

    # 保存Agent状态
    agent_state = {
        "identity_private_key": identity_private_key,
        "identity_public_key": identity_public_key,
        "ephemeral_private_key": ephemeral_private_key,
        "ephemeral_public_key": ephemeral_public_key,
        "psk": psk,
        "nonce": nonce,
        "remote_identity_pub": remote_identity_pub,
        "remote_ephemeral_pub": remote_ephemeral_pub,
        "remote_nonce": remote_nonce,
        "role": "responder",
        "suite": suite,
    }

    return (
        handshake_auth,
        agent_state,
        {"encryption_key": encryption_key, "auth_key": auth_key, "replay_key": replay_key},
    )


def _decapsulate_auth_kems(handshake_auth: dict, kem_privates: list, suite: str) -> list:
    """发起方先按所选套件检查三份密文，再使用对应私钥解封装。"""
    raw = _kem_parts(handshake_auth, "kem_ciphertexts", kem_parameters(suite).ciphertext_length)
    return [
        decapsulate(private, ciphertext)
        for private, ciphertext in zip(kem_privates, raw, strict=True)
    ]


def _verify_transcript_mac(
    handshake_auth: dict, agent_state: dict, auth_key: bytes, suite: str
) -> None:
    """混合套件校验 transcript 绑定 MAC（密文/公钥替换在此失败，§4.8.2）"""
    expected_t_hash = transcript_hash(
        [bytes.fromhex(p) for p in agent_state["kem_pubkeys_wire"]],
        [bytes.fromhex(c) for c in handshake_auth["kem_ciphertexts"]],
        [
            serialize_public_key(agent_state["identity_public_key"]),
            serialize_public_key(agent_state["ephemeral_public_key"]),
            bytes.fromhex(handshake_auth["identity_pub"]),
            bytes.fromhex(handshake_auth["auth_data"]["ephemeral_pub"]),
        ],
    )
    expected_transcript_mac = hmac.new(auth_key, expected_t_hash, digestmod(suite)).hexdigest()
    if not hmac.compare_digest(handshake_auth.get("transcript_mac", ""), expected_transcript_mac):
        raise ValueError(f"{suite} transcript 绑定 MAC 验证失败（密文或公钥被篡改）")


def _build_auth_message(
    suite: str,
    auth_key: bytes,
    local_pubs: dict,
    timestamp: int,
    handshake_hello: dict,
    kem_ciphertexts_hex=None,
):
    """构建 Handshake_Auth 消息（含 HMAC 签名与混合套件的 transcript 绑定 MAC）"""
    # 注意：auth_data 不含 identity_pub（顶层字段，KDF 隐式认证）；时间戳与 HMAC 同源
    identity_pub_bytes = local_pubs["identity"]
    ephemeral_pub_bytes = local_pubs["ephemeral"]
    nonce = local_pubs["nonce"]
    auth_data = {
        "ephemeral_pub": ephemeral_pub_bytes.hex(),
        "nonce": nonce.hex(),
        "timestamp": timestamp,
    }
    auth_json = json.dumps(auth_data).encode()
    signature = hmac.new(auth_key, auth_json, digestmod(suite)).digest()

    handshake_auth = {
        "version": PROTOCOL_VERSION,
        "type": "handshake",
        "step": "auth",
        "timestamp": timestamp,  # 复用同一个 timestamp，确保 HMAC 验证一致
        "identity_pub": identity_pub_bytes.hex(),  # 身份公钥在顶层
        "auth_data": {
            "ephemeral_pub": ephemeral_pub_bytes.hex(),
            "nonce": nonce.hex(),
        },
        "signature": base64.b64encode(signature).decode(),
    }
    # 非默认套件显式回显（发起方校验点；EN 不加字段——wire 逐字节不变）
    if suite != SUITE_EN:
        handshake_auth["suite"] = suite
    # 混合套件携带三步密文与 transcript 绑定 MAC
    if suite in HYBRID_SUITES:
        assert kem_ciphertexts_hex is not None
        handshake_auth["kem_ciphertexts"] = kem_ciphertexts_hex
        t_hash = transcript_hash(
            [bytes.fromhex(p) for p in handshake_hello["kem_pubkeys"]],
            [bytes.fromhex(c) for c in kem_ciphertexts_hex],
            [
                bytes.fromhex(handshake_hello["identity_pub"]),
                bytes.fromhex(handshake_hello["ephemeral_pub"]),
                identity_pub_bytes,
                ephemeral_pub_bytes,
            ],
        )
        handshake_auth["transcript_mac"] = hmac.new(auth_key, t_hash, digestmod(suite)).hexdigest()
    return handshake_auth


def complete_handshake(handshake_auth: dict, agent_state: dict):
    """
    完成握手（三重DH + HMAC验证）

    Args:
        handshake_auth: Handshake_Auth消息
        agent_state: Agent状态（携带发起方本地套件）

    Returns:
        Tuple[dict, dict]: (session_keys, session_state)
    """
    # 版本校验（SPEC §11.2）
    if handshake_auth.get("version") != PROTOCOL_VERSION:
        raise VersionNegotiationError(
            message=f"不支持的协议版本: {handshake_auth.get('version')}（期望 {PROTOCOL_VERSION}）"
        )

    # 套件确认（SPEC §4.5）：Auth 回显的套件须与本地一致（缺省 EN=向后兼容）
    suite = _handshake_suite(handshake_auth, agent_state["suite"])

    # 验证时间戳（±5分钟）
    current_time = int(time.time() * 1000)
    auth_time = handshake_auth["timestamp"]
    if abs(current_time - auth_time) > 5 * 60 * 1000:
        raise ValueError("时间戳验证失败：消息过期")

    # 解析Handshake_Auth
    # identity_pub在消息的顶层，不在auth_data中
    remote_identity_pub = parse_public_key(bytes.fromhex(handshake_auth["identity_pub"]), suite)
    remote_ephemeral_pub = parse_public_key(
        bytes.fromhex(handshake_auth["auth_data"]["ephemeral_pub"]), suite
    )
    remote_nonce = bytes.fromhex(handshake_auth["auth_data"]["nonce"])
    signature = base64.b64decode(handshake_auth["signature"])

    # 三重DH密钥交换（发起方视角）
    # shared_1: identity_local × remote_ephemeral
    shared_1 = dh_exchange(agent_state["identity_private_key"], remote_ephemeral_pub)
    # shared_2: ephemeral_local × remote_identity
    shared_2 = dh_exchange(agent_state["ephemeral_private_key"], remote_identity_pub)
    # shared_3: ephemeral_local × remote_ephemeral
    shared_3 = dh_exchange(agent_state["ephemeral_private_key"], remote_ephemeral_pub)

    # PSK哈希
    psk_hash, _ = hash_psk(agent_state["psk"])

    # 派生会话密钥（三重DH）——两种混合套件沿用相同的组合器：解封装响应方三步密文得 PQ 份
    if suite in HYBRID_SUITES:
        kem_ss = _decapsulate_auth_kems(handshake_auth, agent_state["kem_private_keys"], suite)
        mixed_1 = hybrid_shared_secret(shared_1, kem_ss[0], step=1)
        mixed_2 = hybrid_shared_secret(shared_2, kem_ss[1], step=2)
        mixed_3 = hybrid_shared_secret(shared_3, kem_ss[2], step=3)
        session_keys = derive_keys_triple_dh(
            mixed_1, mixed_2, mixed_3, psk_hash, agent_state["nonce"], remote_nonce, SUITE_EN
        )
    else:
        session_keys = derive_keys_triple_dh(
            shared_1, shared_2, shared_3, psk_hash, agent_state["nonce"], remote_nonce, suite
        )
    encryption_key = session_keys[0]
    auth_key = session_keys[1]
    replay_key = session_keys[2]

    # 混合套件校验 transcript 绑定 MAC（密文替换/中间人篡改在此失败）
    if suite in HYBRID_SUITES:
        _verify_transcript_mac(handshake_auth, agent_state, auth_key, suite)

    # 验证HMAC签名（EN → HMAC-SHA256；ZH → HMAC-SM3）
    # 注意：auth_data不包含identity_pub，只包含ephemeral_pub、nonce和timestamp
    auth_data = {
        "ephemeral_pub": handshake_auth["auth_data"]["ephemeral_pub"],
        "nonce": handshake_auth["auth_data"]["nonce"],
        "timestamp": handshake_auth["timestamp"],
    }
    auth_json = json.dumps(auth_data).encode()
    expected_signature = hmac.new(auth_key, auth_json, digestmod(suite)).digest()

    if not hmac.compare_digest(signature, expected_signature):
        raise ValueError("HMAC签名验证失败")

    # 生成Handshake_Complete消息
    complete_auth_data = {"status": "verified"}
    complete_auth_json = json.dumps(complete_auth_data).encode()
    complete_signature = hmac.new(auth_key, complete_auth_json, digestmod(suite)).digest()

    handshake_complete = {
        "version": PROTOCOL_VERSION,
        "type": "handshake",
        "step": "complete",
        "timestamp": int(time.time() * 1000),
        "auth_data": complete_auth_data,
        "signature": base64.b64encode(complete_signature).decode(),
    }

    # 构建会话状态
    session_state = {
        "version": PROTOCOL_VERSION,
        "encryption_key": encryption_key,
        "auth_key": auth_key,
        "replay_key": replay_key,
        "created_at": time.time(),
        "handshake_complete": handshake_complete,
        "suite": suite,
    }

    return (
        {"encryption_key": encryption_key, "auth_key": auth_key, "replay_key": replay_key},
        session_state,
    )
