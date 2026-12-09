"""EN-PQ 混合套件测试（X25519 + ML-KEM-768，spec §4）

覆盖：
- L1 原语：ML-KEM 封装往返、混合组合器 dual-PRF 确定性
- L2 握手：EN-PQ 三重混合 DH 双方密钥一致、套件协商、wire 字段
- L3 兼容：EN/ZH 行为不变（回归红线）、旧端点拒绝 EN-PQ
- L4 性能：三步混合握手上界（解析估计 ~700μs 量级放宽到 50ms CI 安全裕度）
"""

import time

import pytest

from sip_protocol.crypto.suite import SUITE_EN, SUITE_EN_PQ, SUITE_ZH, validate_suite
from sip_protocol.protocol.handshake import (
    complete_handshake,
    initiate_handshake,
    negotiate_suite,
    respond_handshake,
)

PSK = b"test-psk-for-enpq-suite"


# ---------------- L1: ML-KEM 原语 ----------------


class TestMlKemPrimitive:
    def test_encapsulate_decapsulate_roundtrip(self):
        from sip_protocol.crypto.mlkem import decapsulate, encapsulate, generate_kem_keypair

        priv, pub = generate_kem_keypair()
        ct, ss_enc = encapsulate(pub)
        ss_dec = decapsulate(priv, ct)
        assert ss_enc == ss_dec
        assert len(ss_enc) == 32
        assert len(ct) == 1088

    def test_public_key_size_matches_fips203(self):
        """ML-KEM-768: 公钥 1184B、密文 1088B（FIPS 203 参数集）"""
        from sip_protocol.crypto.mlkem import (
            KEM_CIPHERTEXT_LENGTH,
            KEM_PUBLIC_KEY_LENGTH,
            encapsulate,
            generate_kem_keypair,
        )

        priv, pub = generate_kem_keypair()
        ct, _ = encapsulate(pub)
        assert len(pub.public_bytes_raw()) == KEM_PUBLIC_KEY_LENGTH == 1184
        assert len(ct) == KEM_CIPHERTEXT_LENGTH == 1088

    def test_wrong_ciphertext_rejected(self):
        """FIPS 203 隐式拒绝：篡改密文解出与原 ss 不同的伪随机值（不泄漏判定）"""
        from sip_protocol.crypto.mlkem import decapsulate, encapsulate, generate_kem_keypair

        priv, pub = generate_kem_keypair()
        ct, ss = encapsulate(pub)
        bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
        try:
            out = decapsulate(priv, bad_ct)
            assert out != ss
        except ValueError:
            # 显式拒绝也是合法实现行为
            pass


# ---------------- L2: hybrid KEM 组合器 ----------------


class TestHybridCombiner:
    def test_dual_prf_deterministic(self):
        from sip_protocol.crypto.hybrid_kem import dual_prf_combine

        ss_c = b"c" * 32
        ss_q = b"q" * 32
        out1 = dual_prf_combine(ss_c, ss_q, b"info-1")
        out2 = dual_prf_combine(ss_c, ss_q, b"info-1")
        assert out1 == out2

    def test_dual_prf_label_separation(self):
        """不同 info 标签必须产生不同输出（域分离）"""
        from sip_protocol.crypto.hybrid_kem import dual_prf_combine

        ss_c, ss_q = b"c" * 32, b"q" * 32
        assert dual_prf_combine(ss_c, ss_q, b"step-1") != dual_prf_combine(ss_c, ss_q, b"step-2")

    def test_dual_prf_input_separation(self):
        from sip_protocol.crypto.hybrid_kem import dual_prf_combine

        assert dual_prf_combine(b"a" * 32, b"q" * 32, b"i") != dual_prf_combine(
            b"b" * 32, b"q" * 32, b"i"
        )
        assert dual_prf_combine(b"a" * 32, b"q" * 32, b"i") != dual_prf_combine(
            b"a" * 32, b"r" * 32, b"i"
        )

    def test_hybrid_step_secret_binds_both(self):
        """混合共享秘密同时依赖经典与 PQ 份（任一改变输出必变）"""
        from sip_protocol.crypto.hybrid_kem import hybrid_shared_secret

        ss_c, ss_q = b"c" * 32, b"q" * 32
        base = hybrid_shared_secret(ss_c, ss_q, step=1)
        assert base != hybrid_shared_secret(b"x" * 32, ss_q, step=1)
        assert base != hybrid_shared_secret(ss_c, b"y" * 32, step=1)
        assert base != hybrid_shared_secret(ss_c, ss_q, step=2)


# ---------------- L3: 三重混合 DH 握手 ----------------


class TestTripleHybridHandshake:
    def test_both_sides_derive_same_keys(self):
        hello, initiator_state = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        auth, responder_state, responder_keys = respond_handshake(hello, PSK, suite=SUITE_EN_PQ)
        initiator_keys, session = complete_handshake(auth, initiator_state)
        assert initiator_keys["encryption_key"] == responder_keys["encryption_key"]
        assert initiator_keys["auth_key"] == responder_keys["auth_key"]
        assert initiator_keys["replay_key"] == responder_keys["replay_key"]
        assert session["suite"] == SUITE_EN_PQ

    def test_hello_carries_kem_pubkeys(self):
        """EN-PQ Hello 必须声明 suite 并携带三步 ML-KEM 公钥材料"""
        hello, _ = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        assert hello["suite"] == SUITE_EN_PQ
        kem = hello["kem_pubkeys"]
        # 三步独立公钥（论文 §4.2 每步独立密钥对）
        assert isinstance(kem, list) and len(kem) == 3
        for pk_hex in kem:
            assert len(bytes.fromhex(pk_hex)) == 1184
        # 三把公钥互不相同
        assert len(set(kem)) == 3

    def test_auth_carries_kem_ciphertexts_and_transcript_mac(self):
        """EN-PQ Auth 携带三步密文 + transcript 绑定字段"""
        hello, initiator_state = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        auth, _, _ = respond_handshake(hello, PSK, suite=SUITE_EN_PQ)
        assert auth["suite"] == SUITE_EN_PQ
        cts = auth["kem_ciphertexts"]
        assert isinstance(cts, list) and len(cts) == 3
        for ct_hex in cts:
            assert len(bytes.fromhex(ct_hex)) == 1088
        # transcript 绑定：三步公钥/密文哈希的 MAC 字段存在
        assert "transcript_mac" in auth

    def test_negotiate_suite_requires_exact_enpq(self):
        assert negotiate_suite("EN-PQ", "EN-PQ") == SUITE_EN_PQ
        with pytest.raises(Exception):
            negotiate_suite("EN-PQ", "EN")
        with pytest.raises(Exception):
            negotiate_suite("EN", "EN-PQ")

    def test_wire_bytes_estimate(self):
        """三步 ML-KEM 材料总量 = 3×(1184+1088) = 6816B（论文 §4.4）"""
        hello, initiator_state = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        auth, _, _ = respond_handshake(hello, PSK, suite=SUITE_EN_PQ)
        kem_pub = sum(len(bytes.fromhex(p)) for p in hello["kem_pubkeys"])
        kem_ct = sum(len(bytes.fromhex(c)) for c in auth["kem_ciphertexts"])
        assert kem_pub == 3552
        assert kem_ct == 3264
        assert kem_pub + kem_ct == 6816


# ---------------- L4: 回归红线（EN/ZH 行为不变） ----------------


class TestLegacySuitesUnchanged:
    def test_en_handshake_no_kem_fields(self):
        """EN 套件 wire 不得出现任何 KEM 字段（向后兼容红线）"""
        hello, initiator_state = initiate_handshake(PSK)
        assert "kem_pubkeys" not in hello
        assert "suite" not in hello
        auth, _, _ = respond_handshake(hello, PSK)
        assert "kem_ciphertexts" not in auth
        initiator_keys, session = complete_handshake(auth, initiator_state)
        assert session["suite"] == SUITE_EN

    def test_en_pq_rejected_by_en_endpoint(self):
        """EN 端点收到 EN-PQ Hello 必须协商失败（不匹配即失败，无降级）"""
        hello, _ = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        with pytest.raises(Exception):
            respond_handshake(hello, PSK, suite=SUITE_EN)

    def test_zh_still_works(self):
        hello, initiator_state = initiate_handshake(PSK, suite=SUITE_ZH)
        auth, _, responder_keys = respond_handshake(hello, PSK, suite=SUITE_ZH)
        initiator_keys, _ = complete_handshake(auth, initiator_state)
        assert initiator_keys["encryption_key"] == responder_keys["encryption_key"]


# ---------------- L5: 性能上界 ----------------


class TestHybridRekeyIntegration:
    """EN-PQ 握手 → rekey → 消息往返全链路（审查发现的 D1 缺陷回归锚点）"""

    def test_enpq_handshake_rekey_message_roundtrip(self):
        from sip_protocol.protocol.message import decrypt_message, encrypt_message
        from sip_protocol.protocol.rekey import RekeyManager

        hello, initiator_state = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        auth, responder_state, responder_keys = respond_handshake(hello, PSK, suite=SUITE_EN_PQ)
        initiator_keys, _ = complete_handshake(auth, initiator_state)

        rm_i = RekeyManager(dict(initiator_keys, suite=SUITE_EN_PQ))
        rm_r = RekeyManager(dict(responder_keys, suite=SUITE_EN_PQ))
        request = rm_i.create_rekey_request("scheduled")
        response = rm_r.process_rekey_request(request)
        new_i = rm_i.process_rekey_response(response)
        new_r = rm_r._temp_new_keys
        # 新密钥 32B（ChaCha20 布局），两侧一致
        assert len(new_i["encryption_key"]) == 32
        assert new_i["encryption_key"] == new_r["encryption_key"]
        assert new_i["auth_key"] == new_r["auth_key"]
        # rekey 后消息可用新密钥往返
        msg = encrypt_message(
            new_i["encryption_key"], "after-rekey", "a", "b", 1, suite=SUITE_EN_PQ
        )
        assert decrypt_message(new_r["encryption_key"], msg) == "after-rekey"


class TestResponderKemInputValidation:
    """responder 侧不可信 Hello 的 kem_pubkeys 结构校验（审查发现的 D3 缺陷锚点）"""

    def _hello(self):
        hello, _ = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        return hello

    def test_missing_kem_pubkeys_clean_rejection(self):
        from sip_protocol.exceptions import SuiteNegotiationError

        hello = {k: v for k, v in self._hello().items() if k != "kem_pubkeys"}
        with pytest.raises(SuiteNegotiationError):
            respond_handshake(hello, PSK, suite=SUITE_EN_PQ)

    def test_missing_kem_ciphertexts_clean_rejection(self):
        """initiator 侧对称校验：篡改 Auth 缺 kem_ciphertexts → 干净拒绝（非裸 KeyError）"""
        from sip_protocol.exceptions import SuiteNegotiationError

        hello, initiator_state = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        auth, _, _ = respond_handshake(hello, PSK, suite=SUITE_EN_PQ)
        tampered = {k: v for k, v in auth.items() if k != "kem_ciphertexts"}
        with pytest.raises(SuiteNegotiationError):
            complete_handshake(tampered, initiator_state)

    def test_short_kem_ciphertexts_clean_rejection(self):
        from sip_protocol.exceptions import SuiteNegotiationError

        hello, initiator_state = initiate_handshake(PSK, suite=SUITE_EN_PQ)
        auth, _, _ = respond_handshake(hello, PSK, suite=SUITE_EN_PQ)
        tampered = dict(auth)
        tampered["kem_ciphertexts"] = auth["kem_ciphertexts"][:1]
        with pytest.raises(SuiteNegotiationError):
            complete_handshake(tampered, initiator_state)

    def test_short_kem_pubkeys_clean_rejection(self):
        from sip_protocol.exceptions import SuiteNegotiationError

        hello = dict(self._hello())
        hello["kem_pubkeys"] = hello["kem_pubkeys"][:1]
        with pytest.raises(SuiteNegotiationError):
            respond_handshake(hello, PSK, suite=SUITE_EN_PQ)

    def test_non_hex_kem_pubkeys_clean_rejection(self):
        from sip_protocol.exceptions import SuiteNegotiationError

        hello = dict(self._hello())
        hello["kem_pubkeys"] = ["zz", "yy", "xx"]
        with pytest.raises(SuiteNegotiationError):
            respond_handshake(hello, PSK, suite=SUITE_EN_PQ)

    def test_duplicate_kem_pubkeys_rejected(self):
        """SPEC §4.8 MUST：三把公钥互异，重复即拒（防单密钥跨步复用）"""
        from sip_protocol.exceptions import SuiteNegotiationError

        hello = dict(self._hello())
        hello["kem_pubkeys"] = [hello["kem_pubkeys"][0]] * 3
        with pytest.raises(SuiteNegotiationError):
            respond_handshake(hello, PSK, suite=SUITE_EN_PQ)

    def test_cli_accepts_enpq_suite(self):
        """--suite EN-PQ CLI 入口可用（审查发现的 D2 缺陷锚点）"""
        import subprocess
        import sys

        r = subprocess.run(
            [
                sys.executable,
                "-m",
                "sip_protocol",
                "--psk",
                "x",
                "--agent-id",
                "a",
                "--suite",
                "EN-PQ",
                "--help",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r.returncode == 0, f"CLI 拒绝 EN-PQ: {r.stderr}"


class TestHybridPerformance:
    def test_triple_hybrid_handshake_under_budget(self):
        """三步混合握手计算量预算：本机实测 EN 基线 ~84ms（Argon2 主导），
        EN-PQ 中位 ~70ms——PQ 增量 < 2ms（ML-KEM 6×~100μs）。
        预算 = EN 基线 + 10ms PQ 裕度，断言的是 PQ 增量而非绝对值。"""
        en = _median_handshake_ms(SUITE_EN)
        enpq = _median_handshake_ms(SUITE_EN_PQ)
        assert enpq < en + 10, (
            f"EN-PQ 相对 EN 增量 {enpq - en:.1f}ms 超出 10ms 预算"
            f"（EN={en:.1f}ms, EN-PQ={enpq:.1f}ms）"
        )


def _median_handshake_ms(suite: str, runs: int = 5) -> float:
    import statistics

    def run_once():
        t0 = time.perf_counter()
        hello, state = initiate_handshake(PSK, suite=suite)
        auth, _, _ = respond_handshake(hello, PSK, suite=suite)
        complete_handshake(auth, state)
        return (time.perf_counter() - t0) * 1000

    return statistics.median([run_once() for _ in range(runs)])
