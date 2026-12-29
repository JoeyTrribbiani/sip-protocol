"""SPEC v1.3 的显式 EN-PQ-1024 互操作和接口契约。所有材料均在测试进程中临时生成。"""

import json
import secrets
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)

from sip_protocol.crypto.mlkem import (
    decapsulate,
    encapsulate,
    generate_kem_keypair,
    parse_kem_public_key,
    serialize_kem_public_key,
)
from sip_protocol.crypto.suite import SUITE_EN, SUITE_EN_PQ, SUITE_EN_PQ_1024, SUITE_ZH
from sip_protocol.exceptions import SuiteNegotiationError
from sip_protocol.managers.session import SessionState
from sip_protocol.protocol.handshake import (
    complete_handshake,
    initiate_handshake,
    respond_handshake,
)
from sip_protocol.transport import sip_mcp_server
from sip_protocol.transport.encrypted_channel import EncryptedChannel
from sip_protocol.transport.message import AgentMessage


class TestMlKem1024:
    def test_explicit_parameter_set_and_legacy_default(self):
        private, public = generate_kem_keypair()
        assert isinstance(private, MLKEM768PrivateKey)
        assert len(serialize_kem_public_key(public)) == 1184
        assert len(encapsulate(public)[0]) == 1088
        with pytest.raises(ValueError):
            generate_kem_keypair(SUITE_EN)

    def test_library_encapsulates(self):
        private, public = generate_kem_keypair(SUITE_EN_PQ_1024)
        assert isinstance(private, MLKEM1024PrivateKey)
        raw = serialize_kem_public_key(public)
        assert len(raw) == 1568
        peer = MLKEM1024PublicKey.from_public_bytes(raw)
        expected, ciphertext = peer.encapsulate()
        assert (len(ciphertext), len(expected)) == (1568, 32)
        assert secrets.compare_digest(expected, decapsulate(private, ciphertext))

    def test_library_decapsulates(self):
        private = MLKEM1024PrivateKey.generate()
        raw = private.public_key().public_bytes_raw()
        with pytest.raises(ValueError):
            parse_kem_public_key(raw)
        ciphertext, expected = encapsulate(parse_kem_public_key(raw, SUITE_EN_PQ_1024))
        assert secrets.compare_digest(expected, private.decapsulate(ciphertext))


class TestHybrid1024Handshake:
    @pytest.mark.parametrize(
        "suite,pub_bytes,ct_bytes",
        [(SUITE_EN_PQ, 1184, 1088), (SUITE_EN_PQ_1024, 1568, 1568)],
    )
    def test_wire_layout_and_session(self, suite, pub_bytes, ct_bytes):
        psk = secrets.token_bytes(32)
        hello, state = initiate_handshake(psk, suite=suite)
        auth, remote, responder = respond_handshake(hello, psk, suite=suite)
        initiator, session = complete_handshake(auth, state)
        assert hello["suite"] == auth["suite"] == remote["suite"] == session["suite"] == suite
        assert len(set(hello["kem_pubkeys"])) == 3
        assert [len(p) for p in hello["kem_pubkeys"]] == [2 * pub_bytes] * 3
        assert [len(c) for c in auth["kem_ciphertexts"]] == [2 * ct_bytes] * 3
        assert len(auth["transcript_mac"]) == 64
        for field in ("encryption_key", "auth_key", "replay_key"):
            assert len(initiator[field]) == 32
            assert secrets.compare_digest(initiator[field], responder[field])

    @pytest.mark.parametrize("other", [SUITE_EN, SUITE_ZH, SUITE_EN_PQ])
    def test_hello_requires_same_suite(self, other):
        psk = secrets.token_bytes(32)
        for source, destination in ((other, SUITE_EN_PQ_1024), (SUITE_EN_PQ_1024, other)):
            hello, _ = initiate_handshake(psk, suite=source)
            with pytest.raises(SuiteNegotiationError) as rejected:
                respond_handshake(hello, psk, suite=destination)
            assert rejected.value.code == "SIP-PROTO-005"

    def test_suite_name_mandatory_in_both_directions(self):
        psk = secrets.token_bytes(32)
        hello, state = initiate_handshake(psk, suite=SUITE_EN_PQ_1024)
        auth, _, _ = respond_handshake(hello, psk, suite=SUITE_EN_PQ_1024)
        del hello["suite"]
        with pytest.raises(SuiteNegotiationError):
            respond_handshake(hello, psk, suite=SUITE_EN_PQ_1024)
        with pytest.raises(SuiteNegotiationError):
            respond_handshake(hello, psk)
        with pytest.raises(SuiteNegotiationError):
            complete_handshake(dict(auth, suite=SUITE_EN_PQ), state)
        del auth["suite"]
        with pytest.raises(SuiteNegotiationError):
            complete_handshake(auth, state)

    def test_parameter_lengths_are_not_interchangeable(self):
        psk = secrets.token_bytes(32)
        hello, state = initiate_handshake(psk, suite=SUITE_EN_PQ_1024)
        auth, _, _ = respond_handshake(hello, psk, suite=SUITE_EN_PQ_1024)
        hello["kem_pubkeys"][2] = hello["kem_pubkeys"][2][: 1184 * 2]
        auth["kem_ciphertexts"][2] = auth["kem_ciphertexts"][2][: 1088 * 2]
        with pytest.raises(SuiteNegotiationError):
            respond_handshake(hello, psk, suite=SUITE_EN_PQ_1024)
        with pytest.raises(SuiteNegotiationError):
            complete_handshake(auth, state)


def _call(server, name, **kwargs):
    result = server.handle_tools_call({"name": name, "arguments": kwargs})
    assert set(result) == {"content"}
    text = json.loads(result["content"][0]["text"])
    assert text["success"] is True
    return text


class TestHybrid1024Integration:
    def test_channel_roundtrip_and_rekey(self):
        psk = secrets.token_bytes(32)
        a = EncryptedChannel("a", psk, suite=SUITE_EN_PQ_1024)
        b = EncryptedChannel("b", psk, suite=SUITE_EN_PQ_1024)
        auth = b.respond_to_handshake(AgentMessage.from_json(a.initiate().to_json()))
        a.complete_handshake(AgentMessage.from_json(auth.to_json()))
        assert SessionState.deserialize(a._session_state.serialize()).suite == SUITE_EN_PQ_1024
        message = a.send("before", "b")
        assert message.payload["suite"] == SUITE_EN_PQ_1024
        other = AgentMessage.from_json(message.to_json())
        other.payload["suite"] = SUITE_EN_PQ
        with pytest.raises(SuiteNegotiationError):
            b.receive(other)
        assert b.receive(AgentMessage.from_json(message.to_json())) == "before"
        response = b.handle_rekey_request(a._initiate_rekey())
        a.process_rekey_response(response)
        assert a.receive(AgentMessage.from_json(b.send("after", "a").to_json())) == "after"

    def test_mcp_frozen_tools(self):
        psk = secrets.token_bytes(32)
        a = sip_mcp_server.SipMcpServer(psk, "a", suite=SUITE_EN_PQ_1024)
        b = sip_mcp_server.SipMcpServer(psk, "b", suite=SUITE_EN_PQ_1024)
        hello = _call(a, "sip_handshake", role="initiator")
        assert set(hello) == {"success", "role", "state", "hello_message", "instruction"}
        reply = _call(b, "sip_handshake", role="responder", message=hello["hello_message"])
        assert set(reply) == {
            "success",
            "role",
            "state",
            "auth_message",
            "remote_agent_id",
            "instruction",
        }
        done = _call(a, "sip_handshake", role="complete", message=reply["auth_message"])
        assert set(done) == {"success", "role", "state", "remote_agent_id", "message"}
        encrypted = _call(a, "sip_encrypt", plaintext="sip", recipient_id="b")
        assert set(encrypted) == {"success", "message_id", "encrypted_message", "message_type"}
        plain = _call(b, "sip_decrypt", encrypted_message=encrypted["encrypted_message"])
        assert set(plain) == {"success", "plaintext", "sender_id"}
        assert plain["plaintext"] == "sip"
        request = _call(a, "sip_rekey", role="initiator")
        assert set(request) == {"success", "role", "rekey_request", "instruction"}
        response = _call(b, "sip_rekey", role="responder", message=request["rekey_request"])
        assert set(response) == {"success", "role", "rekey_response", "message"}

    @pytest.mark.parametrize(
        "extra,expected", [([], SUITE_EN), (["--suite", "EN-PQ-1024"], SUITE_EN_PQ_1024)]
    )
    def test_cli_selects_explicit_suite(self, monkeypatch, extra, expected):
        selected = []
        monkeypatch.setattr(sys, "argv", ["sip_protocol", "--psk", "fixture", *extra])
        monkeypatch.setattr(
            sip_mcp_server, "run_stdio_server", lambda **kw: selected.append(kw["suite"])
        )
        sip_mcp_server.main()
        assert selected == [expected]
