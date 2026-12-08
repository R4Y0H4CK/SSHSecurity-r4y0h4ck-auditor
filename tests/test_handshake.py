import sys
import pytest
from sshsa.handshake import HandshakeError, verify_handshake


def test_handshake_requires_optional_paramiko(monkeypatch):
    monkeypatch.setitem(sys.modules, "paramiko", None)
    with pytest.raises(HandshakeError, match="optional dependency Paramiko"):
        verify_handshake("127.0.0.1", 22, 0.5)


def test_handshake_prefers_supported_hybrid_pqc(monkeypatch):
    import types
    import sshsa.handshake as handshake_module

    class FakeKey:
        def asbytes(self):
            return b"fake-ssh-host-key-blob"
        def get_name(self):
            return "ssh-ed25519"
        def get_bits(self):
            return 256

    class FakeOptions:
        def __init__(self):
            self.kex = ("curve25519-sha256", "mlkem768x25519-sha256")

    class FakeSocket:
        def settimeout(self, timeout):
            self.timeout = timeout

    class FakeTransport:
        def __init__(self, sock):
            self.options = FakeOptions()
            self.initial_kex_done = False
            self.kex_engine = types.SimpleNamespace(name="mlkem768x25519-sha256")
            self.local_cipher = "chacha20-poly1305@openssh.com"
            self.remote_cipher = "chacha20-poly1305@openssh.com"
            self.local_mac = "hmac-sha2-512-etm@openssh.com"
            self.remote_mac = "hmac-sha2-512-etm@openssh.com"
            self.local_compression = "none"
            self.remote_compression = "none"
            self.host_key_type = "ssh-ed25519"
        def get_security_options(self):
            return self.options
        def start_client(self, timeout):
            assert self.options.kex[0] == "mlkem768x25519-sha256"
            self.initial_kex_done = True
        def get_remote_server_key(self):
            return FakeKey()
        def is_active(self):
            return True
        def close(self):
            pass

    fake_paramiko = types.SimpleNamespace(Transport=FakeTransport, __version__="test")
    monkeypatch.setitem(sys.modules, "paramiko", fake_paramiko)
    monkeypatch.setattr(handshake_module.socket, "create_connection", lambda *a, **k: FakeSocket())
    result = verify_handshake("127.0.0.1", 22, 1)
    assert result["completed"] is True
    assert result["client_pqc_kex_supported"] == ["mlkem768x25519-sha256"]
    assert result["negotiated"]["kex"] == "mlkem768x25519-sha256"
    assert result["host_key"]["fingerprint_sha256"].startswith("SHA256:")
    assert result["server_identity_validated"] is False
