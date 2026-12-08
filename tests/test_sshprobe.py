import struct
import pytest
from sshsa.sshprobe import _parse_kexinit, SSH_MSG_KEXINIT, SSHProbeError


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def test_parse_kexinit_lists():
    payload = bytearray([SSH_MSG_KEXINIT]) + bytearray(16)
    values = [b"curve25519-sha256", b"ssh-ed25519", b"aes256-gcm@openssh.com", b"aes256-gcm@openssh.com", b"hmac-sha2-512", b"hmac-sha2-512", b"none", b"none", b"", b""]
    for value in values:
        payload.extend(_ssh_string(value))
    payload.extend(b"\x00" + struct.pack(">I", 0))
    parsed = _parse_kexinit(bytes(payload))
    assert parsed["kex_algorithms"] == ["curve25519-sha256"]
    assert parsed["server_host_key_algorithms"] == ["ssh-ed25519"]


def test_reject_wrong_message():
    with pytest.raises(SSHProbeError):
        _parse_kexinit(b"\x02" + bytes(40))


def test_parse_rejects_invalid_trailing_fields():
    payload = bytearray([SSH_MSG_KEXINIT]) + bytearray(16)
    values = [b"curve25519-sha256", b"ssh-ed25519", b"aes256-gcm@openssh.com", b"aes256-gcm@openssh.com", b"hmac-sha2-512", b"hmac-sha2-512", b"none", b"none", b"", b""]
    for value in values:
        payload.extend(_ssh_string(value))
    payload.extend(b"\x02" + struct.pack(">I", 0))
    with pytest.raises(SSHProbeError):
        _parse_kexinit(bytes(payload))


def test_prediction_uses_client_preference_order():
    from sshsa.sshprobe import predict_negotiation
    result = predict_negotiation({
        "kex_algorithms": ["curve25519-sha256", "mlkem768x25519-sha256"],
        "server_host_key_algorithms": ["rsa-sha2-512", "ssh-ed25519"],
    })
    assert result["verified"] is False
    assert result["selections"]["kex_algorithms"] == "mlkem768x25519-sha256"
    assert result["selections"]["server_host_key_algorithms"] == "ssh-ed25519"


def test_probe_ssh_loopback_kexinit_exchange():
    import socket
    import threading
    from sshsa.sshprobe import probe_ssh, _packet, _string, _read_line, _read_packet

    server_payload = bytearray([SSH_MSG_KEXINIT]) + bytearray(16)
    values = [
        b"mlkem768x25519-sha256,curve25519-sha256",
        b"ssh-ed25519,rsa-sha2-512",
        b"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        b"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        b"hmac-sha2-512-etm@openssh.com",
        b"hmac-sha2-512-etm@openssh.com",
        b"none", b"none", b"", b"",
    ]
    for value in values:
        server_payload.extend(_string(value))
    server_payload.extend(b"\x00" + struct.pack(">I", 0))

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    errors = []

    def serve():
        try:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(2)
                conn.sendall(b"SSH-2.0-TestSSH_1.0\r\n")
                _read_line(conn)  # auditor identification
                _read_packet(conn)  # auditor KEXINIT
                conn.sendall(_packet(bytes(server_payload)))
        except Exception as exc:  # surfaced in the test thread
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = probe_ssh("127.0.0.1", port, timeout=2)
    thread.join(timeout=3)
    assert not errors
    assert result["banner"] == "SSH-2.0-TestSSH_1.0"
    assert result["algorithms"]["kex_algorithms"][0] == "mlkem768x25519-sha256"
    assert result["negotiation_prediction"]["verified"] is False
    assert result["negotiation_prediction"]["selections"]["kex_algorithms"] == "mlkem768x25519-sha256"
