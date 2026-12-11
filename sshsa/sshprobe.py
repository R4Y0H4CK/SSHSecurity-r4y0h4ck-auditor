"""Minimal, unauthenticated SSH identification and KEXINIT probe.

Only cleartext protocol identification and the initial SSH_MSG_KEXINIT exchange
are performed. No credentials are sent and no key exchange is completed.
"""
from __future__ import annotations
import os
import socket
import struct
import time
from typing import Any

from . import __version__

SSH_MSG_KEXINIT = 20
MAX_PACKET = 1024 * 1024
CLIENT_ALGORITHMS = {
    "kex_algorithms": [
        "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com",
        "sntrup761x25519-sha512", "curve25519-sha256",
        "diffie-hellman-group14-sha256", "ext-info-c",
        "kex-strict-c-v00@openssh.com",
    ],
    "server_host_key_algorithms": [
        "ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256",
        "ecdsa-sha2-nistp256",
    ],
    "encryption_algorithms_client_to_server": [
        "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com", "aes256-ctr",
    ],
    "encryption_algorithms_server_to_client": [
        "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com", "aes256-ctr",
    ],
    "mac_algorithms_client_to_server": [
        "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
        "umac-128-etm@openssh.com", "hmac-sha2-512",
    ],
    "mac_algorithms_server_to_client": [
        "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
        "umac-128-etm@openssh.com", "hmac-sha2-512",
    ],
    "compression_algorithms_client_to_server": ["none"],
    "compression_algorithms_server_to_client": ["none"],
    "languages_client_to_server": [],
    "languages_server_to_client": [],
}

class SSHProbeError(Exception):
    pass


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise SSHProbeError("Connection closed while reading SSH data")
        chunks.extend(part)
    return bytes(chunks)


def _read_line(sock: socket.socket, limit: int = 255) -> str:
    data = bytearray()
    while len(data) < limit:
        ch = sock.recv(1)
        if not ch:
            raise SSHProbeError("Connection closed before SSH identification")
        if ch == b"\n":
            break
        if ch != b"\r":
            data.extend(ch)
    else:
        raise SSHProbeError("SSH identification line exceeds 255 bytes")
    try:
        return data.decode("ascii", "strict")
    except UnicodeDecodeError as exc:
        raise SSHProbeError("Non-ASCII SSH identification string") from exc


def _packet(payload: bytes) -> bytes:
    # RFC 4253: packet length includes padding length, payload and padding.
    block = 8
    padding_len = block - ((5 + len(payload)) % block)
    if padding_len < 4:
        padding_len += block
    padding = os.urandom(padding_len)
    packet_len = 1 + len(payload) + padding_len
    return struct.pack(">I", packet_len) + bytes([padding_len]) + payload + padding


def _read_packet(sock: socket.socket) -> bytes:
    header = _recv_exact(sock, 4)
    packet_len = struct.unpack(">I", header)[0]
    if packet_len < 6 or packet_len > MAX_PACKET:
        raise SSHProbeError(f"Invalid SSH packet length: {packet_len}")
    body = _recv_exact(sock, packet_len)
    padding_len = body[0]
    if padding_len < 4 or padding_len + 1 > packet_len:
        raise SSHProbeError("Invalid SSH packet padding length")
    return body[1:packet_len - padding_len]


def _string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _client_kexinit() -> bytes:
    """Build a bounded client KEXINIT offer; no credentials are involved."""
    payload = bytearray([SSH_MSG_KEXINIT])
    payload.extend(os.urandom(16))
    for name in (
        "kex_algorithms", "server_host_key_algorithms",
        "encryption_algorithms_client_to_server", "encryption_algorithms_server_to_client",
        "mac_algorithms_client_to_server", "mac_algorithms_server_to_client",
        "compression_algorithms_client_to_server", "compression_algorithms_server_to_client",
        "languages_client_to_server", "languages_server_to_client",
    ):
        value = ",".join(CLIENT_ALGORITHMS[name]).encode("ascii")
        payload.extend(_string(value))
    payload.extend(b"\x00")  # first_kex_packet_follows
    payload.extend(struct.pack(">I", 0))  # reserved
    return _packet(bytes(payload))


def predict_negotiation(server_algorithms: dict[str, list[str]]) -> dict[str, Any]:
    """Predict RFC 4253 selections from our offer; this is NOT handshake proof."""
    selected: dict[str, str | None] = {}
    for field, client_order in CLIENT_ALGORITHMS.items():
        if field.startswith("languages_"):
            continue
        server_set = set(server_algorithms.get(field, []))
        selected[field] = next((name for name in client_order if name in server_set), None)
    return {
        "method": "RFC 4253 client-preference intersection",
        "verified": False,
        "selections": selected,
        "note": "Predicted from advertised lists and this tool's offer only; the key exchange was not completed.",
    }


def _parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        msg = payload[0] if payload else None
        raise SSHProbeError(f"Expected SSH_MSG_KEXINIT, received message {msg}")
    offset = 1 + 16
    names = [
        "kex_algorithms", "server_host_key_algorithms",
        "encryption_algorithms_client_to_server", "encryption_algorithms_server_to_client",
        "mac_algorithms_client_to_server", "mac_algorithms_server_to_client",
        "compression_algorithms_client_to_server", "compression_algorithms_server_to_client",
        "languages_client_to_server", "languages_server_to_client",
    ]
    result: dict[str, list[str]] = {}
    for name in names:
        if offset + 4 > len(payload):
            raise SSHProbeError("Truncated SSH_MSG_KEXINIT name-list length")
        length = struct.unpack(">I", payload[offset:offset + 4])[0]
        offset += 4
        if length > MAX_PACKET or offset + length > len(payload):
            raise SSHProbeError("Invalid or truncated SSH_MSG_KEXINIT name-list")
        raw = payload[offset:offset + length]
        offset += length
        try:
            decoded = raw.decode("ascii", "strict")
        except UnicodeDecodeError as exc:
            raise SSHProbeError(f"Non-ASCII algorithm list: {name}") from exc
        result[name] = [x for x in decoded.split(",") if x]
    # RFC 4253: one boolean first_kex_packet_follows followed by uint32 reserved.
    if offset + 5 != len(payload):
        raise SSHProbeError("Malformed SSH_MSG_KEXINIT trailing fields")
    if payload[offset] not in (0, 1):
        raise SSHProbeError("Invalid first_kex_packet_follows value")
    reserved = struct.unpack(">I", payload[offset + 1:offset + 5])[0]
    if reserved != 0:
        raise SSHProbeError("Non-zero SSH_MSG_KEXINIT reserved field")
    return result


def probe_ssh(host: str, port: int = 22, timeout: float = 5.0) -> dict[str, Any]:
    """Connect and collect the SSH banner plus server's initial KEXINIT lists."""
    started = time.monotonic()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        # Read server identification; tolerate pre-banner lines as RFC 4253 permits.
        banner = None
        pre_banner = []
        for _ in range(11):
            line = _read_line(sock)
            if line.startswith("SSH-"):
                banner = line
                break
            pre_banner.append(line)
        if banner is None:
            raise SSHProbeError("No SSH identification string received")
        if not (banner.startswith("SSH-2.0-") or banner.startswith("SSH-1.99-")):
            return {
                "banner": banner, "pre_banner": pre_banner, "protocol_v1_or_legacy": True,
                "algorithms": {}, "probe_note": "Server did not advertise SSH-2.0 or SSH-1.99",
                "elapsed_seconds": round(time.monotonic() - started, 3),
            }
        client_identification = f"SSH-2.0-SSH-Security-Auditor_{__version__}\r\n"
        sock.sendall(client_identification.encode("ascii"))
        # Server may send KEXINIT immediately, or wait for client's KEXINIT.
        sock.sendall(_client_kexinit())
        payload = _read_packet(sock)
        # Some servers can send IGNORE/DEBUG before KEXINIT. Bound the loop.
        for _ in range(5):
            if payload and payload[0] == SSH_MSG_KEXINIT:
                break
            payload = _read_packet(sock)
        algorithms = _parse_kexinit(payload)
        return {
            "banner": banner, "pre_banner": pre_banner, "protocol_v1_or_legacy": False,
            "algorithms": algorithms,
            "negotiation_prediction": predict_negotiation(algorithms),
            "probe_note": "Initial KEXINIT only; no key exchange, authentication, or command execution",
            "elapsed_seconds": round(time.monotonic() - started, 3),
        }
