"""Optional SSH handshake verification using Paramiko (no authentication)."""
from __future__ import annotations

import base64
import hashlib
import socket
from typing import Any


class HandshakeError(Exception):
    """Raised when the optional SSH handshake cannot be completed."""


def verify_handshake(host: str, port: int = 22, timeout: float = 8.0) -> dict[str, Any]:
    """Complete an unauthenticated SSH transport handshake and collect metadata.

    This does not authenticate the server against known_hosts and does not send
    user credentials. The returned host-key fingerprint is an observation, not
    proof that the key belongs to the intended host.
    """
    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError as exc:
        raise HandshakeError(
            "Handshake verification requires the optional dependency Paramiko. "
            "Install it with: pip install 'ssh-security-auditor[handshake]'"
        ) from exc

    sock: socket.socket | None = None
    transport = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        transport = paramiko.Transport(sock)
        transport.banner_timeout = timeout
        transport.auth_timeout = timeout

        # Prefer hybrid PQC KEX only if this Paramiko build actually supports it.
        # This makes the optional handshake a meaningful PQC negotiation test
        # without advertising algorithms the client cannot implement.
        security_options = transport.get_security_options()
        supported_kex = tuple(security_options.kex)
        pqc_names = (
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "sntrup761x25519-sha512",
        )
        pqc_supported = tuple(name for name in pqc_names if name in supported_kex)
        if pqc_supported:
            security_options.kex = pqc_supported + tuple(
                name for name in supported_kex if name not in pqc_supported
            )
        transport.start_client(timeout=timeout)

        remote_key = transport.get_remote_server_key()
        key_blob = remote_key.asbytes()
        fingerprint = base64.b64encode(hashlib.sha256(key_blob).digest()).decode("ascii").rstrip("=")
        engine = getattr(transport, "kex_engine", None)
        kex_name = getattr(engine, "name", None) if engine is not None else None

        return {
            "completed": bool(transport.is_active() and transport.initial_kex_done),
            "authenticated": False,
            "server_identity_validated": False,
            "host_key": {
                "algorithm": remote_key.get_name(),
                "bits": remote_key.get_bits(),
                "fingerprint_sha256": f"SHA256:{fingerprint}",
                "fingerprint_format": "OpenSSH SHA256",
                "validation": "NOT_VALIDATED_AGAINST_KNOWN_HOSTS",
            },
            "client_pqc_kex_supported": list(pqc_supported),
            "negotiated": {
                "kex": kex_name,
                "host_key_algorithm": getattr(transport, "host_key_type", None),
                "cipher_client_to_server": getattr(transport, "local_cipher", None),
                "cipher_server_to_client": getattr(transport, "remote_cipher", None),
                "mac_client_to_server": getattr(transport, "local_mac", None),
                "mac_server_to_client": getattr(transport, "remote_mac", None),
                "compression_client_to_server": getattr(transport, "local_compression", None),
                "compression_server_to_client": getattr(transport, "remote_compression", None),
            },
            "implementation": f"Paramiko {getattr(paramiko, '__version__', 'unknown')}",
            "note": (
                "Unauthenticated SSH transport handshake completed. Hybrid PQC KEX is placed "
                "first in client preferences only when supported by this Paramiko build. Host key was collected "
                "but not trusted/validated against a known_hosts database. Negotiated KEX is "
                "reported only when exposed by the installed Paramiko version."
            ),
        }
    except Exception as exc:
        # Return a controlled diagnostic; callers must not interpret failure as
        # evidence that the remote server is vulnerable or unavailable.
        raise HandshakeError(f"SSH handshake verification failed: {type(exc).__name__}: {exc}") from exc
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass
