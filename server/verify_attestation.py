#!/usr/bin/env python3
# Usage: python3 verify_attestation.py <DEVICE_IP> [PORT] [NONCE_HEX]
# Requirements: pip install cryptography ecdsa

import hashlib
import json
import os
import socket
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from ecdsa.curves import NIST256p
from ecdsa.keys import VerifyingKey
from ecdsa.util import sigdecode_der

CMD_GET_TOKEN  = 0x00
CMD_GET_STATUS = 0x01


def fetch_token(host, port, nonce):
    with socket.socket() as s:
        s.settimeout(10)
        s.connect((host, port))
        s.sendall(bytes([CMD_GET_TOKEN]) + struct.pack(">I", nonce))
        hdr = b""
        while len(hdr) < 4:
            hdr += s.recv(4 - len(hdr))
        n = struct.unpack(">I", hdr)[0]
        buf = b""
        while len(buf) < n:
            buf += s.recv(n - len(buf))
    return json.loads(buf.rstrip(b"\x00"))


def fetch_status(host, port):
    with socket.socket() as s:
        s.settimeout(10)
        s.connect((host, port))
        s.sendall(bytes([CMD_GET_STATUS]))
        status = s.recv(1)
        if not status:
            raise RuntimeError("No status received")
        led_state = status[0]
        # Send ack back to device
        s.sendall(bytes([0xAC]))
    return led_state


def verify_token(tk):
    hdr_b = json.dumps(tk["header"],     separators=(",", ":")).encode("latin-1")
    eat_b = json.dumps(tk["eat"],        separators=(",", ":")).encode("latin-1")
    pub_b = json.dumps(tk["public_key"], separators=(",", ":")).encode("latin-1")
    digest = hashlib.sha256(hdr_b + eat_b + pub_b).digest()

    r = int.from_bytes(bytes.fromhex(tk["sign"]["r"]), "big")
    s = int.from_bytes(bytes.fromhex(tk["sign"]["s"]), "big")
    vk = VerifyingKey.from_string(
        bytes.fromhex(tk["public_key"]["compressed"]), NIST256p, hashfunc=hashlib.sha256
    )
    return vk.verify_digest(encode_dss_signature(r, s), digest, sigdecode=sigdecode_der)


def main():
    if len(sys.argv) < 2:
        print("Usage: verify_attestation.py <DEVICE_IP> [PORT] [NONCE_HEX]")
        sys.exit(1)

    host  = sys.argv[1]
    port  = int(sys.argv[2]) if len(sys.argv) > 2 else 3333
    nonce = int(sys.argv[3], 16) if len(sys.argv) > 3 else int.from_bytes(os.urandom(4), "big")

    print(f"[*] Connecting to {host}:{port}")

    # Step 1: Get and verify attestation token
    tk = fetch_token(host, port, nonce)
    print(json.dumps(tk, indent=2))

    if nonce is not None:
        received_nonce = tk["eat"]["nonce"] & 0xFFFFFFFF
        if received_nonce != nonce:
            print(f"[-] Nonce mismatch: sent 0x{nonce:08X}, got 0x{received_nonce:08X}")
            sys.exit(1)
        print(f"[+] Nonce match: 0x{nonce:08X}")

    print("\n[*] Verifying attestation signature...")
    if not verify_token(tk):
        print("[-] Signature INVALID")
        sys.exit(1)
    print("[+] Signature VALID — device is authentic")

    # Step 2: Request LED status and send acknowledgement
    print("\n[*] Requesting LED status...")
    led_state = fetch_status(host, port)
    print(f"[+] LED is {'ON' if led_state else 'OFF'} — ack sent to device")


if __name__ == "__main__":
    main()
