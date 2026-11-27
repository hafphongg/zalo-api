import base64
import os
import struct
from Crypto.Cipher import AES
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from core.constants import (
    CMD_AUTH_HANDSHAKE,
    PROV21_DEFAULT_SERVER_PUBKEY_B64,
    ZALO_APP_VER_INT,
)
from protocol.tcp_frame import (
    ZaloTcpFrame,
    build_message_bin_req_23,
    parse_zalo_tcp_frame,
)


class ProV21Codec:
    def __init__(
        self,
        keyset_id: str = "",
        keyset_value_b64: str = "",
        server_pubkey_b64: str = PROV21_DEFAULT_SERVER_PUBKEY_B64,
    ) -> None:
        self.keyset_id_bytes = (
            keyset_id.encode("utf-8") if keyset_id else os.urandom(16)
        )
        self.key1 = (
            base64.b64decode(keyset_value_b64)
            if keyset_value_b64
            else os.urandom(32)
        )
        srv_b64 = server_pubkey_b64 or PROV21_DEFAULT_SERVER_PUBKEY_B64
        self.server_pub = base64.b64decode(srv_b64)
        if len(self.server_pub) != 32:
            self.server_pub = base64.b64decode(PROV21_DEFAULT_SERVER_PUBKEY_B64)

        self._client_priv = X25519PrivateKey.generate()
        self.client_pub = self._client_priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.shared_key = self._client_priv.exchange(
            X25519PublicKey.from_public_bytes(self.server_pub)
        )

    def build_cmd1_subcmd5_auth_packet(
        self,
        seq_id: int,
        uid: int,
        session_key_str: str,
        imei_str: str,
        platform_tag: str = "ip_26.01.02",
        client_version: int = ZALO_APP_VER_INT,
    ) -> bytes:
        sk_b = session_key_str.encode("utf-8")
        clean_imei = imei_str.lstrip("_") or "24E3554B-692E-4F08-9E1D-E2AB55FFDC22"
        im_b = clean_imei.encode("utf-8")
        plat_b = platform_tag.encode("utf-8")
        inner = (
            struct.pack("<BIHI", 2, 0, 1, client_version)
            + b"\x00"
            + struct.pack("<H", len(plat_b))
            + plat_b
            + struct.pack("<H", len(im_b))
            + im_b
            + (b"\x00" * 6)
            + struct.pack("<H", len(sk_b))
            + sk_b
        )
        raw23 = build_message_bin_req_23(
            cmd=CMD_AUTH_HANDSHAKE,
            subcmd=5,
            seq_id=seq_id,
            uid=uid,
            payload=inner,
            need_ack=1,
            msg_type=1,
            encrypt_type=2,
        )
        return self.wrap_ver8_handshake(raw23)

    def wrap_ver8_handshake(self, raw_frame: bytes) -> bytes:
        iv1 = os.urandom(12)
        ct1, tag1 = AES.new(self.key1, AES.MODE_GCM, nonce=iv1).encrypt_and_digest(
            raw_frame[5:]
        )
        layer1 = (
            ct1
            + tag1
            + iv1
            + self.keyset_id_bytes
            + bytes([len(self.keyset_id_bytes) & 0xFF])
        )
        iv2 = os.urandom(12)
        ct2, tag2 = AES.new(
            self.shared_key,
            AES.MODE_GCM,
            nonce=iv2,
        ).encrypt_and_digest(layer1)
        body2 = bytes([8]) + ct2 + tag2 + iv2 + self.client_pub + self.server_pub
        return struct.pack("<I", 4 + len(body2)) + body2

    def wrap_ver4_frame(self, raw_frame: bytes) -> bytes:
        iv = os.urandom(12)
        ct, tag = AES.new(self.key1, AES.MODE_GCM, nonce=iv).encrypt_and_digest(
            raw_frame[5:]
        )
        return struct.pack("<IB", 5 + len(ct) + 28, 4) + ct + tag + iv

    def unwrap_incoming_packet(
        self,
        hdr5: bytes,
        rem_body: bytes,
        session_key: bytes = b"",
    ) -> ZaloTcpFrame:
        if len(hdr5) != 5:
            raise ValueError("hdr5 must be 5 bytes")
        _, ver_in = struct.unpack("<IB", hdr5)
        if 3 <= ver_in < 7 and len(rem_body) >= 28:
            dec_key = self.shared_key if ver_in >= 5 else self.key1
            nonce = rem_body[-12:]
            tag = rem_body[-28:-12]
            ct = rem_body[:-28]
            pt = AES.new(dec_key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(
                ct,
                tag,
            )
            orig_enc_type = ver_in - (4 if ver_in >= 5 else 2)
            raw_dec = struct.pack("<IB", 5 + len(pt), orig_enc_type & 0xFF) + pt
        else:
            raw_dec = hdr5 + rem_body
        return parse_zalo_tcp_frame(raw_dec, session_key=session_key)
