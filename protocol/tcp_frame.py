from dataclasses import dataclass
import struct
import time
import zlib

from core.aes_primitives import xor_cipher_type2_tcp


@dataclass
class ZaloTcpFrame:
    total_len: int
    encrypt_type: int
    checksum: int
    need_ack: int
    msg_type: int
    seq_id: int
    uid: int
    src_type: int
    cmd: int
    subcmd: int
    dest_id: int = 0
    dest_type: int = 0
    global_msg_id: int = 0
    error_code: int = 0
    payload: bytes = b""


def compute_checksum_23(
    need_ack: int,
    msg_type: int,
    seq_id: int,
    uid: int,
    src_type: int,
    cmd: int,
    subcmd: int,
) -> int:
    total = (
        (need_ack & 0xFF)
        + (msg_type & 0xFF)
        + (seq_id & 0xFFFFFFFF)
        + (uid & 0xFFFFFFFF)
        + (src_type & 0xFF)
        + (cmd & 0xFFFF)
        + (subcmd & 0xFF)
    )
    return (total ^ 0x6CE7DAA0) & 0xFFFFFFFF


def compute_checksum_36(
    need_ack: int,
    msg_type: int,
    seq_id: int,
    uid: int,
    src_type: int,
    cmd: int,
    subcmd: int,
    dest_id: int,
    dest_type: int,
    global_msg_id: int,
) -> int:
    total = (
        (need_ack & 0xFF)
        + (msg_type & 0xFF)
        + (seq_id & 0xFFFFFFFF)
        + (uid & 0xFFFFFFFF)
        + (src_type & 0xFF)
        + (cmd & 0xFFFF)
        + (subcmd & 0xFF)
        + (dest_id & 0xFFFFFFFF)
        + (dest_type & 0xFF)
        + (global_msg_id & 0xFFFFFFFF)
    )
    return (total ^ 0x6CE7DAA0) & 0xFFFFFFFF


def build_message_bin_req_23(
    cmd: int,
    subcmd: int,
    seq_id: int,
    uid: int,
    payload: bytes,
    need_ack: int = 1,
    msg_type: int = 1,
    encrypt_type: int = 2,
    session_key: bytes = b"",
    src_type: int = 3,
) -> bytes:
    enc_body = (
        xor_cipher_type2_tcp(payload, session_key, len(payload) + 23, uid)
        if encrypt_type == 2
        else payload
    )
    total_len = 23 + len(enc_body)
    chk = compute_checksum_23(need_ack, msg_type, seq_id, uid, src_type, cmd, subcmd)
    hdr = struct.pack(
        "<IBIBBIIBHB",
        total_len,
        encrypt_type & 0xFF,
        chk,
        need_ack & 0xFF,
        msg_type & 0xFF,
        seq_id & 0xFFFFFFFF,
        uid & 0xFFFFFFFF,
        src_type & 0xFF,
        cmd & 0xFFFF,
        subcmd & 0xFF,
    )
    return hdr + enc_body


def build_message_bin_comm_36(
    cmd: int,
    subcmd: int,
    seq_id: int,
    uid: int,
    dest_id: int,
    dest_type: int,
    payload: bytes,
    global_msg_id: int | None = None,
    need_ack: int = 1,
    msg_type: int = 2,
    encrypt_type: int = 2,
    session_key: bytes = b"",
    src_type: int = 3,
) -> bytes:
    msg_id_val = (
        int(global_msg_id)
        if global_msg_id is not None
        else int(time.time() * 1_000_000)
    )
    enc_body = (
        xor_cipher_type2_tcp(payload, session_key, len(payload) + 36, uid)
        if encrypt_type == 2
        else payload
    )
    total_len = 36 + len(enc_body)
    chk = compute_checksum_36(
        need_ack,
        msg_type,
        seq_id,
        uid,
        src_type,
        cmd,
        subcmd,
        dest_id,
        dest_type,
        msg_id_val,
    )
    hdr = struct.pack(
        "<IBIBBIIBHBIBQ",
        total_len,
        encrypt_type & 0xFF,
        chk,
        need_ack & 0xFF,
        msg_type & 0xFF,
        seq_id & 0xFFFFFFFF,
        uid & 0xFFFFFFFF,
        src_type & 0xFF,
        cmd & 0xFFFF,
        subcmd & 0xFF,
        dest_id & 0xFFFFFFFF,
        dest_type & 0xFF,
        msg_id_val & 0xFFFFFFFFFFFFFFFF,
    )
    return hdr + enc_body


def parse_zalo_tcp_frame(raw_frame: bytes, session_key: bytes = b"") -> ZaloTcpFrame:
    if len(raw_frame) < 23:
        raise ValueError(f"Frame shorter than 23 bytes: {len(raw_frame)}")
    (
        total_len,
        enc_type,
        chk,
        need_ack,
        msg_type,
        seq_id,
        uid,
        src_type,
        cmd,
        subcmd,
    ) = struct.unpack("<IBIBBIIBHB", raw_frame[:23])

    dest_id = 0
    dest_type = 0
    global_msg_id = 0
    error_code = 0

    if msg_type == 3 and len(raw_frame) >= 27:
        error_code = struct.unpack("<i", raw_frame[23:27])[0]
        body = raw_frame[27:total_len]
    elif msg_type == 2 and len(raw_frame) >= 36:
        dest_id, dest_type, global_msg_id = struct.unpack("<IBQ", raw_frame[23:36])
        body = raw_frame[36:total_len]
    else:
        body = raw_frame[23:total_len]

    if enc_type == 2 and body:
        body = xor_cipher_type2_tcp(body, session_key, total_len, uid)

    if body:
        try:
            body = zlib.decompress(body, 47)
        except zlib.error:
            pass

    return ZaloTcpFrame(
        total_len=total_len,
        encrypt_type=enc_type,
        checksum=chk,
        need_ack=need_ack,
        msg_type=msg_type,
        seq_id=seq_id,
        uid=uid,
        src_type=src_type,
        cmd=cmd,
        subcmd=subcmd,
        dest_id=dest_id,
        dest_type=dest_type,
        global_msg_id=global_msg_id,
        error_code=error_code,
        payload=body,
    )
