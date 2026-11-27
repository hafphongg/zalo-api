import json
import struct
import time

from core.constants import (
    CMD_DELIVERED_ACK_1V1,
    CMD_DELIVERED_ACK_GROUP,
    CMD_OFFLINE_SYNC,
    CMD_PING,
    CMD_SEND_MSG_1V1,
    CMD_SEND_MSG_1V1_PROPS,
    CMD_SEND_MSG_GROUP,
    CMD_SEND_MSG_GROUP_PROPS,
    PROP_TAG_QUOTE,
)
from messaging.models import ChatType, ZaloMessage, ZaloQuote
from protocol.tcp_frame import (
    build_message_bin_comm_36,
    build_message_bin_req_23,
)


def serialize_quote_data_binary(quote: ZaloQuote) -> bytes:
    msg_b = quote.msg.encode("utf-8")
    attach_b = quote.attach.encode("utf-8")
    return (
        struct.pack(
            "<IQQQHH",
            quote.owner_id & 0xFFFFFFFF,
            quote.cli_msg_id & 0xFFFFFFFFFFFFFFFF,
            quote.global_msg_id & 0xFFFFFFFFFFFFFFFF,
            quote.ts & 0xFFFFFFFFFFFFFFFF,
            quote.cli_msg_type & 0xFFFF,
            len(msg_b) & 0xFFFF,
        )
        + msg_b
        + struct.pack("<H", len(attach_b) & 0xFFFF)
        + attach_b
        + struct.pack("<Q", quote.ttl & 0xFFFFFFFFFFFFFFFF)
    )


def build_properties_message_body(
    text: str,
    chat_type: ChatType,
    subcmd: int = 1,
    quote: ZaloQuote | None = None,
) -> tuple[int, int, bytes]:
    text_b = text.encode("utf-8")
    props: list[tuple[int, bytes]] = []
    if quote is not None:
        props.append((PROP_TAG_QUOTE, serialize_quote_data_binary(quote)))

    num_props = len(props)
    if chat_type == ChatType.USER:
        cmd = CMD_SEND_MSG_1V1_PROPS if num_props > 0 else CMD_SEND_MSG_1V1
    else:
        cmd = CMD_SEND_MSG_GROUP_PROPS if num_props > 0 else CMD_SEND_MSG_GROUP

    if num_props == 0 and chat_type == ChatType.GROUP:
        return cmd, subcmd, text_b

    buf = bytearray()
    buf.extend(struct.pack("<HB", subcmd & 0xFFFF, num_props & 0xFF))
    for tag, prop_bytes in props:
        buf.append(tag & 0xFF)
        buf.extend(prop_bytes)
    buf.extend(text_b)
    return cmd, subcmd, bytes(buf)


class ZaloMessageSender:
    def __init__(self, uid: int, session_key_str: str = "") -> None:
        self.uid = int(uid)
        self.session_key_bytes = session_key_str.encode("utf-8")

    def build_send_text_frame(
        self,
        seq_id: int,
        to_id: int,
        text: str,
        chat_type: ChatType = ChatType.USER,
        cli_msg_id: int | None = None,
    ) -> bytes:
        msg_id = int(cli_msg_id) if cli_msg_id is not None else int(time.time() * 1000)
        cmd, subcmd, body = build_properties_message_body(
            text=text,
            chat_type=chat_type,
            subcmd=1,
            quote=None,
        )
        return build_message_bin_comm_36(
            cmd=cmd,
            subcmd=subcmd,
            seq_id=seq_id,
            uid=self.uid,
            dest_id=int(to_id),
            dest_type=int(chat_type),
            payload=body,
            global_msg_id=msg_id,
            need_ack=1,
            msg_type=2,
            encrypt_type=2,
            session_key=b"",
        )

    def build_reply_frame(
        self,
        seq_id: int,
        original_msg: ZaloMessage,
        reply_text: str,
        cli_msg_id: int | None = None,
    ) -> bytes:
        msg_id = int(cli_msg_id) if cli_msg_id is not None else int(time.time() * 1000)
        quote = original_msg.to_quote()
        cmd, subcmd, body = build_properties_message_body(
            text=reply_text,
            chat_type=original_msg.chat_type,
            subcmd=1,
            quote=quote,
        )
        return build_message_bin_comm_36(
            cmd=cmd,
            subcmd=subcmd,
            seq_id=seq_id,
            uid=self.uid,
            dest_id=int(original_msg.thread_id),
            dest_type=int(original_msg.chat_type),
            payload=body,
            global_msg_id=msg_id,
            need_ack=1,
            msg_type=2,
            encrypt_type=2,
            session_key=b"",
        )

    def build_reply_by_quote_frame(
        self,
        seq_id: int,
        to_id: int,
        quote: ZaloQuote,
        reply_text: str,
        chat_type: ChatType = ChatType.USER,
        cli_msg_id: int | None = None,
    ) -> bytes:
        msg_id = int(cli_msg_id) if cli_msg_id is not None else int(time.time() * 1000)
        cmd, subcmd, body = build_properties_message_body(
            text=reply_text,
            chat_type=chat_type,
            subcmd=1,
            quote=quote,
        )
        return build_message_bin_comm_36(
            cmd=cmd,
            subcmd=subcmd,
            seq_id=seq_id,
            uid=self.uid,
            dest_id=int(to_id),
            dest_type=int(chat_type),
            payload=body,
            global_msg_id=msg_id,
            need_ack=1,
            msg_type=2,
            encrypt_type=2,
            session_key=b"",
        )

    def build_delivered_ack_frame(
        self,
        seq_id: int,
        msg: ZaloMessage,
        is_seen: bool = False,
    ) -> bytes:
        cmd = (
            CMD_DELIVERED_ACK_GROUP
            if msg.chat_type == ChatType.GROUP
            else CMD_DELIVERED_ACK_1V1
        )
        ack_item = {
            "gMsgId": int(msg.global_msg_id or msg.cli_msg_id),
            "cMsgId": int(msg.cli_msg_id),
            "uid": int(msg.from_uid),
        }
        if msg.chat_type == ChatType.GROUP:
            ack_item["grid"] = int(msg.to_id)
        ack_json = json.dumps(
            {"data": [ack_item], "seen": 1 if is_seen else 0},
            separators=(",", ":"),
        ).encode("utf-8")
        return build_message_bin_req_23(
            cmd=cmd,
            subcmd=3,
            seq_id=seq_id,
            uid=self.uid,
            payload=ack_json,
            need_ack=0,
            msg_type=1,
            encrypt_type=2,
        )

    def build_get_offline_frame(
        self,
        seq_id: int,
        last_global_id: int = 0,
        counter: int = 1,
        cmd: int = CMD_OFFLINE_SYNC,
        subcmd: int = 1,
    ) -> bytes:
        payload = struct.pack("<QB", last_global_id & 0xFFFFFFFFFFFFFFFF, counter & 0xFF)
        return build_message_bin_req_23(
            cmd=cmd,
            subcmd=subcmd,
            seq_id=seq_id,
            uid=self.uid,
            payload=payload,
            need_ack=1,
            msg_type=1,
            encrypt_type=2,
        )

    def build_ping_frame(self, seq_id: int) -> bytes:
        ts_b = struct.pack("<Q", int(time.time() * 1000))
        return build_message_bin_req_23(
            cmd=CMD_PING,
            subcmd=1,
            seq_id=seq_id,
            uid=self.uid,
            payload=ts_b,
            need_ack=0,
            msg_type=1,
            encrypt_type=2,
        )
