import json
import socket
import struct
import threading
import time
from typing import Any, Callable

from core.constants import (
    CMD_GROUP_HISTORY_MSGS,
    CMD_INCOMING_MSG_1V1,
    CMD_INCOMING_MSG_GROUP,
    CMD_OFFLINE_SYNC,
    CMD_PULL_NEW_GROUP_MSGS,
    CMD_PULL_NEW_SINGLE_MSGS,
    CMD_PUSH_UNREAD_THREADS,
    CMD_SEND_MSG_1V1,
    CMD_SEND_MSG_1V1_PROPS,
    CMD_SEND_MSG_GROUP,
    CMD_SEND_MSG_GROUP_PROPS,
    HTTP_PSEUDO_HANDSHAKE,
    PROP_TAG_QUOTE,
)
from device.session_store import ZaloSession
from groups.group_client import build_pull_new_group_messages_frame
from messaging.models import ChatType, ZaloMessage, ZaloQuote
from messaging.sender import ZaloMessageSender
from protocol.prov21 import ProV21Codec
from protocol.tcp_frame import ZaloTcpFrame


def parse_incoming_frame_to_messages(
    frame: ZaloTcpFrame,
    self_uid: int,
    reply_factory: Callable[[ZaloMessage], Callable[[str], Any]] | None = None,
) -> list[ZaloMessage]:
    is_group = frame.cmd in (
        CMD_INCOMING_MSG_GROUP,
        CMD_SEND_MSG_GROUP,
        CMD_SEND_MSG_GROUP_PROPS,
        CMD_GROUP_HISTORY_MSGS,
        CMD_PULL_NEW_GROUP_MSGS,
    )
    chat_type = ChatType.GROUP if is_group else ChatType.USER
    raw = frame.payload
    if not raw or len(raw) <= 4:
        return []

    txt_try = raw.decode("utf-8", errors="ignore").strip()
    if txt_try.startswith("{") and txt_try.endswith("}"):
        try:
            obj = json.loads(txt_try)
            return _extract_messages_from_json_dict(
                obj,
                frame,
                chat_type,
                self_uid,
                reply_factory,
            )
        except Exception:
            pass

    parsed_bin = _try_parse_properties_binary_payload(raw, frame, chat_type, self_uid)
    if parsed_bin is not None:
        if reply_factory is not None:
            parsed_bin._reply_callback = reply_factory(parsed_bin)
        return [parsed_bin]

    msg = ZaloMessage(
        chat_type=chat_type,
        from_uid=frame.uid,
        to_id=frame.dest_id or self_uid,
        text=txt_try,
        cli_msg_id=frame.global_msg_id or int(time.time() * 1000),
        global_msg_id=frame.global_msg_id,
        raw_data={"cmd": frame.cmd, "subcmd": frame.subcmd},
    )
    if reply_factory is not None:
        msg._reply_callback = reply_factory(msg)
    return [msg]


def _try_parse_properties_binary_payload(
    raw: bytes,
    frame: ZaloTcpFrame,
    chat_type: ChatType,
    self_uid: int,
) -> ZaloMessage | None:
    if len(raw) < 3:
        return None
    _, num_props = struct.unpack("<HB", raw[:3])
    if num_props > 16:
        return None
    off = 3
    quote_obj: ZaloQuote | None = None
    for _ in range(num_props):
        if off >= len(raw):
            return None
        tag = raw[off]
        off += 1
        if tag == PROP_TAG_QUOTE:
            if off + 32 > len(raw):
                return None
            owner_id, cli_id, glo_id, ts, c_type, m_len = struct.unpack(
                "<IQQQHH",
                raw[off : off + 32],
            )
            off += 32
            if off + m_len + 2 > len(raw):
                return None
            q_msg = raw[off : off + m_len].decode("utf-8", errors="replace")
            off += m_len
            a_len = struct.unpack("<H", raw[off : off + 2])[0]
            off += 2
            if off + a_len + 8 > len(raw):
                return None
            q_att = raw[off : off + a_len].decode("utf-8", errors="replace")
            off += a_len
            ttl = struct.unpack("<Q", raw[off : off + 8])[0]
            off += 8
            quote_obj = ZaloQuote(
                owner_id=owner_id,
                cli_msg_id=cli_id,
                global_msg_id=glo_id,
                ts=ts,
                cli_msg_type=c_type,
                msg=q_msg,
                attach=q_att,
                ttl=ttl,
            )
        else:
            break
    text_str = raw[off:].decode("utf-8", errors="replace")
    return ZaloMessage(
        chat_type=chat_type,
        from_uid=frame.uid,
        to_id=frame.dest_id or self_uid,
        text=text_str,
        cli_msg_id=frame.global_msg_id or int(time.time() * 1000),
        global_msg_id=frame.global_msg_id,
        quote=quote_obj,
        raw_data={"cmd": frame.cmd, "subcmd": frame.subcmd},
    )


def _extract_messages_from_json_dict(
    obj: dict[str, Any],
    frame: ZaloTcpFrame,
    default_chat_type: ChatType,
    self_uid: int,
    reply_factory: Callable[[ZaloMessage], Callable[[str], Any]] | None,
) -> list[ZaloMessage]:
    raw_items: list[dict[str, Any]] = []
    if isinstance(obj.get("msg"), list):
        raw_items.extend(x for x in obj["msg"] if isinstance(x, dict))
    data_node = obj.get("data")
    if isinstance(data_node, list):
        raw_items.extend(x for x in data_node if isinstance(x, dict))
    elif isinstance(data_node, dict):
        if isinstance(data_node.get("msgs"), list):
            raw_items.extend(x for x in data_node["msgs"] if isinstance(x, dict))
        elif isinstance(data_node.get("msg"), list):
            raw_items.extend(x for x in data_node["msg"] if isinstance(x, dict))
        else:
            raw_items.append(data_node)
    elif not raw_items:
        raw_items.append(obj)

    items: list[dict[str, Any]] = []
    for entry in raw_items:
        txt_node = entry.get("text")
        if isinstance(txt_node, dict) and isinstance(txt_node.get("data"), dict):
            inner = dict(txt_node["data"])
            if "msgType" not in inner and txt_node.get("type"):
                inner["msgType"] = txt_node["type"]
            items.append(inner)
        else:
            items.append(entry)

    results: list[ZaloMessage] = []
    for item in items:
        from_u = int(
            item.get("fromUid")
            or item.get("fromU")
            or item.get("uidFrom")
            or item.get("senderId")
            or frame.uid
            or 0
        )
        to_u = int(
            item.get("toUid")
            or item.get("to")
            or item.get("grid")
            or item.get("groupId")
            or frame.dest_id
            or self_uid
        )
        is_grp = bool(item.get("isGroup")) or (default_chat_type == ChatType.GROUP)
        c_type = ChatType.GROUP if is_grp else ChatType.USER
        txt = str(item.get("content") or item.get("msg") or "")
        cli_id = int(
            item.get("cliMsgId")
            or item.get("cMsgId")
            or frame.global_msg_id
            or int(time.time() * 1000)
        )
        glb_id = int(
            item.get("msgId")
            or item.get("globalMsgId")
            or item.get("gMsgId")
            or frame.global_msg_id
            or 0
        )
        ts_val = int(item.get("ts") or int(time.time() * 1000))
        s_name = str(item.get("dName") or item.get("fromD") or item.get("senderName") or "")

        q_node = item.get("quote") or item.get("qmsg")
        quote_obj = None
        if isinstance(q_node, dict):
            quote_obj = ZaloQuote(
                owner_id=int(q_node.get("ownerId") or q_node.get("uidFrom") or 0),
                cli_msg_id=int(q_node.get("cliMsgId") or 0),
                global_msg_id=int(q_node.get("globalMsgId") or q_node.get("msgId") or 0),
                ts=int(q_node.get("ts") or 0),
                cli_msg_type=int(q_node.get("cliMsgType") or 1),
                msg=str(q_node.get("msg") or ""),
                attach=str(q_node.get("attach") or ""),
                ttl=int(q_node.get("ttl") or 0),
                from_display_name=str(q_node.get("fromD") or ""),
            )
        msg = ZaloMessage(
            chat_type=c_type,
            from_uid=from_u,
            to_id=to_u,
            text=txt,
            cli_msg_id=cli_id,
            global_msg_id=glb_id,
            ts=ts_val,
            sender_name=s_name,
            quote=quote_obj,
            raw_data=item,
        )
        if reply_factory is not None:
            msg._reply_callback = reply_factory(msg)
        results.append(msg)
    return results


class ZaloMessageListener:
    def __init__(self, session: ZaloSession) -> None:
        self.session = session
        self.sender = ZaloMessageSender(session.uid, session.session_key)
        self.codec = ProV21Codec(
            keyset_id=session.keyset_id,
            keyset_value_b64=session.keyset_value_b64,
            server_pubkey_b64=session.socket_server_pubkey_b64,
        )
        self.sock: socket.socket | None = None
        self.seq_id = 1
        self._lock = threading.Lock()
        self._running = False
        self.message_handlers: list[Callable[[ZaloMessage], None]] = []
        self.group_message_handlers: list[Callable[[ZaloMessage], None]] = []
        self.raw_frame_handlers: list[Callable[[ZaloTcpFrame], None]] = []

    def next_seq_id(self) -> int:
        with self._lock:
            val = self.seq_id
            self.seq_id += 1
            return val

    def connect_and_authenticate(self, timeout: float = 8.0) -> ZaloTcpFrame:
        sock = None
        connected_host = ""
        connected_port = 0
        for host, port in self.session.chat_servers:
            try:
                sock = socket.create_connection((host, port), timeout=timeout)
                if port == 443:
                    sock.sendall(HTTP_PSEUDO_HANDSHAKE)
                    sock.recv(1024)
                connected_host = host
                connected_port = port
                break
            except Exception:
                sock = None
        if sock is None:
            raise ConnectionError("Unable to connect to any Zalo UXChatSocket server")

        self.sock = sock
        srv_pub = self.session.server_pubkeys.get(
            f"{connected_host}:{connected_port}",
            self.session.socket_server_pubkey_b64,
        )
        self.codec = ProV21Codec(
            keyset_id=self.session.keyset_id,
            keyset_value_b64=self.session.keyset_value_b64,
            server_pubkey_b64=srv_pub,
        )
        auth_pkt = self.codec.build_cmd1_subcmd5_auth_packet(
            seq_id=self.next_seq_id(),
            uid=self.session.uid,
            session_key_str=self.session.session_key,
            imei_str=self.session.device.imei,
        )
        self.sock.sendall(auth_pkt)
        return self.recv_next_frame()

    def send_raw_frame(self, raw_inner_frame: bytes) -> None:
        if self.sock is None:
            raise RuntimeError("UXChatSocket is not connected")
        wrapped = self.codec.wrap_ver4_frame(raw_inner_frame)
        with self._lock:
            self.sock.sendall(wrapped)

    def recv_next_frame(self) -> ZaloTcpFrame:
        if self.sock is None:
            raise RuntimeError("UXChatSocket is not connected")
        hdr5 = self._recv_exact(5)
        total_len, _ = struct.unpack("<IB", hdr5)
        rem_len = max(0, total_len - 5)
        rem_body = self._recv_exact(rem_len)
        return self.codec.unwrap_incoming_packet(hdr5, rem_body)

    def _recv_exact(self, n_bytes: int) -> bytes:
        if self.sock is None:
            raise RuntimeError("Socket closed")
        buf = bytearray()
        while len(buf) < n_bytes:
            chunk = self.sock.recv(n_bytes - len(buf))
            if not chunk:
                raise EOFError("UXChatSocket connection closed by peer")
            buf.extend(chunk)
        return bytes(buf)

    def listen_forever(
        self,
        auto_ack: bool = True,
        ping_interval: float = 25.0,
        max_duration: float | None = None,
    ) -> None:
        if self.sock is None:
            self.connect_and_authenticate()
        assert self.sock is not None
        self.sock.settimeout(2.0)
        self._running = True
        start_ts = time.time()
        last_ping_ts = time.time()

        try:
            while self._running:
                now = time.time()
                if max_duration is not None and (now - start_ts) >= max_duration:
                    break
                if (now - last_ping_ts) >= ping_interval:
                    ping_raw = self.sender.build_ping_frame(self.next_seq_id())
                    self.send_raw_frame(ping_raw)
                    last_ping_ts = now
                try:
                    frame = self.recv_next_frame()
                except socket.timeout:
                    continue

                for rh in self.raw_frame_handlers:
                    rh(frame)

                if frame.cmd == CMD_PUSH_UNREAD_THREADS:
                    self._handle_push_1991(frame)
                    continue

                if frame.cmd in (
                    CMD_INCOMING_MSG_1V1,
                    CMD_INCOMING_MSG_GROUP,
                    CMD_OFFLINE_SYNC,
                    CMD_SEND_MSG_1V1,
                    CMD_SEND_MSG_1V1_PROPS,
                    CMD_SEND_MSG_GROUP,
                    CMD_SEND_MSG_GROUP_PROPS,
                    CMD_GROUP_HISTORY_MSGS,
                    CMD_PULL_NEW_GROUP_MSGS,
                    CMD_PULL_NEW_SINGLE_MSGS,
                ):
                    msgs = parse_incoming_frame_to_messages(
                        frame,
                        self.session.uid,
                        reply_factory=self._make_reply_callback,
                    )
                    for m in msgs:
                        if auto_ack and m.from_uid != self.session.uid:
                            ack_raw = self.sender.build_delivered_ack_frame(
                                self.next_seq_id(),
                                m,
                                is_seen=False,
                            )
                            self.send_raw_frame(ack_raw)
                        if m.chat_type == ChatType.GROUP:
                            for gh in self.group_message_handlers:
                                gh(m)
                        for mh in self.message_handlers:
                            mh(m)
        finally:
            self.close()

    def _handle_push_1991(self, frame: ZaloTcpFrame) -> None:
        try:
            obj = json.loads(frame.payload.decode("utf-8", errors="ignore").strip())
        except Exception:
            return
        data_node = obj.get("data") if isinstance(obj, dict) else None
        if not isinstance(data_node, dict):
            return
        batch_size = max(1, int(data_node.get("groupsPerRequest") or 5))
        raw_groups = data_node.get("group") or []
        gids = [
            int(item["gid"])
            for item in raw_groups
            if isinstance(item, dict) and item.get("gid")
        ]
        for idx in range(0, len(gids), batch_size):
            batch = gids[idx : idx + batch_size]
            raw_pull = build_pull_new_group_messages_frame(
                seq_id=self.next_seq_id(),
                uid=self.session.uid,
                group_ids=batch,
            )
            self.send_raw_frame(raw_pull)

    def _make_reply_callback(self, msg: ZaloMessage) -> Callable[[str], int]:
        def _do_reply(reply_text: str) -> int:
            cli_id = int(time.time() * 1000)
            raw_reply = self.sender.build_reply_frame(
                seq_id=self.next_seq_id(),
                original_msg=msg,
                reply_text=reply_text,
                cli_msg_id=cli_id,
            )
            self.send_raw_frame(raw_reply)
            return cli_id

        return _do_reply

    def stop(self) -> None:
        self._running = False

    def close(self) -> None:
        self._running = False
        if self.sock is not None:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
