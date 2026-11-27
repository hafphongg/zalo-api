import os
import time
from typing import Any, Callable

from auth.phone_login import ZaloPhoneAuthClient
from device.profile import ZaloDeviceProfile
from device.session_store import ZaloSession
from groups.group_client import (
    ZaloGroupClient,
    build_group_history_messages_frame,
    build_group_info_tcp_frame,
    build_group_recent_messages_frame,
)
from groups.models import ZaloGroupInfo
from messaging.listener import (
    ZaloMessageListener,
    parse_incoming_frame_to_messages,
)
from messaging.models import ChatType, ZaloMessage, ZaloQuote
from protocol.tcp_frame import ZaloTcpFrame


class ZaloClient:
    def __init__(
        self,
        session: ZaloSession | None = None,
        session_path: str | None = None,
        model: str | None = None,
        device_os: str | None = None,
    ) -> None:
        self.session_path = session_path
        if session is not None:
            self.session = session
        elif session_path and os.path.exists(session_path):
            self.session = ZaloSession.load_from_file(session_path)
        else:
            dev = ZaloDeviceProfile.generate_new(model=model, device_os=device_os)
            self.session = ZaloSession.from_device(dev)

        self.auth = ZaloPhoneAuthClient(self.session)
        self.groups = ZaloGroupClient(self.session)
        self.listener = ZaloMessageListener(self.session)

    def generate_new_device(
        self,
        model: str | None = None,
        device_os: str | None = None,
    ) -> ZaloDeviceProfile:
        dev = ZaloDeviceProfile.generate_new(model=model, device_os=device_os)
        self.session.device = dev
        if self.session_path:
            self.session.save_to_file(self.session_path)
        return dev

    def login_phone(
        self,
        phone_num: str,
        password: str,
        use_backup_salt: bool = False,
    ) -> dict[str, Any]:
        result = self.auth.login_with_phone_and_password(
            phone_num=phone_num,
            password=password,
            use_backup_salt=use_backup_salt,
            save_path=self.session_path,
        )
        self.groups = ZaloGroupClient(self.session)
        self.listener = ZaloMessageListener(self.session)
        return result

    def select_familiar_friends(
        self,
        selected_friend_ids: list[str | int],
        phone_num: str | None = None,
        password: str | None = None,
        pwd_token: str | None = None,
        question_type: int | str | None = None,
        answer_type: int | str | None = None,
        captcha_value: str = "",
        captcha_token: str = "",
        use_backup_salt: bool = False,
    ) -> dict[str, Any]:
        result = self.auth.answer_friend_security_question(
            selected_friend_ids=selected_friend_ids,
            phone_num=phone_num,
            raw_password=password,
            pwd_token=pwd_token,
            question_type=question_type,
            answer_type=answer_type,
            captcha_value=captcha_value,
            captcha_token=captcha_token,
            save_path=self.session_path,
        )
        self.groups = ZaloGroupClient(self.session)
        self.listener = ZaloMessageListener(self.session)
        return result

    def get_joined_groups(self, max_pages: int = 10) -> list[ZaloGroupInfo]:
        return self.groups.get_all_joined_groups(max_pages=max_pages)

    def get_group_info(self, group_id: int) -> ZaloGroupInfo:
        return self.groups.get_group_info_http(group_id=group_id)

    def request_group_info_tcp(self, group_id: int, page_index: int = 0) -> None:
        if self.listener.sock is None:
            self.connect_chat_socket()
        raw = build_group_info_tcp_frame(
            seq_id=self.listener.next_seq_id(),
            uid=self.session.uid,
            group_id=int(group_id),
            page_index=page_index,
        )
        self.listener.send_raw_frame(raw)

    def request_group_history_messages(
        self,
        group_id: int,
        counter: int = 20,
    ) -> None:
        if self.listener.sock is None:
            self.connect_chat_socket()
        raw = build_group_history_messages_frame(
            seq_id=self.listener.next_seq_id(),
            uid=self.session.uid,
            group_id=int(group_id),
            counter=counter,
        )
        self.listener.send_raw_frame(raw)

    def request_group_recent_messages(
        self,
        group_id: int,
        last_cli_msg_id: int = 0,
        last_global_msg_id: int = 0,
    ) -> None:
        if self.listener.sock is None:
            self.connect_chat_socket()
        raw = build_group_recent_messages_frame(
            seq_id=self.listener.next_seq_id(),
            uid=self.session.uid,
            group_id=int(group_id),
            last_cli_msg_id=last_cli_msg_id,
            last_global_msg_id=last_global_msg_id,
        )
        self.listener.send_raw_frame(raw)

    def fetch_group_messages(
        self,
        group_id: int,
        counter: int = 20,
        wait_seconds: float = 3.0,
    ) -> list[ZaloMessage]:
        self.request_group_history_messages(group_id=group_id, counter=counter)
        assert self.listener.sock is not None
        self.listener.sock.settimeout(1.0)
        deadline = time.time() + wait_seconds
        collected: list[ZaloMessage] = []
        while time.time() < deadline:
            try:
                frame = self.listener.recv_next_frame()
            except Exception:
                break
            msgs = parse_incoming_frame_to_messages(
                frame,
                self.session.uid,
                reply_factory=self.listener._make_reply_callback,
            )
            for m in msgs:
                if m.chat_type == ChatType.GROUP and (
                    m.to_id == int(group_id) or m.from_uid == int(group_id)
                ):
                    collected.append(m)
        return collected

    def connect_chat_socket(self, timeout: float = 8.0) -> ZaloTcpFrame:
        return self.listener.connect_and_authenticate(timeout=timeout)

    def connect(self, timeout: float = 8.0) -> ZaloTcpFrame:
        return self.connect_chat_socket(timeout=timeout)

    def on_message(
        self,
        fn: Callable[[ZaloMessage], None],
    ) -> Callable[[ZaloMessage], None]:
        self.listener.message_handlers.append(fn)
        return fn

    def on_group_message(
        self,
        fn: Callable[[ZaloMessage], None],
    ) -> Callable[[ZaloMessage], None]:
        self.listener.group_message_handlers.append(fn)
        return fn

    def on_raw_frame(
        self,
        fn: Callable[[ZaloTcpFrame], None],
    ) -> Callable[[ZaloTcpFrame], None]:
        self.listener.raw_frame_handlers.append(fn)
        return fn

    def send_message(
        self,
        to_uid: int,
        text: str,
        cli_msg_id: int | None = None,
    ) -> int:
        if self.listener.sock is None:
            self.connect_chat_socket()
        msg_id = int(cli_msg_id) if cli_msg_id is not None else int(time.time() * 1000)
        raw_frame = self.listener.sender.build_send_text_frame(
            seq_id=self.listener.next_seq_id(),
            to_id=int(to_uid),
            text=text,
            chat_type=ChatType.USER,
            cli_msg_id=msg_id,
        )
        self.listener.send_raw_frame(raw_frame)
        return msg_id

    def send_group_message(
        self,
        group_id: int,
        text: str,
        cli_msg_id: int | None = None,
    ) -> int:
        if self.listener.sock is None:
            self.connect_chat_socket()
        msg_id = int(cli_msg_id) if cli_msg_id is not None else int(time.time() * 1000)
        raw_frame = self.listener.sender.build_send_text_frame(
            seq_id=self.listener.next_seq_id(),
            to_id=int(group_id),
            text=text,
            chat_type=ChatType.GROUP,
            cli_msg_id=msg_id,
        )
        self.listener.send_raw_frame(raw_frame)
        return msg_id

    def reply_message(
        self,
        original_msg: ZaloMessage,
        reply_text: str,
        cli_msg_id: int | None = None,
    ) -> int:
        if self.listener.sock is None:
            self.connect_chat_socket()
        msg_id = int(cli_msg_id) if cli_msg_id is not None else int(time.time() * 1000)
        raw_frame = self.listener.sender.build_reply_frame(
            seq_id=self.listener.next_seq_id(),
            original_msg=original_msg,
            reply_text=reply_text,
            cli_msg_id=msg_id,
        )
        self.listener.send_raw_frame(raw_frame)
        return msg_id

    def reply_by_quote(
        self,
        to_id: int,
        quote: ZaloQuote,
        reply_text: str,
        chat_type: ChatType = ChatType.USER,
        cli_msg_id: int | None = None,
    ) -> int:
        if self.listener.sock is None:
            self.connect_chat_socket()
        msg_id = int(cli_msg_id) if cli_msg_id is not None else int(time.time() * 1000)
        raw_frame = self.listener.sender.build_reply_by_quote_frame(
            seq_id=self.listener.next_seq_id(),
            to_id=int(to_id),
            quote=quote,
            reply_text=reply_text,
            chat_type=chat_type,
            cli_msg_id=msg_id,
        )
        self.listener.send_raw_frame(raw_frame)
        return msg_id

    def listen(
        self,
        auto_ack: bool = True,
        ping_interval: float = 25.0,
        max_duration: float | None = None,
    ) -> None:
        self.listener.listen_forever(
            auto_ack=auto_ack,
            ping_interval=ping_interval,
            max_duration=max_duration,
        )

    def close(self) -> None:
        self.listener.close()
