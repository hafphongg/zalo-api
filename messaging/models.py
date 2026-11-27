from dataclasses import dataclass, field
from enum import IntEnum
import time
from typing import Any, Callable


class ChatType(IntEnum):
    USER = 0
    GROUP = 1


@dataclass
class ZaloQuote:
    owner_id: int
    cli_msg_id: int
    global_msg_id: int
    ts: int
    cli_msg_type: int = 1
    msg: str = ""
    attach: str = ""
    ttl: int = 0
    from_display_name: str = ""

    def to_json_v2(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ownerId": str(self.owner_id),
            "cliMsgId": int(self.cli_msg_id),
            "globalMsgId": int(self.global_msg_id),
            "ts": int(self.ts),
            "cliMsgType": int(self.cli_msg_type),
            "msg": self.msg,
        }
        if self.from_display_name:
            out["fromD"] = self.from_display_name
        if self.attach:
            out["attach"] = self.attach
        if self.ttl > 0:
            out["ttl"] = int(self.ttl)
        return out


@dataclass
class ZaloMessage:
    chat_type: ChatType
    from_uid: int
    to_id: int
    text: str
    cli_msg_id: int = field(default_factory=lambda: int(time.time() * 1000))
    global_msg_id: int = 0
    ts: int = field(default_factory=lambda: int(time.time() * 1000))
    cli_msg_type: int = 1
    ttl: int = 0
    sender_name: str = ""
    attach: str = ""
    quote: ZaloQuote | None = None
    raw_data: dict[str, Any] = field(default_factory=dict)
    _reply_callback: Callable[[str], Any] | None = field(default=None, repr=False)

    @property
    def thread_id(self) -> int:
        if self.chat_type == ChatType.GROUP:
            return self.to_id
        return self.from_uid

    def to_quote(self) -> ZaloQuote:
        g_id = self.global_msg_id if self.global_msg_id > 0 else self.cli_msg_id
        return ZaloQuote(
            owner_id=self.from_uid,
            cli_msg_id=self.cli_msg_id,
            global_msg_id=g_id,
            ts=self.ts,
            cli_msg_type=self.cli_msg_type,
            msg=self.text,
            attach=self.attach,
            ttl=self.ttl,
            from_display_name=self.sender_name,
        )

    def reply(self, reply_text: str) -> Any:
        if self._reply_callback is None:
            raise RuntimeError("No active sender bound to this ZaloMessage")
        return self._reply_callback(reply_text)
