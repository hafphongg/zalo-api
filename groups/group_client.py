import base64
import json
import random
import struct
from typing import Any
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import requests

from core.aes_primitives import aes256_cbc_decrypt, md5_hex
from core.constants import (
    CMD_GROUP_HISTORY_MSGS,
    CMD_GROUP_INFO_TCP,
    CMD_PULL_NEW_GROUP_MSGS,
    HOST_GROUP_API,
    ZALO_APP_VER,
    ZALO_APP_VER_INT,
    build_https_url,
)
from core.signature import apply_api_security, encode_form_params
from device.session_store import ZaloSession
from groups.models import ZaloGroupInfo
from protocol.tcp_frame import build_message_bin_req_23


def decrypt_noised_group_data(
    encrypted_b64: str,
    uid: int,
    public_key: int,
) -> dict[str, Any]:
    raw_key_str = f"{int(uid)}{int(public_key)}"
    key32 = md5_hex(raw_key_str.encode("utf-8")).lower().encode("utf-8")[:32]
    ct = base64.b64decode(encrypted_b64)
    try:
        pt = aes256_cbc_decrypt(ct, key32, b"\x00" * 16)
    except Exception:
        cipher = AES.new(key32, AES.MODE_ECB)
        pt = unpad(cipher.decrypt(ct), 16)
    return json.loads(pt.decode("utf-8"))


def build_group_info_tcp_frame(
    seq_id: int,
    uid: int,
    group_id: int,
    page_index: int = 0,
    avatar_size: int = 120,
    lang_code: int = 1,
) -> bytes:
    payload = struct.pack(
        "<BIIHIHH",
        2,
        ZALO_APP_VER_INT,
        0,
        lang_code & 0xFFFF,
        int(group_id) & 0xFFFFFFFF,
        avatar_size & 0xFFFF,
        int(page_index) & 0xFFFF,
    )
    return build_message_bin_req_23(
        cmd=CMD_GROUP_INFO_TCP,
        subcmd=3,
        seq_id=seq_id,
        uid=uid,
        payload=payload,
        need_ack=1,
        msg_type=1,
        encrypt_type=2,
    )


def build_group_history_messages_frame(
    seq_id: int,
    uid: int,
    group_id: int,
    counter: int = 20,
    cmd: int = CMD_GROUP_HISTORY_MSGS,
) -> bytes:
    payload = struct.pack(
        "<IB",
        int(group_id) & 0xFFFFFFFF,
        int(counter) & 0xFF,
    )
    return build_message_bin_req_23(
        cmd=cmd,
        subcmd=0,
        seq_id=seq_id,
        uid=uid,
        payload=payload,
        need_ack=1,
        msg_type=1,
        encrypt_type=2,
    )


def build_pull_new_group_messages_frame(
    seq_id: int,
    uid: int,
    group_ids: list[int],
    cmd: int = CMD_PULL_NEW_GROUP_MSGS,
) -> bytes:
    clean_ids = [int(g) & 0xFFFFFFFF for g in group_ids if int(g) > 0]
    header = struct.pack("<BIIBBI", 2, ZALO_APP_VER_INT, 0, 1, 0, len(clean_ids))
    body = b"".join(struct.pack("<I", g) for g in clean_ids)
    return build_message_bin_req_23(
        cmd=cmd,
        subcmd=1,
        seq_id=seq_id,
        uid=uid,
        payload=header + body,
        need_ack=1,
        msg_type=1,
        encrypt_type=2,
    )


def build_group_recent_messages_frame(
    seq_id: int,
    uid: int,
    group_id: int,
    last_cli_msg_id: int = 0,
    last_global_msg_id: int = 0,
    cmd: int = CMD_GROUP_HISTORY_MSGS,
) -> bytes:
    payload = struct.pack(
        "<IQQ",
        int(group_id) & 0xFFFFFFFF,
        int(last_cli_msg_id) & 0xFFFFFFFFFFFFFFFF,
        int(last_global_msg_id) & 0xFFFFFFFFFFFFFFFF,
    )
    return build_message_bin_req_23(
        cmd=cmd,
        subcmd=0,
        seq_id=seq_id,
        uid=uid,
        payload=payload,
        need_ack=1,
        msg_type=1,
        encrypt_type=2,
    )


class ZaloGroupClient:
    def __init__(self, session: ZaloSession, timeout: float = 12.0) -> None:
        self.session = session
        self.timeout = timeout
        self.http = requests.Session()

    def _get_signed_group_api(
        self,
        path: str,
        inner_params: dict[str, Any],
        public_key: int,
    ) -> dict[str, Any]:
        inner_copy = dict(inner_params)
        outer, extra_headers = apply_api_security(
            inner_params=inner_copy,
            zcid=self.session.device.zcid,
        )
        qs = encode_form_params(outer)
        url = build_https_url(HOST_GROUP_API, f"{path}{qs}" if path.endswith("?") else f"{path}?{qs}")
        headers = {
            "User-Agent": self.session.device.user_agent,
            "Accept": f"*{chr(47)}*",
            "Accept-Language": "vi-VN,vi;q=0.9",
            "Accept-Encoding": "gzip",
        }
        headers.update(extra_headers)
        if self.session.session_key:
            headers["Session-Key"] = self.session.session_key
        resp = self.http.get(url, headers=headers, timeout=self.timeout)
        resp.raise_for_status()
        parsed = resp.json()
        return self._decrypt_group_response_if_need(parsed, public_key)

    def _decrypt_group_response_if_need(
        self,
        resp_obj: dict[str, Any],
        public_key: int,
    ) -> dict[str, Any]:
        if not isinstance(resp_obj, dict):
            return resp_obj
        is_noised = bool(resp_obj.get("isNoised"))
        data_val = resp_obj.get("data")
        if is_noised and isinstance(data_val, str) and data_val:
            try:
                resp_obj["data"] = decrypt_noised_group_data(
                    data_val,
                    self.session.uid,
                    public_key,
                )
            except Exception:
                pass
        return resp_obj

    def get_joined_groups_page(
        self,
        page: int = 0,
        last_group_id: int = 0,
        is_tip: bool = False,
        is_reddot: bool = False,
        public_key: int | None = None,
    ) -> list[ZaloGroupInfo]:
        pub_k = (
            int(public_key)
            if public_key is not None
            else random.randint(100_000_000, 2_147_483_647)
        )
        params = {
            "session_key": self.session.session_key,
            "publicKey": str(pub_k),
            "client_type": "2",
            "client_version": ZALO_APP_VER,
            "avatar_size": "120",
            "page": str(int(page)),
            "last_group_id": str(int(last_group_id)),
            "tip": "1" if is_tip else "0",
            "reddot": "1" if is_reddot else "0",
        }
        resp = self._get_signed_group_api("/group/list?", params, pub_k)
        return self.parse_group_list_response(resp)

    def get_all_joined_groups(self, max_pages: int = 10) -> list[ZaloGroupInfo]:
        all_groups: list[ZaloGroupInfo] = []
        seen_ids: set[int] = set()
        last_gid = 0
        for page_idx in range(max_pages):
            pub_k = random.randint(100_000_000, 2_147_483_647)
            params = {
                "session_key": self.session.session_key,
                "publicKey": str(pub_k),
                "client_type": "2",
                "client_version": ZALO_APP_VER,
                "avatar_size": "120",
                "page": str(int(page_idx)),
                "last_group_id": str(int(last_gid)),
                "tip": "0",
                "reddot": "0",
            }
            resp = self._get_signed_group_api("/group/list?", params, pub_k)
            page_groups = self.parse_group_list_response(resp)
            if not page_groups:
                break
            added = 0
            for grp in page_groups:
                if grp.group_id > 0 and grp.group_id not in seen_ids:
                    seen_ids.add(grp.group_id)
                    all_groups.append(grp)
                    last_gid = grp.group_id
                    added += 1
            data_node = resp.get("data") if isinstance(resp, dict) else None
            has_more = bool(data_node.get("hasMoreList")) if isinstance(data_node, dict) else False
            if added == 0 or not has_more:
                break
        return all_groups

    def get_group_info_http(
        self,
        group_id: int,
        filter_type: int = 0,
        check_status: int = 0,
        public_key: int | None = None,
    ) -> ZaloGroupInfo:
        pub_k = (
            int(public_key)
            if public_key is not None
            else random.randint(100_000_000, 2_147_483_647)
        )
        params = {
            "session_key": self.session.session_key,
            "publicKey": str(pub_k),
            "client_type": "2",
            "client_version": ZALO_APP_VER,
            "group_id": str(int(group_id)),
            "avatar_size": "120",
            "filterType": str(int(filter_type)),
            "checkStatus": str(int(check_status)),
        }
        resp = self._get_signed_group_api("/group/info?", params, pub_k)
        data_node = resp.get("data")
        if isinstance(data_node, dict):
            info = ZaloGroupInfo.from_server_dict(data_node)
            if info.group_id == 0:
                info.group_id = int(group_id)
            return info
        return ZaloGroupInfo(group_id=int(group_id), raw_data=resp)

    @staticmethod
    def parse_group_list_response(resp_obj: dict[str, Any]) -> list[ZaloGroupInfo]:
        data_node = resp_obj.get("data") if isinstance(resp_obj, dict) else None
        raw_list: list[Any] = []
        if isinstance(data_node, list):
            raw_list = data_node
        elif isinstance(data_node, dict):
            for key in ("groups", "list", "gridVerMap", "data"):
                val = data_node.get(key)
                if isinstance(val, list):
                    raw_list = val
                    break
                if isinstance(val, dict):
                    raw_list = [
                        {"groupId": int(k), "version": v}
                        for k, v in val.items()
                        if str(k).isdigit()
                    ]
                    break
        groups: list[ZaloGroupInfo] = []
        for item in raw_list:
            if isinstance(item, dict):
                grp = ZaloGroupInfo.from_server_dict(item)
                if grp.group_id > 0:
                    groups.append(grp)
            elif str(item).isdigit():
                groups.append(ZaloGroupInfo(group_id=int(item)))
        return groups
