from dataclasses import dataclass, field
import json
from typing import Any

from core.constants import (
    DEFAULT_CHAT_HOST,
    DEFAULT_CHAT_PORT,
    PROV21_DEFAULT_SERVER_PUBKEY_B64,
)
from device.profile import ZaloDeviceProfile


@dataclass
class ZaloSession:
    uid: int = 0
    phone_num: str = ""
    display_name: str = ""
    session_key: str = ""
    access_token: str = ""
    zprotect_token: str = ""
    encrypted_password_token: str = ""
    keyset_id: str = ""
    keyset_value_b64: str = ""
    socket_server_pubkey_b64: str = PROV21_DEFAULT_SERVER_PUBKEY_B64
    server_pubkeys: dict[str, str] = field(default_factory=dict)
    chat_servers: list[tuple[str, int]] = field(
        default_factory=lambda: [(DEFAULT_CHAT_HOST, DEFAULT_CHAT_PORT)]
    )
    device: ZaloDeviceProfile = field(default_factory=ZaloDeviceProfile.generate_new)

    @classmethod
    def from_device(cls, device: ZaloDeviceProfile) -> "ZaloSession":
        return cls(device=device)

    def apply_zauinfo(self, zauinfo: dict[str, Any]) -> None:
        if not isinstance(zauinfo, dict):
            return
        uid_val = zauinfo.get("user_id") or zauinfo.get("uid")
        if uid_val:
            self.uid = int(uid_val)
        dn = zauinfo.get("display_name") or zauinfo.get("displayName")
        if dn:
            self.display_name = str(dn)
        sk = zauinfo.get("session_key")
        if sk:
            self.session_key = str(sk)
        at = zauinfo.get("access_token") or zauinfo.get("zpsid")
        if at:
            self.access_token = str(at)
        zp = zauinfo.get("zprotect_token")
        if zp:
            self.zprotect_token = str(zp)

        ks = zauinfo.get("keySet")
        if isinstance(ks, dict):
            if ks.get("keySetId"):
                self.keyset_id = str(ks["keySetId"])
            if ks.get("keySetValue"):
                self.keyset_value_b64 = str(ks["keySetValue"])

        ss_single = zauinfo.get("socketServer")
        ss_list = zauinfo.get("socketServers")
        extracted: list[tuple[str, int]] = []
        pub_map: dict[str, str] = dict(self.server_pubkeys)
        if isinstance(ss_list, (dict, list)):
            self._extract_endpoints(ss_list, extracted, pub_map)
        if isinstance(ss_single, (dict, list)):
            self._extract_endpoints(ss_single, extracted, pub_map)
        if pub_map:
            self.server_pubkeys = pub_map
        if extracted:
            ipv4 = [ep for ep in extracted if ":" not in ep[0]]
            ipv6 = [ep for ep in extracted if ":" in ep[0]]
            self.chat_servers = ipv4 + ipv6 + [(DEFAULT_CHAT_HOST, DEFAULT_CHAT_PORT)]
            first_key = f"{self.chat_servers[0][0]}:{self.chat_servers[0][1]}"
            if first_key in self.server_pubkeys:
                self.socket_server_pubkey_b64 = self.server_pubkeys[first_key]

    @classmethod
    def _extract_endpoints(
        cls,
        node: Any,
        out: list[tuple[str, int]],
        pub_map: dict[str, str] | None = None,
    ) -> None:
        if isinstance(node, dict):
            host = node.get("host") or node.get("ip")
            port = node.get("port")
            pub_k = node.get("pubKey")
            if isinstance(host, str) and host.strip():
                clean_host = host.strip().strip("[]")
                clean_port = int(port or DEFAULT_CHAT_PORT)
                out.append((clean_host, clean_port))
                if pub_map is not None and isinstance(pub_k, str) and len(pub_k) >= 32:
                    pub_map[f"{clean_host}:{clean_port}"] = pub_k.strip()
            else:
                for val in node.values():
                    cls._extract_endpoints(val, out, pub_map)
        elif isinstance(node, list):
            for item in node:
                cls._extract_endpoints(item, out, pub_map)
        elif isinstance(node, str):
            raw = node.strip()
            if raw.startswith("[") and "]:" in raw:
                h_part, p_part = raw[1:].split("]:", 1)
                if p_part.isdigit():
                    out.append((h_part, int(p_part)))
            elif raw.count(":") == 1:
                h_part, p_part = raw.rsplit(":", 1)
                if p_part.isdigit():
                    out.append((h_part, int(p_part)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "phone_num": self.phone_num,
            "display_name": self.display_name,
            "session_key": self.session_key,
            "access_token": self.access_token,
            "zprotect_token": self.zprotect_token,
            "encrypted_password_token": self.encrypted_password_token,
            "keyset_id": self.keyset_id,
            "keyset_value_b64": self.keyset_value_b64,
            "socket_server_pubkey_b64": self.socket_server_pubkey_b64,
            "server_pubkeys": self.server_pubkeys,
            "chat_servers": [[h, p] for h, p in self.chat_servers],
            "imei": self.device.imei,
            "model": self.device.model,
            "device_os": self.device.device_os,
            "zcid": self.device.zcid,
            "ckeyset": self.device.ckeyset,
            "device_identifier": self.device.device_identifier,
            "device_profile": self.device.to_dict(),
        }

    def save_to_file(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)

    @classmethod
    def load_from_file(cls, path: str) -> "ZaloSession":
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)

        prof_dict = raw.get("device_profile") or {}
        prefs = raw.get("preferences_selected") or {}
        imei_val = (
            raw.get("imei")
            or prof_dict.get("imei")
            or str(prefs.get("uidevice-zdkextension-self-id-key") or "").lstrip("_")
        )
        if imei_val and "imei" not in prof_dict:
            prof_dict["imei"] = imei_val
            prof_dict["advertising_id"] = imei_val
            prof_dict["zdk_self_id"] = f"_{imei_val}"
        for key in ("model", "device_os", "zcid", "ckeyset", "device_identifier"):
            if raw.get(key) and key not in prof_dict:
                prof_dict[key] = raw[key]

        device = ZaloDeviceProfile.from_dict(prof_dict) if prof_dict else ZaloDeviceProfile.generate_new()
        sess = cls(
            uid=int(raw.get("uid") or prefs.get("kSessionUid") or 0),
            phone_num=str(raw.get("phone_num") or prefs.get("kNativePhoneNumber") or ""),
            display_name=str(raw.get("display_name") or prefs.get("kSessionUsername") or ""),
            session_key=str(raw.get("session_key") or ""),
            access_token=str(raw.get("access_token") or ""),
            zprotect_token=str(raw.get("zprotect_token") or ""),
            encrypted_password_token=str(raw.get("encrypted_password_token") or ""),
            keyset_id=str(raw.get("keyset_id") or ""),
            keyset_value_b64=str(raw.get("keyset_value_b64") or ""),
            socket_server_pubkey_b64=str(
                raw.get("socket_server_pubkey_b64") or PROV21_DEFAULT_SERVER_PUBKEY_B64
            ),
            server_pubkeys=dict(raw.get("server_pubkeys") or {}),
            device=device,
        )
        if isinstance(raw.get("chat_servers"), list) and raw["chat_servers"]:
            sess.chat_servers = [(str(item[0]), int(item[1])) for item in raw["chat_servers"]]
        zau = raw.get("zauinfo") or raw.get("zauinfo_decrypted")
        if isinstance(zau, dict):
            sess.apply_zauinfo(zau)
        return sess
