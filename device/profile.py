from dataclasses import asdict, dataclass
import json
import time
from typing import Any

from core.aes_primitives import generate_zcid
from core.constants import (
    DEFAULT_DEVICE_MODEL,
    DEFAULT_DEVICE_NAME,
    DEFAULT_DEVICE_OS,
    DEFAULT_ISO_COUNTRY,
    DEFAULT_LANGUAGE,
    DEFAULT_NETWORK,
    DEFAULT_TIME_ZONE,
    DEFAULT_USER_AGENT,
    ZALO_APP_TYPE,
    ZALO_APP_VER_INT,
    ZALO_DISTRIBUTOR,
    ZALO_PROTO_VERSION,
)
from core.signature import generate_ckeyset
from device.zaid import generate_new_zaid_bundle


def current_time_ms() -> int:
    return round(time.time() * 1000.0)


@dataclass
class ZaloDeviceProfile:
    imei: str
    advertising_id: str
    installation_id: str
    zdk_self_id: str
    zaid_for_device: str
    device_identifier: str
    user_devices_pipe: str
    model: str
    device_name: str
    device_os: str
    width: int
    height: int
    heap: int
    time_zone: str
    language: str
    user_language: str
    network: str
    operator: str
    jailbroken: str
    total_disk_mb: int
    free_disk_mb: int
    fresh_install: int
    iso_country_code: str
    user_agent: str
    zcid: str
    ckeyset: str
    created_at_ms: int

    @classmethod
    def generate_new(
        cls,
        model: str | None = None,
        device_os: str | None = None,
        device_name: str | None = None,
    ) -> "ZaloDeviceProfile":
        bundle = generate_new_zaid_bundle()
        mdl = model or DEFAULT_DEVICE_MODEL
        os_ver = device_os or DEFAULT_DEVICE_OS
        d_name = device_name or DEFAULT_DEVICE_NAME
        ts_ms = current_time_ms()
        zcid = generate_zcid(bundle.advertising_id, mdl, ts_ms)
        ckeyset = generate_ckeyset()
        return cls(
            imei=bundle.advertising_id,
            advertising_id=bundle.advertising_id,
            installation_id=bundle.installation_id,
            zdk_self_id=bundle.zdk_self_id,
            zaid_for_device=bundle.zaid_for_device,
            device_identifier=bundle.ssz_device_token,
            user_devices_pipe=bundle.user_devices_pipe,
            model=mdl,
            device_name=d_name,
            device_os=os_ver,
            width=375,
            height=667,
            heap=56,
            time_zone=DEFAULT_TIME_ZONE,
            language=DEFAULT_LANGUAGE,
            user_language=DEFAULT_LANGUAGE,
            network=DEFAULT_NETWORK,
            operator="",
            jailbroken="0",
            total_disk_mb=60918,
            free_disk_mb=41200,
            fresh_install=1,
            iso_country_code=DEFAULT_ISO_COUNTRY,
            user_agent=DEFAULT_USER_AGENT,
            zcid=zcid,
            ckeyset=ckeyset,
            created_at_ms=ts_ms,
        )

    def rotate_zcid_and_ckeyset(self) -> None:
        ts_ms = current_time_ms()
        self.zcid = generate_zcid(self.advertising_id, self.model, ts_ms)
        self.ckeyset = generate_ckeyset()
        self.created_at_ms = ts_ms

    def base_params(self) -> dict[str, Any]:
        now_ms = round(time.time() * 1000.0)
        return {
            "type": ZALO_APP_TYPE,
            "distributor": ZALO_DISTRIBUTOR,
            "client_version": ZALO_APP_VER_INT,
            "width": self.width,
            "height": self.height,
            "heap": self.heap,
            "time_zone": self.time_zone,
            "language": self.language,
            "local_time": f"{now_ms:.6f}",
            "network": self.network,
            "operator": self.operator,
            "imei": self.advertising_id,
            "advertising_id": self.advertising_id,
            "jailbroken": self.jailbroken,
            "model": self.model,
            "device_name": self.device_name,
            "zcid": self.zcid,
            "device_identifier": self.device_identifier,
        }

    def add_new_protocol_params(self, params: dict[str, Any]) -> None:
        self.ckeyset = generate_ckeyset()
        params["ckeyset"] = self.ckeyset
        params["protover"] = ZALO_PROTO_VERSION

    def add_log_disk_params(self, params: dict[str, Any]) -> None:
        params["log_disk"] = json.dumps(
            {"total_MB": self.total_disk_mb, "free_MB": self.free_disk_mb},
            separators=(",", ":"),
        )

    def add_fresh_install_params(self, params: dict[str, Any]) -> None:
        params["fresh_install"] = self.fresh_install

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ZaloDeviceProfile":
        default_prof = cls.generate_new(data.get("model"), data.get("device_os"))
        merged = default_prof.to_dict()
        for k in merged:
            if k in data and data[k] is not None:
                merged[k] = data[k]
        return cls(**merged)
