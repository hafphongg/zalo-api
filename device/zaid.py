import base64
from dataclasses import dataclass
import json
import os
import time
import urllib.parse
import urllib.request
import uuid

from core.aes_primitives import md5_hex
from core.constants import (
    DEFAULT_USER_AGENT,
    HOST_CENTRALIZED,
    ZALO_APP_VER,
    build_https_url,
)

ZDK_CENTRALIZE_SECRET = f"@{chr(35)}centralize{chr(35)}@"


def _fallback_synthetic_ssz_token() -> str:
    rnd = base64.urlsafe_b64encode(os.urandom(64)).decode("ascii").rstrip("=")
    return f"2001.SSZ-{rnd}.1"


@dataclass
class ZaidBundle:
    advertising_id: str
    installation_id: str
    zdk_self_id: str
    zaid_for_device: str
    ssz_device_token: str
    user_devices_pipe: str


def generate_uppercase_uuid_v4() -> str:
    return str(uuid.uuid4()).upper()


def compute_zdk_sig(params: dict[str, str], secret_key: str = ZDK_CENTRALIZE_SECRET) -> str:
    pairs = [f"{k}={params[k]}" for k in params]
    pairs.sort()
    raw = "".join(pairs) + secret_key
    return md5_hex(raw.encode("utf-8"))


def fetch_server_ssz_device_token(
    advertising_id: str,
    hw_model: str = "iPhone10,4",
    os_version: str = "16.7.16",
    timeout: float = 8.0,
) -> str:
    ts_ms = str(round(time.time() * 1000.0))
    device_json = json.dumps(
        {"mod": hw_model, "dId": advertising_id},
        separators=(",", ":"),
    )
    tracking_json = json.dumps(
        {
            "adId": advertising_id,
            "bId": "vn.com.vng.zalo",
            "mnft": "Apple",
            "dev_type": "iPhone",
            "av": ZALO_APP_VER,
            "mod": hw_model,
            "dId": advertising_id,
            "dIdType": "advertiserId",
            "sId": "",
            "lang": "vi",
            "tz": "+0700",
            "ss": "375x667",
            "dpi": "326",
            "osv": os_version,
            "sdkv": "4.3.0730",
            "an": "Zalo",
        },
        separators=(",", ":"),
    )
    sig_params = {
        "pl": "ios",
        "ts": ts_ms,
        "device": device_json,
        "data": tracking_json,
        "appId": "",
        "viewer": "",
        "sdkId": "",
    }
    sig = compute_zdk_sig(sig_params, ZDK_CENTRALIZE_SECRET)
    body_parts = [
        "pl=ios",
        f"device={urllib.parse.quote(device_json, safe='')}",
        f"data={urllib.parse.quote(tracking_json, safe='')}",
        "appId=",
        "viewer=",
        f"ts={urllib.parse.quote(ts_ms, safe='')}",
        f"sig={urllib.parse.quote(sig, safe='')}",
        "sdkId=",
    ]
    body_bytes = "&".join(body_parts).encode("utf-8")
    url = build_https_url(HOST_CENTRALIZED, "/id/mobile/ios")
    req = urllib.request.Request(
        url,
        data=body_bytes,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": DEFAULT_USER_AGENT,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            parsed = json.loads(resp.read().decode("utf-8", errors="replace"))
        data_node = parsed.get("data")
        if isinstance(data_node, dict) and data_node.get("deviceId"):
            return str(data_node["deviceId"])
    except Exception:
        pass
    return _fallback_synthetic_ssz_token()


def generate_new_zaid_bundle(
    advertising_id: str | None = None,
    ssz_device_token: str | None = None,
    request_live_token: bool = True,
) -> ZaidBundle:
    adv_id = advertising_id or generate_uppercase_uuid_v4()
    inst_id = generate_uppercase_uuid_v4()
    zdk_self = f"_{adv_id}"
    zaid_dev = f"{adv_id}_{inst_id}"
    if ssz_device_token:
        ssz_primary = ssz_device_token
    elif request_live_token:
        ssz_primary = fetch_server_ssz_device_token(adv_id)
    else:
        ssz_primary = _fallback_synthetic_ssz_token()
    return ZaidBundle(
        advertising_id=adv_id,
        installation_id=inst_id,
        zdk_self_id=zdk_self,
        zaid_for_device=zaid_dev,
        ssz_device_token=ssz_primary,
        user_devices_pipe=ssz_primary,
    )
