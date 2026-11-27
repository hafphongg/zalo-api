import base64
import json
import random
import struct
import time
from typing import Any
import urllib.parse

from core.aes_primitives import (
    aes128_cbc_decrypt,
    encrypt_params,
    md5_hex,
)
from core.constants import (
    ZALO_API_KEY,
    ZALO_API_SECRET,
    ZALO_APP_TYPE,
    ZALO_APP_VER_INT,
    ZALO_HEADER_VERSION,
    ZALO_PARAM_VERSION,
)


def generate_ckeyset(rand_u32: int | None = None) -> str:
    if rand_u32 is None:
        rand_u32 = random.getrandbits(32)
    buf8 = struct.pack("<Q", rand_u32 & 0xFFFFFFFF)
    return base64.b64encode(buf8).decode("ascii")


def generate_sig(params: dict[str, Any], api_secret: str = ZALO_API_SECRET) -> str:
    sorted_keys = sorted(params.keys(), key=lambda k: (k.lower(), k))
    buf = "".join(f"{k}={params[k]}" for k in sorted_keys) + api_secret
    return md5_hex(buf.encode("utf-8"))


def encode_form_params(params: dict[str, Any]) -> str:
    return urllib.parse.urlencode(params)


def apply_api_security(
    inner_params: dict[str, Any],
    zcid: str,
    headers: dict[str, str] | None = None,
    api_key: str = ZALO_API_KEY,
    api_secret: str = ZALO_API_SECRET,
) -> tuple[dict[str, Any], dict[str, str]]:
    req_headers: dict[str, str] = dict(headers) if headers else {}
    working = dict(inner_params)

    now_ms = round(time.time() * 1000.0)
    working["client_type"] = ZALO_APP_TYPE
    working["client_version"] = ZALO_APP_VER_INT
    working["api_key"] = api_key
    working["v"] = ZALO_PARAM_VERSION
    working["error_code_fallback"] = "1"
    working["call_id"] = f"{now_ms:13.0f}"

    if working.get("encryptParams"):
        encrypted_hex = encrypt_params(working, zcid)
        zcid_no_prefix = zcid[2:] if zcid.startswith("1_") else zcid
        req_headers["zcid"] = zcid_no_prefix
        req_headers["v"] = ZALO_HEADER_VERSION
        req_headers["retry"] = "0"
        secured: dict[str, Any] = {
            "data": encrypted_hex,
            "encryptParams": "1",
            "api_key": api_key,
        }
        secured["sig"] = generate_sig(secured, api_secret)
        return secured, req_headers

    working["sig"] = generate_sig(working, api_secret)
    return working, req_headers


def decrypt_response_field(
    resp_dict: dict[str, Any],
    zcid: str,
    field_name: str = "identifier",
) -> dict[str, Any] | None:
    data_obj = resp_dict.get("data")
    if not isinstance(data_obj, dict):
        return None
    enc_hex = data_obj.get(field_name)
    if not isinstance(enc_hex, str) or not enc_hex:
        return None
    sub_key = zcid[:16].encode("utf-8")
    pt = aes128_cbc_decrypt(bytes.fromhex(enc_hex), sub_key, b"\x00" * 16)
    return json.loads(pt.decode("utf-8"))
