import hashlib
import json
import struct
from typing import Any
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from core.constants import (
    PWD_KEY_PREFIX,
    TOKEN_RAW_KEY,
    XOR_TYPE2_DEFAULT_KEY,
    ZCID_AES256_KEY,
)


def md5_hex(data: bytes) -> str:
    return hashlib.md5(data).hexdigest().lower()


def aes128_ecb_encrypt(plaintext: bytes, key16: bytes) -> bytes:
    k = key16[:16].ljust(16, b"\x00")
    cipher = AES.new(k, AES.MODE_ECB)
    return cipher.encrypt(pad(plaintext, 16))


def aes128_ecb_decrypt(ciphertext: bytes, key16: bytes) -> bytes:
    k = key16[:16].ljust(16, b"\x00")
    cipher = AES.new(k, AES.MODE_ECB)
    return unpad(cipher.decrypt(ciphertext), 16)


def aes128_cbc_encrypt(plaintext: bytes, key16: bytes, iv16: bytes = b"\x00" * 16) -> bytes:
    k = key16[:16].ljust(16, b"\x00")
    cipher = AES.new(k, AES.MODE_CBC, iv16[:16])
    return cipher.encrypt(pad(plaintext, 16))


def aes128_cbc_decrypt(ciphertext: bytes, key16: bytes, iv16: bytes = b"\x00" * 16) -> bytes:
    k = key16[:16].ljust(16, b"\x00")
    cipher = AES.new(k, AES.MODE_CBC, iv16[:16])
    return unpad(cipher.decrypt(ciphertext), 16)


def aes256_cbc_encrypt(plaintext: bytes, key32: bytes, iv16: bytes = b"\x00" * 16) -> bytes:
    k = key32[:32].ljust(32, b"\x00")
    cipher = AES.new(k, AES.MODE_CBC, iv16[:16])
    return cipher.encrypt(pad(plaintext, 16))


def aes256_cbc_decrypt(ciphertext: bytes, key32: bytes, iv16: bytes = b"\x00" * 16) -> bytes:
    k = key32[:32].ljust(32, b"\x00")
    cipher = AES.new(k, AES.MODE_CBC, iv16[:16])
    return unpad(cipher.decrypt(ciphertext), 16)


def xor_cipher_type2_http(data: bytes, key_bytes: bytes) -> bytes:
    if not key_bytes:
        return data
    klen = len(key_bytes)
    return bytes(data[i] ^ key_bytes[i % klen] for i in range(len(data)))


def xor_cipher_type2_tcp(data: bytes, base_key: bytes, seq_or_len: int, uid: int) -> bytes:
    key = base_key if base_key else XOR_TYPE2_DEFAULT_KEY
    b_seq = struct.pack("<I", seq_or_len & 0xFFFFFFFF)
    b_uid = struct.pack("<I", uid & 0xFFFFFFFF)
    k1 = bytes(key[i] ^ b_seq[i & 3] for i in range(len(key)))
    k2 = bytes(k1[i] ^ b_uid[i & 3] for i in range(len(k1)))
    klen = len(k2)
    return bytes(data[i] ^ k2[i % klen] for i in range(len(data)))


def generate_zcid(uuid_str: str, model_str: str, timestamp_ms: int) -> str:
    plain = f"{uuid_str},{model_str},{int(timestamp_ms):13d}".encode("utf-8")
    ct = aes256_cbc_encrypt(plain, ZCID_AES256_KEY)
    return "1_" + ct.hex().upper()


def decrypt_zcid(zcid: str) -> str:
    hex_part = zcid[2:] if zcid.startswith("1_") else zcid
    ct = bytes.fromhex(hex_part)
    return aes256_cbc_decrypt(ct, ZCID_AES256_KEY).decode("utf-8")


def substring_even_odd(s: str, odd: bool) -> str:
    out: list[str] = []
    if odd:
        for i in range(len(s) - 1, -1, -1):
            if (i & 1) != 0:
                out.append(s[i])
                if len(out) == 16:
                    break
    else:
        for i in range(0, len(s), 2):
            out.append(s[i])
            if len(out) == 16:
                break
    return "".join(out)


def derive_params_aes256_key(zcid: str) -> bytes:
    raw_zcid = zcid[2:] if zcid.startswith("1_") else zcid
    even_part = substring_even_odd(raw_zcid, odd=False)
    odd_part = substring_even_odd(raw_zcid, odd=True)
    return f"{even_part}{odd_part}".encode("utf-8")[:32]


def encrypt_params(params: dict[str, Any], zcid: str) -> str:
    key32 = derive_params_aes256_key(zcid)
    json_str = json.dumps(params, separators=(",", ":"), ensure_ascii=False)
    ct = aes256_cbc_encrypt(json_str.encode("utf-8"), key32)
    return ct.hex().upper()


def decrypt_params(encrypted_hex: str, zcid: str) -> dict[str, Any]:
    key32 = derive_params_aes256_key(zcid)
    pt = aes256_cbc_decrypt(bytes.fromhex(encrypted_hex), key32)
    return json.loads(pt.decode("utf-8"))


def encrypt_with_zalo_aes_key(raw_key: str, value: str) -> str:
    digest = md5_hex(raw_key.encode("utf-8"))
    sub_key = digest[5:21].encode("utf-8")
    ct = aes128_ecb_encrypt(value.encode("utf-8"), sub_key)
    return ct.hex().upper()


def decrypt_with_zalo_aes_key(raw_key: str, encrypted_hex: str) -> str:
    digest = md5_hex(raw_key.encode("utf-8"))
    sub_key = digest[5:21].encode("utf-8")
    pt = aes128_ecb_decrypt(bytes.fromhex(encrypted_hex), sub_key)
    return pt.decode("utf-8")


def encrypt_password(phone_for_key: str, plain_password: str) -> str:
    raw_key = f"{PWD_KEY_PREFIX}{phone_for_key.lower()}"
    return encrypt_with_zalo_aes_key(raw_key, plain_password)


def decrypt_password(phone_for_key: str, encrypted_hex: str) -> str:
    raw_key = f"{PWD_KEY_PREFIX}{phone_for_key.lower()}"
    return decrypt_with_zalo_aes_key(raw_key, encrypted_hex)


def encrypt_token(token_str: str) -> str:
    return encrypt_with_zalo_aes_key(TOKEN_RAW_KEY, token_str)


def decrypt_token(encrypted_hex: str) -> str:
    return decrypt_with_zalo_aes_key(TOKEN_RAW_KEY, encrypted_hex)
