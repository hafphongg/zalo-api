from typing import Any
import requests

from auth.friend_verify import (
    ZaloFriendCandidate,
    ZaloSecurityQuestionChallenge,
    fetch_h5_friend_question,
    resolve_selected_friend_values,
    submit_h5_friend_answers,
)
from core.aes_primitives import encrypt_password, encrypt_token
from core.constants import (
    HOST_REGISTER,
    build_https_url,
)
from core.signature import (
    apply_api_security,
    decrypt_response_field,
    encode_form_params,
)
from device.session_store import ZaloSession


def format_e164_phone(phone_number: str, country_code_prefix: str = "84") -> str:
    cleaned = str(phone_number).strip().lower()
    if cleaned.startswith("+"):
        return cleaned
    digits = "".join(ch for ch in cleaned if ch.isdigit())
    if digits.startswith("0") and len(digits) >= 10:
        return f"+{country_code_prefix}{digits[1:]}"
    if digits.startswith(country_code_prefix):
        return f"+{digits}"
    return f"+{country_code_prefix}{digits}"


def normalize_vietnam_phone(phone_num: str) -> str:
    return format_e164_phone(phone_num)


class ZaloPhoneAuthClient:
    def __init__(self, session: ZaloSession, timeout: float = 20.0) -> None:
        self.session = session
        self.timeout = timeout
        self.http = requests.Session()
        self.last_challenge: ZaloSecurityQuestionChallenge | None = None

    def send_signed_request(
        self,
        host: str,
        path: str,
        inner_params: dict[str, Any],
        method: str = "POST",
    ) -> dict[str, Any]:
        secured_params, extra_headers = apply_api_security(
            inner_params=inner_params,
            zcid=self.session.device.zcid,
        )
        qs = encode_form_params(secured_params)
        url = build_https_url(host, path)
        headers = {
            "User-Agent": self.session.device.user_agent,
            "Accept": f"*{chr(47)}*",
            "Accept-Language": "vi-VN,vi;q=0.9",
            "Accept-Encoding": "gzip",
        }
        headers.update(extra_headers)
        if self.session.session_key:
            headers["Session-Key"] = self.session.session_key

        if method.upper() == "GET":
            full_url = f"{url}{qs}" if url.endswith("?") else f"{url}?{qs}"
            resp = self.http.get(full_url, headers=headers, timeout=self.timeout)
        else:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            resp = self.http.post(
                url,
                data=qs.encode("utf-8"),
                headers=headers,
                timeout=self.timeout,
            )
        resp.raise_for_status()
        parsed = resp.json()
        return self.parse_and_decrypt_response(parsed)

    def parse_and_decrypt_response(self, resp_json: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(resp_json, dict):
            return resp_json
        out = dict(resp_json)
        data = out.get("data")
        if isinstance(data, dict):
            data_copy = dict(data)
            try:
                simple_info = decrypt_response_field(
                    out,
                    self.session.device.zcid,
                    "identifier",
                )
                if simple_info is not None:
                    data_copy["simpleInfo"] = simple_info
            except Exception:
                pass
            try:
                zotp_info = decrypt_response_field(
                    out,
                    self.session.device.zcid,
                    "zotp",
                )
                if zotp_info is not None:
                    data_copy["zotp"] = zotp_info
            except Exception:
                pass
            out["data"] = data_copy
        return out

    def verify_client_info(
        self,
        phone_num: str,
        iso_country_code: str = "VN",
        captcha: str = "",
        captcha_token: str = "",
    ) -> dict[str, Any]:
        e164_phone = format_e164_phone(phone_num)
        params = self.session.device.base_params()
        params["phone_num"] = e164_phone
        params["captcha_value"] = captcha
        params["captcha_token"] = captcha_token
        params["iso_country_code"] = iso_country_code
        params["user_language"] = self.session.device.user_language
        params["source_action"] = 0
        params["source_switch"] = 0
        self.session.device.add_fresh_install_params(params)
        return self.send_signed_request(
            HOST_REGISTER,
            "/api/register/verifyClientInfo?",
            params,
            method="POST",
        )

    def get_keyset(self, login_uid: str | int | None = None) -> dict[str, Any]:
        uid_str = str(login_uid or self.session.uid or "")
        params = self.session.device.base_params()
        params["user_language"] = self.session.device.user_language
        params["login_uid"] = uid_str
        params["encryptParams"] = True
        res = self.send_signed_request(
            HOST_REGISTER,
            "/api/helper/getKeySet?",
            params,
            method="POST",
        )
        data_obj = res.get("data")
        if isinstance(data_obj, dict):
            self.session.apply_zauinfo(data_obj)
        return res

    def active_password_with_question(
        self,
        phone_num: str,
        raw_password: str | None = None,
        pwd_token: str = "",
        question_type: str = "",
        answer_type: str = "",
        answer_value: str = "",
        captcha_value: str | None = None,
        captcha_token: str | None = None,
        iso_country_code: str = "VN",
    ) -> dict[str, Any]:
        e164_phone = format_e164_phone(phone_num)
        params = self.session.device.base_params()
        params["user_language"] = self.session.device.user_language
        self.session.device.add_new_protocol_params(params)
        self.session.device.add_log_disk_params(params)
        params["iso_country_code"] = iso_country_code
        params["checkActiveCode"] = 1
        if raw_password:
            params["password"] = encrypt_password(e164_phone, raw_password)
        else:
            params["pwd_token"] = pwd_token
        if pwd_token and "pwd_token" not in params:
            params["pwd_token"] = pwd_token
        params["phone_num"] = e164_phone
        if captcha_value is not None:
            params["captcha_value"] = captcha_value
            params["captcha_token"] = captcha_token or ""
        params["question_type"] = str(question_type) if question_type else ""
        params["answer_type"] = str(answer_type) if answer_type else ""
        params["answer_value"] = str(answer_value) if answer_value else ""
        params["inc_p"] = "1"
        params["encryptParams"] = True
        params["source_action"] = 0
        params["source_switch"] = 0
        self.session.device.add_fresh_install_params(params)
        return self.send_signed_request(
            HOST_REGISTER,
            "/api/register/activePasswordWithQuestion?",
            params,
            method="POST",
        )

    def active_account_by_password(
        self,
        phone_num: str,
        raw_password: str,
        activation_type: int = 0,
        iso_country_code: str = "VN",
        captcha: str | None = None,
        captcha_token: str | None = None,
    ) -> dict[str, Any]:
        e164_phone = format_e164_phone(phone_num)
        params = self.session.device.base_params()
        params["user_language"] = self.session.device.user_language
        self.session.device.add_new_protocol_params(params)
        params["iso_country_code"] = iso_country_code
        params["phone_num"] = e164_phone
        params["password"] = encrypt_password(e164_phone, raw_password)
        params["activation_type"] = activation_type
        if captcha:
            params["captcha"] = captcha
        if captcha_token:
            params["captcha_token"] = captcha_token
        params["encryptParams"] = True
        params["source_action"] = 0
        params["source_switch"] = 0
        params["inc_p"] = "1"
        self.session.device.add_log_disk_params(params)
        self.session.device.add_fresh_install_params(params)
        return self.send_signed_request(
            HOST_REGISTER,
            "/api/register/activeAccountByPassword?",
            params,
            method="GET",
        )

    def verify_account_with_token(
        self,
        phone_num: str,
        raw_password: str,
        verification_token: str,
        pwd_token: str = "",
        iso_country_code: str = "VN",
    ) -> dict[str, Any]:
        e164_phone = format_e164_phone(phone_num)
        params = self.session.device.base_params()
        params["user_language"] = self.session.device.user_language
        self.session.device.add_new_protocol_params(params)
        params["checkActiveCode"] = 1
        params["password"] = encrypt_password(e164_phone, raw_password)
        params["phone_num"] = e164_phone
        params["iso_country_code"] = iso_country_code
        params["verificationToken"] = verification_token
        if pwd_token:
            params["pwd_token"] = pwd_token
        params["encryptParams"] = True
        params["source_action"] = 0
        params["source_switch"] = 0
        params["inc_p"] = "1"
        self.session.device.add_fresh_install_params(params)
        return self.send_signed_request(
            HOST_REGISTER,
            "/api/register/verifyAccount?",
            params,
            method="GET",
        )

    def answer_friend_security_question(
        self,
        selected_friend_ids: list[str | int],
        phone_num: str | None = None,
        raw_password: str | None = None,
        pwd_token: str | None = None,
        question_type: int | str | None = None,
        answer_type: int | str | None = None,
        captcha_value: str | None = None,
        captcha_token: str | None = None,
        save_path: str | None = None,
    ) -> dict[str, Any]:
        chal = self.last_challenge
        target_phone = format_e164_phone(
            phone_num or (chal.phone_num if chal else self.session.phone_num)
        )
        p_tok = pwd_token if pwd_token is not None else (chal.pwd_token if chal else "")
        q_type = (
            str(question_type)
            if question_type is not None
            else str(chal.question_type if chal else 1)
        )
        resolved = resolve_selected_friend_values(
            selected_friend_ids,
            chal.candidates if chal else [],
        )
        if chal and chal.secure_url and chal.session_token:
            h5_res = submit_h5_friend_answers(
                http_session=self.http,
                secure_url=chal.secure_url,
                session_token=chal.session_token,
                question_type=q_type,
                answer_values=resolved,
                user_agent=self.session.device.user_agent,
                timeout=self.timeout,
            )
            v_tok = str((h5_res.get("data") or {}).get("access_token") or "")
            if v_tok and raw_password:
                v_res = self.verify_account_with_token(
                    phone_num=target_phone,
                    raw_password=raw_password,
                    verification_token=v_tok,
                    pwd_token=p_tok,
                )
                return self._finalize_password_step_response(
                    e164_phone=target_phone,
                    raw_password=raw_password,
                    verify_res=h5_res,
                    step1_res=v_res,
                    save_path=save_path,
                )
            return h5_res
        a_type = (
            str(answer_type)
            if answer_type is not None
            else str(chal.answer_type if chal else 1)
        )
        ans_val = ",".join(resolved)
        step1_res = self.active_password_with_question(
            phone_num=target_phone,
            raw_password=raw_password,
            pwd_token=p_tok,
            question_type=q_type,
            answer_type=a_type,
            answer_value=ans_val,
            captcha_value=captcha_value,
            captcha_token=captcha_token,
        )
        return self._finalize_password_step_response(
            e164_phone=target_phone,
            raw_password=raw_password,
            verify_res=None,
            step1_res=step1_res,
            save_path=save_path,
        )

    def login_with_phone_and_password(
        self,
        phone_num: str,
        password: str,
        use_backup_salt: bool = False,
        save_path: str | None = None,
    ) -> dict[str, Any]:
        _ = use_backup_salt
        e164_phone = format_e164_phone(phone_num)
        self.session.phone_num = e164_phone
        verify_res = self.verify_client_info(e164_phone)
        step1_res = self.active_password_with_question(
            phone_num=e164_phone,
            raw_password=password,
        )
        return self._finalize_password_step_response(
            e164_phone=e164_phone,
            raw_password=password,
            verify_res=verify_res,
            step1_res=step1_res,
            save_path=save_path,
        )

    def _finalize_password_step_response(
        self,
        e164_phone: str,
        raw_password: str | None,
        verify_res: dict[str, Any] | None,
        step1_res: dict[str, Any],
        save_path: str | None,
    ) -> dict[str, Any]:
        step2_res = None
        challenge_obj = None
        data1 = step1_res.get("data")
        if isinstance(data1, dict):
            self.session.apply_zauinfo(data1)
            challenge_obj = ZaloSecurityQuestionChallenge.from_login_data(
                e164_phone,
                data1,
            )
            if challenge_obj is not None:
                if (
                    challenge_obj.secure_url
                    and challenge_obj.session_token
                    and not challenge_obj.candidates
                ):
                    try:
                        q_json = fetch_h5_friend_question(
                            http_session=self.http,
                            secure_url=challenge_obj.secure_url,
                            session_token=challenge_obj.session_token,
                            user_agent=self.session.device.user_agent,
                            timeout=self.timeout,
                        )
                        q_data = q_json.get("data") or {}
                        if q_data.get("question_type"):
                            challenge_obj.question_type = int(q_data["question_type"])
                        for entry in q_data.get("choices") or []:
                            if isinstance(entry, dict):
                                challenge_obj.candidates.append(
                                    ZaloFriendCandidate.from_dict(entry)
                                )
                    except Exception:
                        pass
                self.last_challenge = challenge_obj

            pw_tok = str(
                data1.get("password_token")
                or data1.get("pwd_token")
                or data1.get("token")
                or ""
            )
            if pw_tok:
                self.session.encrypted_password_token = encrypt_token(pw_tok)
            if (
                not self.session.session_key
                and challenge_obj is None
                and raw_password
                and step1_res.get("error_code") == 0
            ):
                try:
                    step2_res = self.active_account_by_password(
                        e164_phone,
                        raw_password,
                    )
                    data2 = step2_res.get("data")
                    if isinstance(data2, dict):
                        self.session.apply_zauinfo(data2)
                except Exception:
                    pass
        if save_path:
            self.session.save_to_file(save_path)
        return {
            "phone_num": e164_phone,
            "uid": self.session.uid,
            "display_name": self.session.display_name,
            "has_session_key": bool(self.session.session_key),
            "requires_friend_selection": challenge_obj is not None,
            "security_question": challenge_obj,
            "verify_client_info": verify_res,
            "step1_active_password": step1_res,
            "step2_active_account": step2_res,
        }
