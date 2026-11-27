from dataclasses import dataclass, field
from typing import Any
import urllib.parse
import requests


@dataclass
class ZaloFriendCandidate:
    contact_id: str
    title: str = ""
    thumb_url: str = ""
    phone_number: str = ""
    raw_data: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, item: dict[str, Any]) -> "ZaloFriendCandidate":
        cid = str(
            item.get("value")
            or item.get("contactId")
            or item.get("uid")
            or item.get("id")
            or ""
        )
        return cls(
            contact_id=cid,
            title=str(
                item.get("title")
                or item.get("displayName")
                or item.get("dName")
                or ""
            ),
            thumb_url=str(item.get("thumb") or item.get("avatar") or ""),
            phone_number=str(item.get("phone_number") or item.get("phone") or ""),
            raw_data=item,
        )


@dataclass
class ZaloSecurityQuestionChallenge:
    phone_num: str
    pwd_token: str = ""
    question_type: int = 1
    answer_type: int = 1
    layout_type: int = 0
    choice_count: int = 3
    content: str = ""
    secure_url: str = ""
    session_token: str = ""
    candidates: list[ZaloFriendCandidate] = field(default_factory=list)
    raw_data: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_login_data(
        cls,
        phone_num: str,
        data_obj: dict[str, Any],
    ) -> "ZaloSecurityQuestionChallenge | None":
        if not isinstance(data_obj, dict):
            return None
        q_dict = data_obj.get("question")
        pwd_tok = str(data_obj.get("pwd_token") or data_obj.get("token") or "")
        sec_url = str(data_obj.get("secure_url") or data_obj.get("secureUrl") or "")
        sess_tok = str(
            data_obj.get("session_token") or data_obj.get("sessionToken") or ""
        )
        if not isinstance(q_dict, dict) and not sec_url:
            return None

        q_node = q_dict if isinstance(q_dict, dict) else {}
        q_type = int(
            q_node.get("question_type")
            or data_obj.get("question_type")
            or (3 if sec_url else 1)
        )
        a_type = int(q_node.get("answer_type") or data_obj.get("answer_type") or 1)
        l_type = int(q_node.get("layout_type") or 0)
        c_count = int(q_node.get("choice") or q_node.get("num_choice") or 3)
        content_txt = str(q_node.get("content") or data_obj.get("message") or "")

        cands: list[ZaloFriendCandidate] = []
        raw_qs = (
            q_node.get("questions")
            or q_node.get("choices")
            or data_obj.get("questions")
            or data_obj.get("choices")
            or []
        )
        if isinstance(raw_qs, list):
            for entry in raw_qs:
                if isinstance(entry, dict):
                    cands.append(ZaloFriendCandidate.from_dict(entry))

        return cls(
            phone_num=phone_num,
            pwd_token=pwd_tok,
            question_type=q_type,
            answer_type=a_type,
            layout_type=l_type,
            choice_count=c_count,
            content=content_txt,
            secure_url=sec_url,
            session_token=sess_tok,
            candidates=cands,
            raw_data=data_obj,
        )


def extract_seq_session_from_url(secure_url: str) -> tuple[str, str]:
    parsed = urllib.parse.urlparse(secure_url)
    qs = urllib.parse.parse_qs(parsed.query)
    seq_session = (qs.get("session") or [""])[0]
    return parsed.netloc, seq_session


def prepare_verification_cookies(
    http_session: requests.Session,
    host: str,
    secure_url: str,
    session_token: str,
) -> None:
    if host and session_token:
        http_session.cookies.set("zacc_session", session_token, domain=host, path="/")
    if host and secure_url:
        http_session.cookies.set("zlink3rd", secure_url, domain=host, path="/")


def fetch_h5_friend_question(
    http_session: requests.Session,
    secure_url: str,
    session_token: str,
    user_agent: str,
    timeout: float = 12.0,
) -> dict[str, Any]:
    host, seq_session = extract_seq_session_from_url(secure_url)
    if not host or not seq_session:
        return {}
    prepare_verification_cookies(http_session, host, secure_url, session_token)
    headers = {
        "User-Agent": user_agent,
        "Referer": secure_url,
    }
    check_url = f"https://{host}/verify/v3/api/check-session"
    http_session.post(
        check_url,
        data={"session": seq_session},
        headers=headers,
        timeout=timeout,
    )
    q_url = f"https://{host}/verify/v3/api/seq/get-question"
    q_resp = http_session.post(
        q_url,
        data={"session": seq_session},
        headers=headers,
        timeout=timeout,
    )
    q_resp.raise_for_status()
    return q_resp.json()


def resolve_selected_friend_values(
    selected_items: list[str | int],
    candidates: list[ZaloFriendCandidate],
) -> list[str]:
    resolved: list[str] = []
    by_id = {str(c.contact_id): str(c.contact_id) for c in candidates if c.contact_id}
    by_title = {
        str(c.title).strip().lower(): str(c.contact_id)
        for c in candidates
        if c.title and c.contact_id
    }
    for item in selected_items:
        s_val = str(item).strip()
        if not s_val:
            continue
        if s_val in by_id:
            resolved.append(by_id[s_val])
        elif s_val.isdigit() and 1 <= int(s_val) <= len(candidates):
            resolved.append(str(candidates[int(s_val) - 1].contact_id))
        elif s_val.lower() in by_title:
            resolved.append(by_title[s_val.lower()])
        else:
            resolved.append(s_val)
    return resolved


def submit_h5_friend_answers(
    http_session: requests.Session,
    secure_url: str,
    session_token: str,
    question_type: int | str,
    answer_values: list[str],
    user_agent: str,
    timeout: float = 12.0,
) -> dict[str, Any]:
    host, seq_session = extract_seq_session_from_url(secure_url)
    prepare_verification_cookies(http_session, host, secure_url, session_token)
    ans_url = f"https://{host}/verify/v3/api/seq/answer"
    resp = http_session.post(
        ans_url,
        data={
            "session": seq_session,
            "question_type": str(question_type),
            "answers": ",".join(answer_values),
        },
        headers={
            "User-Agent": user_agent,
            "Referer": secure_url,
        },
        timeout=timeout,
    )
    resp.raise_for_status()
    return resp.json()
