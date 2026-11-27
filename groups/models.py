from dataclasses import dataclass, field
from typing import Any


@dataclass
class ZaloGroupMember:
    uid: int
    display_name: str = ""
    avatar_url: str = ""
    role: int = 0


@dataclass
class ZaloGroupInfo:
    group_id: int
    name: str = ""
    creator_id: int = 0
    total_member: int = 0
    avatar_url: str = ""
    admin_ids: list[int] = field(default_factory=list)
    member_ids: list[int] = field(default_factory=list)
    members: list[ZaloGroupMember] = field(default_factory=list)
    raw_data: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_server_dict(cls, data: dict[str, Any]) -> "ZaloGroupInfo":
        gid = int(
            data.get("groupId")
            or data.get("group_id")
            or data.get("grid")
            or data.get("id")
            or 0
        )
        name = str(data.get("name") or data.get("groupName") or "")
        creator = int(data.get("creatorId") or data.get("creator_id") or 0)
        avt = str(data.get("avt") or data.get("avatar") or "")

        admins: list[int] = []
        raw_admins = data.get("adminIds") or data.get("admins") or []
        if isinstance(raw_admins, list):
            for a in raw_admins:
                if str(a).isdigit():
                    admins.append(int(a))

        member_ids: list[int] = []
        members: list[ZaloGroupMember] = []
        raw_members = (
            data.get("memberIds")
            or data.get("members")
            or data.get("currentMems")
            or []
        )
        if isinstance(raw_members, list):
            for m in raw_members:
                if isinstance(m, dict):
                    m_uid = int(m.get("id") or m.get("uid") or m.get("userId") or 0)
                    if m_uid > 0:
                        member_ids.append(m_uid)
                        members.append(
                            ZaloGroupMember(
                                uid=m_uid,
                                display_name=str(
                                    m.get("dName") or m.get("displayName") or ""
                                ),
                                avatar_url=str(m.get("avatar") or m.get("avt") or ""),
                                role=int(m.get("role") or 0),
                            )
                        )
                elif str(m).isdigit():
                    m_uid = int(m)
                    member_ids.append(m_uid)

        total = int(
            data.get("totalMembers")
            or data.get("totalMember")
            or data.get("total_member")
            or len(member_ids)
        )
        return cls(
            group_id=gid,
            name=name,
            creator_id=creator,
            total_member=total,
            avatar_url=avt,
            admin_ids=admins,
            member_ids=member_ids,
            members=members,
            raw_data=data,
        )

    @property
    def total_members(self) -> int:
        return self.total_member
