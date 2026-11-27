# Zalo iOS

Thư viện giao thức **Zalo iOS** dành cho cộng đồng, tổ chức trực tiếp theo từng thư mục chức năng tại root (`auth/`, `core/`, `device/`, `groups/`, `messaging/`, `protocol/`, `client.py`):
- **Đăng nhập bằng Số điện thoại & Mật khẩu** (tự động khởi tạo hồ sơ thiết bị iOS mới `ZAID`, `IMEI`, `ZCID`, `SSZ` hoặc nạp từ `.zalo_session.json`).
- **Xác minh bảo mật Chọn Bạn Bè Quen (`error_code: 2048`)**:
  - Tự động tải danh sách ứng viên bạn bè từ `/verify/v3/api/seq/get-question` vào `res["security_question"].candidates`.
  - Hỗ trợ xác nhận bạn bè qua `client.select_familiar_friends(selected_friend_ids, password=...)` bằng số thứ tự (`[1, 4, 10]`), tên hiển thị, hoặc mã `contact_id`.
- **Quản lý & Tải danh sách Group đã tham gia (`groups/`)**:
  - `client.get_joined_groups()`: Tải danh sách toàn bộ các Group đã tham gia (`https://group.api.zaloapp.com/group/list?`, tự động giải mã `isNoised` AES-256 `md5(uid + publicKey)`).
  - `client.get_group_info(group_id)` & `client.request_group_info_tcp(group_id)`: Lấy thông tin chi tiết Group, danh sách thành viên và quản trị viên (`https://group.api.zaloapp.com/group/info?` & TCP `Cmd 225/3`).
  - `client.fetch_group_messages(group_id)` / `client.request_group_history_messages(group_id)` / `client.request_group_recent_messages(group_id)`: Tải và hiển thị lịch sử tin nhắn trong Group (`Cmd 245/0` & `Cmd 1992/1`).
- **Lắng nghe tin nhắn thời gian thực (`@client.on_message`, `@client.on_group_message`)** qua `UXChatSocket` (`ProV21` AES-256-GCM + X25519 ECDH theo từng máy chủ trong `socketServers`).
- **Gửi tin nhắn & Reply (Trích dẫn / Quote tin nhắn)** cho cả hội thoại 1-1 (`Cmd 101` / `Cmd 113`) và Group (`Cmd 201` / `Cmd 207`).

---

## 1. Cài Đặt

```bash
git clone https://github.com/hafphongg/zalo-api.git
cd zalo-api
pip install -e .
```

---

## 2. Đăng Nhập Số Điện Thoại & Xác Minh Chọn Bạn Bè Quen

```python
from client import ZaloClient

client = ZaloClient(session_path=".zalo_session.json")

res = client.login_phone(
    phone_num="0912345678",
    password="MatKhauCuaBan",
)

if res["requires_friend_selection"]:
    challenge = res["security_question"]
    for idx, friend in enumerate(challenge.candidates, start=1):
        print(f"{idx}. {friend.title} | ID={friend.contact_id} | Avatar={friend.thumb_url}")

    verify_res = client.select_familiar_friends(
        selected_friend_ids=[1, 4, 10],
        password="MatKhauCuaBan",
    )

print("UID:", client.session.uid, "Has session_key:", bool(client.session.session_key))
```

---

## 3. Tải Danh Sách Group Đã Tham Gia, Hiển Thị Tin Nhắn, Nhắn Tin & Reply Trong Group

```python
from client import ZaloClient
from messaging.models import ZaloMessage

client = ZaloClient(session_path=".zalo_session.json")

joined_groups = client.get_joined_groups()
for grp in joined_groups:
    print(f"Group ID: {grp.group_id} | Tên: {grp.name} | Thành viên: {grp.total_members}")

if joined_groups:
    target_gid = joined_groups[0].group_id
    detail = client.get_group_info(target_gid)
    print(f"Chi tiết Group {detail.name}: {detail.total_members} thành viên")

    history_msgs = client.fetch_group_messages(target_gid, counter=20, wait_seconds=3.0)
    for m in history_msgs:
        print(f"[Lịch sử Group {m.to_id}] {m.from_uid} ({m.sender_name}): {m.text}")

    client.send_group_message(group_id=target_gid, text="Xin chào cả nhóm!")


@client.on_group_message
def handle_group_msg(msg: ZaloMessage) -> None:
    print(f"[Group {msg.to_id}] {msg.from_uid} ({msg.sender_name}): {msg.text}")
    if msg.quote:
        print(f"  -> Đang quote tin nhắn của {msg.quote.owner_id}: {msg.quote.msg}")

    if msg.text.strip().lower() == "!ping":
        msg.reply("Pong! Đã nhận và reply (quote) trực tiếp trong Group.")


client.listen(auto_ack=True)
```

---

## 4. Giấy Phép & Miễn Trừ Trách Nhiệm (License & Disclaimer)

- Dự án được phân phối dưới giấy phép **[MIT License](LICENSE)** (`Copyright (c) 2026 hafphongg`).
- Thư viện được xây dựng cho mục đích nghiên cứu kỹ thuật và học tập giao thức tương thích hệ thống. Tác giả không chịu trách nhiệm đối với bất kỳ hành vi sử dụng sai mục đích hoặc vi phạm điều khoản dịch vụ của bên thứ ba.
