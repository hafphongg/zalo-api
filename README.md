# Zalo iOS

[![Telegram Community](https://img.shields.io/badge/Telegram-TechPlus%20Community-E53935?style=flat-square&logo=telegram&logoColor=white&labelColor=26A5E4)](https://t.me/techpluscommunity)

Thư viện hỗ trợ tự động hóa và quản lý tin nhắn **Zalo iOS** dành cho cộng đồng, tổ chức trực tiếp theo từng thư mục chức năng (`auth/`, `core/`, `device/`, `groups/`, `messaging/`, `protocol/`, `client.py`):
- **Đăng nhập Số điện thoại & Mật khẩu**: Hỗ trợ đăng nhập nhanh và lưu/nạp phiên làm việc qua file `.zalo_session.json`.
- **Xác nhận Chọn Bạn Bè Quen**: Tự động tải danh sách ứng viên bạn bè khi đăng nhập thiết bị mới và xác nhận dễ dàng qua `client.select_familiar_friends(...)`.
- **Quản lý & Xem danh sách Nhóm đã tham gia (`groups/`)**:
  - `client.get_joined_groups()`: Lấy danh sách toàn bộ các nhóm đã tham gia.
  - `client.get_group_info(group_id)`: Lấy thông tin chi tiết nhóm và số lượng thành viên.
  - `client.fetch_group_messages(group_id)`: Tải và hiển thị lịch sử trò chuyện trong nhóm.
- **Nhận, Gửi & Trả lời tin nhắn trực tiếp (`messaging/`)**:
  - Lắng nghe tin nhắn mới theo thời gian thực qua `@client.on_message` và `@client.on_group_message`.
  - Hỗ trợ gửi tin nhắn và trả lời trích dẫn (`msg.reply(...)`) cho cả hội thoại cá nhân và nhóm.

---

## 1. Cài Đặt

```bash
git clone https://github.com/hafphongg/zalo-api.git
cd zalo-api
pip install -e .
```

---

## 2. Đăng Nhập Số Điện Thoại & Chọn Bạn Bè Quen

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
        print(f"{idx}. {friend.title} | Avatar={friend.thumb_url}")

    client.select_familiar_friends(
        selected_friend_ids=[1, 4, 10],
        password="MatKhauCuaBan",
    )

print("UID:", client.session.uid, "Đã đăng nhập:", bool(client.session.session_key))
```

---

## 3. Xem Danh Sách Nhóm, Lắng Nghe & Trả Lời Tin Nhắn

```python
from client import ZaloClient
from messaging.models import ZaloMessage

client = ZaloClient(session_path=".zalo_session.json")

joined_groups = client.get_joined_groups()
for grp in joined_groups:
    print(f"Group ID: {grp.group_id} | Tên: {grp.name} | Thành viên: {grp.total_members}")

if joined_groups:
    target_gid = joined_groups[0].group_id
    history_msgs = client.fetch_group_messages(target_gid, counter=20, wait_seconds=3.0)
    for m in history_msgs:
        print(f"[Nhóm {m.to_id}] {m.sender_name}: {m.text}")

    client.send_group_message(group_id=target_gid, text="Xin chào cả nhóm!")


@client.on_group_message
def on_message(msg: ZaloMessage) -> None:
    print(f"[Nhóm {msg.to_id}] {msg.sender_name}: {msg.text}")
    if msg.text.strip().lower() == "!ping":
        msg.reply("Pong! Phản hồi từ Zalo iOS.")


client.listen(auto_ack=True)
```

---

## 4. Cộng Đồng Hỗ Trợ

- **Telegram**: [TechPlus Community](https://t.me/techpluscommunity) (`https://t.me/techpluscommunity`)

---

## 5. Giấy Phép & Miễn Trừ Trách Nhiệm (License & Disclaimer)

- Dự án được phân phối dưới giấy phép **[MIT License](LICENSE)** (`Copyright (c) 2026 hafphongg`).
- Thư viện được xây dựng cho mục đích học tập và tự động hóa cá nhân. Tác giả không chịu trách nhiệm đối với bất kỳ hành vi sử dụng sai mục đích hoặc vi phạm điều khoản dịch vụ của bên thứ ba.
