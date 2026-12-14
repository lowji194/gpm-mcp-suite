# GPM MCP Suite

Bộ giải pháp hoàn chỉnh gồm **GPM OAuth 2.1 + Admin MCP Gateway** (66 tool Playwright/CDP + 21 tool GPMLogin MCP = **87 tools**), **GPMLogin CDP Close & Status Proxy**, **Client Bridge** cho Selenium/FPlus và **Stdio MCP Bridge** cho Antigravity/Cursor/Claude.

![GPM MCP Suite Architecture](docs/architecture.png)

## Kiến trúc tổng quan

1. **`proxy/` — `GPMLoginCDPCloseProxy` (`127.0.0.1:9497` -> upstream `127.0.0.1:9495`)**
   - Reverse-proxy trong suốt cho REST API và MCP (`/mcp`) của `GPMLoginGlobal`, tự động chèn tool `get_profile_status`.
   - **Kiểm tra trạng thái live (`get_profile_status` & `/api/v1/profiles/status`)**: nhận UUID (`id`) hoặc tên profile (`name`); bỏ trống để liệt kê toàn bộ profile đang mở.
   - **Đóng profile an toàn (`stop_profile` / `/api/v1/profiles/stop|close/{id_or_name}`)**: gửi CDP `Browser.close` để Chrome lưu session/cookie sạch sẽ, chỉ fallback `Stop-Process` khi treo.
   - **Tailscale CDP Forwarder**: tự nhận diện IP Tailscale và mở forward cổng CDP khi khởi chạy profile từ xa.

2. **`gateway/` — `WIN-GPM-OAuth-MCP-Gateway` (`127.0.0.1:9496` -> Tailscale Funnel `:8443`)**
   - **OAuth 2.1 (PKCE + Argon2id + JWT/Refresh Token)** cho MCP client từ xa (mặc định redact proxy/network headers và giới hạn allowlist CDP).
   - **Admin Bearer Mode (`ADMIN_BEARER_TOKEN`)**: dành cho client nội bộ tin cậy (Antigravity/CLI) với toàn quyền:
     - **Full CDP**: `browser_cdp_command` không bị giới hạn allowlist.
     - **Cookies, Web Storage & Session Transfer**: `browser_get_cookies`, `browser_set_cookies`, `browser_clear_cookies`, `browser_get_storage`, `browser_set_storage`, `browser_export_session`, `browser_import_session`.
     - **Tăng tốc & Debug sâu**: `browser_block_resources`, `browser_set_headers`, `browser_screenshot` (`format: jpeg` / `quality`), raw auth/cookie network headers, `browser_upload` hỗ trợ đường dẫn tuyệt đối trên host, `browser_batch_actions` tới 100 bước và giới hạn đọc/staging 20 MB.
   - **Quản lý vòng đời session (`BrowserSessionManager`)**: tự động detach Playwright khi `stop_profile`/`close_profile`/`delete_profile` (theo cả UUID và tên profile), parse được cả JSON lẫn SSE và tự dọn session chết/nhàn rỗi (`7200s`).

3. **`mcp-bridge/` — Stdio MCP Client cho Antigravity / Cursor / Claude**
   - Cầu nối stdio MCP nội bộ đọc `GPM_MCP_URL` & `GPM_ADMIN_TOKEN` từ `mcp-bridge/.env`, hỗ trợ timeout động (`>= 300s`), `GPM_FALLBACK_URL` và truyền nguyên vẹn `TextContent` / `ImageContent`.

4. **`client-bridge/` — `GPMFPlusBridge` (`127.0.0.1:9498`)**
   - Cầu nối HTTP + local CDP tunnel cho FPlus / Selenium giữa 2 máy qua Tailscale (có retry `GET` và viết lại `driver_path`).

## Cấu trúc thư mục

```text
gpm-mcp-suite/
├── docs/
│   └── architecture.png             # Sơ đồ kiến trúc hệ thống
├── proxy/                           # GPMLoginCDPCloseProxy (Windows Service)
│   ├── gpm_close_proxy.py
│   ├── GPMLoginCDPCloseProxy.xml
│   └── install-proxy-service.ps1
├── gateway/                         # WIN-GPM-OAuth-MCP-Gateway (Windows Service)
│   ├── app.py
│   ├── browser_manager.py
│   ├── browser_tools.py
│   ├── browser_audit.py
│   ├── browser_workspace.py
│   ├── static/oauth-authorize.js
│   ├── tests/qa_integration_test.py
│   ├── requirements.txt
│   ├── set_password.py / set-password.ps1
│   ├── run.ps1
│   ├── install-service.ps1
│   ├── enable-funnel.ps1
│   └── winsw.xml
├── mcp-bridge/                      # Stdio MCP Bridge cho Antigravity / IDE
│   ├── server.py
│   ├── requirements.txt
│   └── .env.example
├── client-bridge/                   # Bridge cho FPlus / Selenium qua Tailscale
│   ├── gpm_fplus_bridge.py
│   ├── GPMFPlusBridge.xml
│   └── install-bridge-service.ps1
├── .env.example
└── .gitignore
```

## Cài đặt nhanh trên Windows

### 1. Proxy (`GPMLoginCDPCloseProxy`)
```powershell
.\proxy\install-proxy-service.ps1
```
Lắng nghe tại `http://127.0.0.1:9497` và forward lên `GPMLoginGlobal` (`http://127.0.0.1:9495`).

### 2. Gateway (`WIN-GPM-OAuth-MCP-Gateway`)
1. Sao chép `.env.example` thành `.env` tại thư mục cài đặt (ví dụ `C:\ProgramData\GPM-OAuth-MCP-Gateway\.env`) và điền `GPM_MCP_URL`, `GPM_BEARER_TOKEN`, `PUBLIC_BASE_URL`, `ADMIN_BEARER_TOKEN`.
2. Cài `.venv` và dịch vụ:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\pip install -r gateway\requirements.txt
   .\.venv\Scripts\playwright install chromium
   .\gateway\set-password.ps1
   .\gateway\install-service.ps1
   .\gateway\enable-funnel.ps1
   ```

### 3. Kết nối Antigravity / IDE (`mcp-bridge/`)
1. Cài `pip install -r mcp-bridge\requirements.txt`.
2. Tạo `mcp-bridge\.env` từ `mcp-bridge\.env.example`, điền `GPM_MCP_URL` và `GPM_ADMIN_TOKEN`.
3. Khai báo vào `mcp_config.json`:
   ```json
   "gpm_mcp": {
     "command": "python",
     "args": ["C:\\path\\to\\mcp-bridge\\server.py"]
   }
   ```

## Ví dụ API & MCP

- **REST kiểm tra profile đang chạy**:
  ```http
  GET http://127.0.0.1:9497/api/v1/profiles/status
  GET http://127.0.0.1:9497/api/v1/profiles/status/MyProfile
  ```
- **MCP `browser_connect` (gắn không khởi động lại)**:
  ```json
  { "name": "browser_connect", "arguments": { "profile_id": "MyProfile", "start_if_needed": false } }
  ```
- **MCP `browser_export_session` / `browser_import_session`**:
  ```json
  { "name": "browser_export_session", "arguments": { "profile_id": "MyProfile", "filename": "session.json" } }
  ```

---

## Ủng hộ phát triển

<div align="center">

<a href="https://theloi.io.vn/pay/"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/header-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/header-light.svg?lang=vi" alt="Ủng hộ phát triển mã nguồn mở" width="100%"></picture></a>

<a href="https://theloi.io.vn/pay/?tier=banh-mi"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/banh-mi-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/banh-mi-light.svg?lang=vi" alt="Mời cái bánh mì – 10.000đ" width="48%"></picture></a>
<a href="https://theloi.io.vn/pay/?tier=ca-phe"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/ca-phe-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/ca-phe-light.svg?lang=vi" alt="Mời cốc cà phê – 25.000đ" width="48%"></picture></a>

<a href="https://theloi.io.vn/pay/?tier=pho"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/pho-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/pho-light.svg?lang=vi" alt="Mời bát phở – 50.000đ" width="48%"></picture></a>
<a href="https://theloi.io.vn/pay/?tier=bua-an"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/bua-an-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/bua-an-light.svg?lang=vi" alt="Mời bữa ăn ngon – 100.000đ" width="48%"></picture></a>

<a href="https://theloi.io.vn/pay/?tier=tuy-tam"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/tuy-tam-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/tuy-tam-light.svg?lang=vi" alt="Ủng hộ tùy tâm" width="48%"></picture></a>

<a href="https://theloi.io.vn/pay/"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/footer-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/footer-light.svg?lang=vi" alt="VietQR, PayPal và USDT" width="100%"></picture></a>

</div>
