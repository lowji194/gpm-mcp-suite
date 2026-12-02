# GPM MCP Suite

Bộ giải pháp đóng gói hoàn chỉnh gồm **GPM OAuth 2.1 MCP Gateway** (tích hợp Playwright CDP Automation) và **GPMLogin CDP Close & Status Proxy** chạy dưới dạng Windows Service cho **GPMLoginGlobal**.

![GPM MCP Suite Architecture](docs/architecture.png)

## Kiến trúc tổng quan

1. **`proxy/` — `GPMLoginCDPCloseProxy` (`127.0.0.1:9497` -> upstream `127.0.0.1:9495`)**
   - Reverse-proxy trong suốt cho toàn bộ REST API và MCP (`/mcp`) của `GPMLoginGlobal`.
   - Tự động chèn tool `get_profile_status` vào `tools/list` của MCP.
   - **Kiểm tra trạng thái live (`get_profile_status` & `/api/v1/profiles/status`)**:
     - Chấp nhận truyền vào **UUID (`id`)** hoặc **tên profile (`name`)** (hỗ trợ khớp chính xác và không phân biệt hoa/thường).
     - Luôn trả về đầy đủ `profile_id`, `profile_name`, `status` (`running` / `closed` / `not_found`), `remote_debugging_port`, `websocket_debugging_url`, `driver_port`, `cdp_ready`, `tabs_count`, `pids`.
     - Khi bỏ trống `id` và `name`, liệt kê toàn bộ profile Chrome đang chạy kèm `profile_id` và `profile_name`.
   - **Đóng profile an toàn (`stop_profile` / `/api/v1/profiles/stop|close/{id_or_name}`)**:
     - Kết nối WebSocket CDP gửi lệnh `Browser.close` để Chrome lưu session/cookie sạch sẽ, chờ thoát tiến trình và chỉ fallback `Stop-Process` khi tiến trình còn treo.

2. **`gateway/` — `WIN-GPM-OAuth-MCP-Gateway` (`127.0.0.1:9496` -> Tailscale Funnel `:8443`)**
   - Cổng xác thực **OAuth 2.1 (PKCE + Argon2id + JWT/Refresh Token)** cho các MCP client từ xa (ChatGPT, Claude, Codex, v.v.).
   - Tích hợp `BrowserSessionManager` (Playwright `connect_over_cdp`) với hơn 30 tool điều khiển trình duyệt: tab, click, gõ phím, upload/download, evaluate JS, chụp ảnh, xuất PDF, audit log.
   - **`browser_connect(..., start_if_needed=False)`**: Tự động truy vấn `get_profile_status` qua proxy để lấy `websocket_debugging_url` / `remote_debugging_port` của profile đang mở (theo UUID hoặc tên profile) và gắn Playwright trực tiếp **không cần đóng mở lại Chrome**.

## Cấu trúc thư mục

```text
gpm-mcp-suite/
├── docs/
│   └── architecture.png             # Sơ đồ kiến trúc hệ thống
├── gateway/                         # WIN-GPM-OAuth-MCP-Gateway
│   ├── app.py                       # FastAPI server (OAuth 2.1 + MCP proxy + Browser tools)
│   ├── browser_manager.py           # Quản lý session Playwright CDP (hỗ trợ get_profile_status)
│   ├── browser_tools.py             # Bộ công cụ thao tác trình duyệt qua Playwright/CDP
│   ├── browser_audit.py             # Audit log & che thông tin nhạy cảm
│   ├── browser_workspace.py         # Quản lý thư mục upload/download an toàn
│   ├── static/oauth-authorize.js    # Giao diện xác thực OAuth
│   ├── tests/                       # Bộ kiểm thử tích hợp
│   ├── requirements.txt
│   ├── set_password.py / set-password.ps1
│   ├── run.ps1
│   ├── install-service.ps1
│   ├── enable-funnel.ps1
│   └── winsw.xml
├── proxy/                           # GPMLoginCDPCloseProxy
│   ├── gpm_close_proxy.py           # Proxy forward + Browser.close + get_profile_status + Tailscale CDP forwarder
│   ├── GPMLoginCDPCloseProxy.xml    # Cấu hình WinSW service
│   └── install-proxy-service.ps1    # Script cài đặt service trên Windows
├── client-bridge/                   # Cầu nối 2 máy cho FPlus / Selenium ở máy khác
│   ├── gpm_fplus_bridge.py          # Forward API + tự động tunnel 127.0.0.1:<port> -> Tailscale IP:<port>
│   └── start-fplus-bridge.ps1       # Khởi chạy nền trên cổng 127.0.0.1:9498
├── .env.example                     # Mẫu biến môi trường (không chứa secret thật)
└── .gitignore
```

### 3. Chạy mô hình 2 máy cho FPlus / Selenium (Client khác máy `win-gpm`)
1. Copy `gpmdriver.exe` (`ChromiumCore_v142` / `ChromiumCore_v158`) về `%APPDATA%\GPMLoginGlobal\Browsers\...` trên máy chạy FPlus.
2. Chạy cầu nối cục bộ trên máy chạy FPlus:
   ```powershell
   .\client-bridge\start-fplus-bridge.ps1
   ```
3. Trong FPlus, chọn `GpmLoginGlobal` và đặt `ApiUrl` là `http://127.0.0.1:9498`. Cầu nối sẽ tự mở tunnel TCP `127.0.0.1:<cdp_port>` -> `<win-gpm-tailscale-ip>:<cdp_port>` mỗi khi mở profile và đóng tunnel khi tắt profile.

## Cài đặt nhanh trên Windows

### 1. Cài đặt Forward & Status Proxy (`GPMLoginCDPCloseProxy`)
1. Tải [WinSW-x64.exe](https://github.com/winsw/winsw/releases) và đặt thành `D:\Drive\gpm-close-proxy\GPMLoginCDPCloseProxy.exe`.
2. Kiểm tra đường dẫn `python.exe` và thư mục làm việc trong `proxy/GPMLoginCDPCloseProxy.xml`.
3. Chạy PowerShell (Administrator):
   ```powershell
   .\proxy\install-proxy-service.ps1
   ```
   Proxy sẽ lắng nghe tại `http://127.0.0.1:9497` và forward lên `GPMLoginGlobal` tại `http://127.0.0.1:9495`.

### 2. Cài đặt OAuth MCP Gateway (`WIN-GPM-OAuth-MCP-Gateway`)
1. Sao chép `.env.example` thành `.env` tại thư mục cài đặt gateway (ví dụ `C:\ProgramData\GPM-OAuth-MCP-Gateway\.env`) và cấu hình `GPM_MCP_URL=http://127.0.0.1:9497/mcp`, `GPM_BEARER_TOKEN`, `PUBLIC_BASE_URL`.
2. Tạo Python `.venv` và cài phụ thuộc:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\pip install -r gateway\requirements.txt
   .\.venv\Scripts\playwright install chromium
   ```
3. Đặt mật khẩu gateway và cài đặt Windows Service:
   ```powershell
   .\gateway\set-password.ps1
   .\gateway\install-service.ps1
   .\gateway\enable-funnel.ps1
   ```

## Ví dụ API & MCP

- **REST kiểm tra toàn bộ profile đang chạy**:
  ```http
  GET http://127.0.0.1:9497/api/v1/profiles/status
  ```
- **REST kiểm tra theo UUID hoặc Tên profile**:
  ```http
  GET http://127.0.0.1:9497/api/v1/profiles/status/TaskGPT
  GET http://127.0.0.1:9497/api/v1/profiles/status/eeab067d-e7fb-460a-9511-d2c659905059
  ```
- **MCP `get_profile_status` (truyền `id` hoặc `name`, hoặc bỏ trống để liệt kê)**:
  ```json
  { "name": "get_profile_status", "arguments": { "name": "TaskGPT" } }
  ```
- **MCP `browser_connect` gắn vào Chrome đang mở (không khởi động lại)**:
  ```json
  { "name": "browser_connect", "arguments": { "profile_id": "TaskGPT", "start_if_needed": false } }
  ```
