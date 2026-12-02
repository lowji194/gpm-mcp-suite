"""Automated QA Integration Test Suite for WIN-GPM OAuth MCP Gateway (77 tools)."""

import asyncio
import base64
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from dotenv import load_dotenv

ROOT = Path(r"C:\ProgramData\GPM-OAuth-MCP-Gateway")
load_dotenv(ROOT / ".env")
sys.path.insert(0, str(ROOT))

import app as gw  # noqa: E402


MAIN_HTML = """<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<title>WIN-GPM QA Fixture</title>
<style>
  body { font-family: Arial, sans-serif; padding: 16px; }
  .box { padding: 10px; border: 1px solid #999; margin: 8px 0; }
  #drag-src { width: 80px; height: 40px; background: #4779e8; color: #fff; display: inline-block; }
  #drag-dst { width: 120px; height: 60px; border: 2px dashed #333; display: inline-block; margin-left: 20px; }
</style>
</head>
<body>
  <h1 id="heading">QA Fixture — Kiểm thử Tiếng Việt</h1>
  <form id="qa-form">
    <label for="txt-user">Tên đăng nhập</label>
    <input id="txt-user" type="text" placeholder="Nhập tên">
    <label>Mật khẩu bí mật <input id="txt-pass" type="password" value="Secret12345"></label>
    <label><input id="chk-agree" type="checkbox"> Đồng ý điều khoản</label>
    <label><input id="rad-a" name="opt" type="radio" value="A"> Lựa chọn A</label>
    <select id="sel-role">
      <option value="viewer">Viewer</option>
      <option value="admin">Admin</option>
    </select>
    <div id="editable-div" contenteditable="true">Editable content</div>
    <button id="btn-submit" type="button" onclick="document.getElementById('status').textContent='SUBMITTED'">Gửi form</button>
    <button id="btn-dbl" type="button" ondblclick="document.getElementById('status').textContent='DBLCLICKED'">Double Click</button>
    <button id="btn-ctx" type="button" oncontextmenu="event.preventDefault();document.getElementById('status').textContent='RIGHTCLICKED'">Right Click</button>
    <button id="btn-hover" type="button" onmouseover="document.getElementById('status').textContent='HOVERED'">Hover Me</button>
  </form>
  <div id="status">READY</div>

  <div id="drag-src" draggable="true">Drag</div>
  <div id="drag-dst">Drop</div>

  <div class="box">
    <button id="btn-alert" type="button" onclick="alert('QA Alert!')">Alert</button>
    <button id="btn-console" type="button" onclick="console.log('QA_CONSOLE_MSG')">Log Console</button>
    <button id="btn-fetch" type="button" onclick="fetch('/api/ping',{headers:{'Authorization':'Bearer qa-secret-hdr'}}).then(r=>r.json()).then(d=>{document.getElementById('status').textContent=d.ok})">Fetch API</button>
    <button id="btn-popup" type="button" onclick="window.open('/popup','_blank')">Open Popup</button>
    <a id="link-page2" href="/page2">Go Page 2</a>
    <a id="link-redirect" href="/redirect">Go Redirect</a>
  </div>

  <div class="box">
    <input id="file-upload" type="file" multiple onchange="document.getElementById('upload-info').textContent=Array.from(this.files).map(f=>f.name).join(',')">
    <div id="upload-info"></div>
    <a id="dl-http" href="/download/qa-http.txt">Download HTTP</a>
    <a id="dl-unicode" href="/download/tệp-tiếng-việt.txt">Download Unicode</a>
    <button id="dl-blob" type="button" onclick="downloadBlob()">Download Blob</button>
    <a id="dl-data" href="data:text/plain;charset=utf-8,DATA_URL_OK" download="qa-data.txt">Download Data</a>
  </div>

  <iframe id="qa-frame" name="qa_frame" src="/iframe" width="300" height="80"></iframe>
  <div id="shadow-host"></div>

  <script>
    function downloadBlob() {
      const b = new Blob(['BLOB_OK_DATA'], {type:'text/plain'});
      const u = URL.createObjectURL(b);
      const a = document.createElement('a');
      a.href = u;
      a.download = 'qa-blob.txt';
      document.body.appendChild(a);
      a.click();
    }
    const host = document.getElementById('shadow-host');
    const sr = host.attachShadow({mode: 'open'});
    sr.innerHTML = '<button id="shadow-btn" onclick="document.getElementById(\\'status\\').textContent=\\'SHADOW_CLICKED\\'">Shadow Button</button>';
  </script>
</body>
</html>
"""


class _QAFixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/" or self.path.startswith("/?"):
            self._send(200, "text/html; charset=utf-8", MAIN_HTML.encode("utf-8"))
        elif self.path == "/page2":
            self._send(200, "text/html; charset=utf-8", b"<html><head><title>Page 2</title></head><body><h1>Page 2</h1></body></html>")
        elif self.path == "/popup":
            self._send(200, "text/html; charset=utf-8", b"<html><head><title>Popup Window</title></head><body><p>Popup OK</p></body></html>")
        elif self.path == "/iframe":
            self._send(200, "text/html; charset=utf-8", b"<html><body><button id='iframe-btn' onclick=\"this.textContent='IFRAME_OK'\">Iframe Button</button></body></html>")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/page2")
            self.end_headers()
        elif self.path == "/api/ping":
            self._send(200, "application/json", b'{"ok":"FETCH_OK"}')
        elif self.path.startswith("/download/"):
            fname = self.path.split("/download/", 1)[1]
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            body = f"HTTP_DOWNLOAD_OK:{fname}".encode("utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._send(404, "text/plain", b"Not found")

    def _send(self, status: int, ct: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_fixture_server() -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _QAFixtureHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


class QARunner:
    def __init__(self, client: httpx.AsyncClient, headers: Dict[str, str]):
        self.client = client
        self.headers = headers
        self.results: List[Dict[str, Any]] = []
        self._id = 10

    async def call(self, tool: str, args: Dict[str, Any], expected: str, allow_error: bool = False) -> Any:
        self._id += 1
        t0 = time.time()
        err_detail = None
        passed = False
        actual: Any = None
        try:
            r = await self.client.post("/mcp", headers=self.headers, json={
                "jsonrpc": "2.0",
                "id": self._id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            })
            data = r.json()
            res = data.get("result", {})
            is_err = bool(res.get("isError"))
            if is_err and not allow_error:
                err_detail = json.dumps(res.get("content"), ensure_ascii=False)[:300]
            else:
                passed = True
            actual = res
        except Exception as exc:
            err_detail = str(exc)

        self.results.append({
            "tool": tool,
            "expected": expected,
            "pass": passed,
            "duration_ms": int((time.time() - t0) * 1000),
            "error": err_detail,
        })
        return actual

    def parse_json_text(self, res: Any) -> Any:
        if not isinstance(res, dict):
            return res
        for item in res.get("content", []):
            if isinstance(item, dict) and item.get("type") == "text":
                try:
                    return json.loads(item["text"])
                except Exception:
                    return item["text"]
        return res


async def main() -> None:
    srv, base_url = _start_fixture_server()
    gw.load_or_create_signing_key()
    token = gw.make_access_token(gw.OAUTH_CLIENT_ID, "gpm:access", gw.RESOURCE)

    qa_profile_1: Optional[str] = None
    qa_profile_2: Optional[str] = None
    qa_group_id: Optional[str] = None
    qa_proxy_id: Optional[str] = None

    async with gw.app.router.lifespan_context(gw.app):
        transport = httpx.ASGITransport(app=gw.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", timeout=45.0) as client:
            hdrs = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
            r_init = await client.post("/mcp", headers=hdrs, json={
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "qa", "version": "1.0"}},
            })
            assert r_init.status_code == 200
            if r_init.headers.get("mcp-session-id"):
                hdrs["mcp-session-id"] = r_init.headers["mcp-session-id"]
            await client.post("/mcp", headers=hdrs, json={"jsonrpc": "2.0", "method": "notifications/initialized"})

            r_list = await client.post("/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tools_all = r_list.json()["result"]["tools"]
            print(f"TOOLS_DISCOVERED={len(tools_all)}")

            qa = QARunner(client, hdrs)
            try:
                # --- GPM Management Tools (CRUD on QA resources only) ---
                await qa.call("list_browser_versions", {}, "list browser versions")
                await qa.call("list_extensions", {}, "list extensions")
                await qa.call("list_groups", {"page": 1, "page_size": 5}, "list groups")
                cg = qa.parse_json_text(await qa.call("create_group", {"name": "QA_TMP_GROUP"}, "create QA group"))
                qa_group_id = (cg.get("data") or {}).get("id") if isinstance(cg, dict) else None
                if qa_group_id:
                    await qa.call("get_group", {"id": qa_group_id}, "get QA group")
                    await qa.call("update_group", {"id": qa_group_id, "name": "QA_TMP_GROUP_2"}, "update QA group")

                await qa.call("list_proxies", {"page": 1, "page_size": 5}, "list proxies redacted")
                cp = qa.parse_json_text(await qa.call("create_proxy", {"raw_proxy": "http://qauser:qapass123@127.0.0.1:8888"}, "create QA proxy"))
                qa_proxy_id = (cp.get("data") or {}).get("id") if isinstance(cp, dict) else None
                if qa_proxy_id:
                    gp = qa.parse_json_text(await qa.call("get_proxy", {"id": qa_proxy_id}, "get QA proxy redacted"))
                    assert "qapass123" not in json.dumps(gp), "Proxy password leaked!"
                    await qa.call("update_proxy", {"id": qa_proxy_id, "raw_proxy": "http://qauser:qapass456@127.0.0.1:8889"}, "update QA proxy")

                lp = qa.parse_json_text(await qa.call("list_profiles", {"page": 1, "page_size": 5}, "list profiles redacted"))
                assert "qapass" not in json.dumps(lp), "Profile proxy password leaked!"

                p1 = qa.parse_json_text(await qa.call("create_profile", {"name": "QA_AUTO_P1", "browser_type": "chrome"}, "create QA profile 1"))
                qa_profile_1 = (p1.get("data") or {}).get("id") if isinstance(p1, dict) else None
                p2 = qa.parse_json_text(await qa.call("create_profile", {"name": "QA_AUTO_P2", "browser_type": "chrome"}, "create QA profile 2"))
                qa_profile_2 = (p2.get("data") or {}).get("id") if isinstance(p2, dict) else None

                if qa_profile_1:
                    await qa.call("get_profile", {"id": qa_profile_1}, "get QA profile 1")
                    await qa.call("update_profile", {"id": qa_profile_1, "note": "qa-test"}, "update QA profile 1")
                    await qa.call("start_profile", {"id": qa_profile_1}, "start QA profile 1")

                    # --- Browser Automation Tools ---
                    c1 = qa.parse_json_text(await qa.call("browser_connect", {"profile_id": qa_profile_1}, "connect profile 1"))
                    sid1 = c1["session_id"]

                    if qa_profile_2:
                        c2 = qa.parse_json_text(await qa.call("browser_connect", {"profile_id": qa_profile_2}, "connect profile 2 concurrently"))
                        sid2 = c2["session_id"]
                        await qa.call("browser_navigate", {"session_id": sid2, "url": f"{base_url}/page2"}, "navigate profile 2")
                        await qa.call("browser_disconnect", {"session_id": sid2}, "disconnect profile 2 without closing browser")
                        await qa.call("stop_profile", {"id": qa_profile_2}, "stop profile 2", allow_error=True)

                    await qa.call("browser_list_sessions", {}, "list sessions")
                    await qa.call("browser_status", {"session_id": sid1}, "status session 1")

                    # Viewport before set_viewport (Bug 3.5)
                    vp0 = qa.parse_json_text(await qa.call("browser_get_viewport", {"session_id": sid1}, "get viewport before set"))
                    assert vp0.get("viewport") is not None and vp0["viewport"]["width"] > 0, f"Viewport null: {vp0}"
                    await qa.call("browser_set_viewport", {"session_id": sid1, "width": 1280, "height": 800}, "set viewport")

                    # Navigate & History (Bug 3.4)
                    await qa.call("browser_navigate", {"session_id": sid1, "url": base_url}, "navigate to QA fixture")
                    await qa.call("browser_navigate", {"session_id": sid1, "url": f"{base_url}/page2"}, "navigate to page2")
                    await qa.call("browser_back", {"session_id": sid1}, "go back")
                    await qa.call("browser_forward", {"session_id": sid1}, "go forward")
                    await qa.call("browser_back", {"session_id": sid1}, "back to main")
                    await qa.call("browser_reload", {"session_id": sid1}, "reload main")
                    await qa.call("browser_wait_for_navigation", {"session_id": sid1, "wait_until": "load"}, "wait for nav")

                    # Inspection & Snapshot (Bugs 3.1 & 3.6)
                    snap = qa.parse_json_text(await qa.call("browser_snapshot", {"session_id": sid1}, "snapshot"))
                    els = snap.get("elements", [])
                    pass_els = [e for e in els if e.get("type") == "password"]
                    assert all(e.get("value") == "[REDACTED]" for e in pass_els), "Password not redacted in snapshot!"
                    chk_els = [e for e in els if e.get("role") == "checkbox"]
                    assert chk_els and chk_els[0].get("name") != "on", f"Checkbox name bad: {chk_els}"
                    txt_els = [e for e in els if e.get("role") == "textbox" and e.get("type") == "text"]
                    assert txt_els and txt_els[0].get("editable") is True, f"Textbox editable false: {txt_els}"

                    await qa.call("browser_screenshot", {"session_id": sid1}, "screenshot")
                    h_sel = qa.parse_json_text(await qa.call("browser_get_html", {"session_id": sid1, "selector": "#heading", "outer": True}, "get_html with selector"))
                    assert "QA Fixture" in h_sel.get("html", ""), f"get_html selector failed: {h_sel}"
                    await qa.call("browser_get_text", {"session_id": sid1, "selector": "#heading"}, "get_text")
                    await qa.call("browser_get_title", {"session_id": sid1}, "get_title")
                    await qa.call("browser_get_url", {"session_id": sid1}, "get_url")
                    await qa.call("browser_get_attributes", {"session_id": sid1, "selector": "#txt-user"}, "get_attributes")
                    await qa.call("browser_find_elements", {"session_id": sid1, "selector": "button"}, "find_elements")

                    # Mouse & Keyboard & Forms
                    await qa.call("browser_focus", {"session_id": sid1, "selector": "#txt-user"}, "focus")
                    await qa.call("browser_fill", {"session_id": sid1, "selector": "#txt-user", "value": "QAUser"}, "fill")
                    await qa.call("browser_type", {"session_id": sid1, "selector": "#editable-div", "value": " Hello", "clear_first": False}, "type contenteditable")
                    await qa.call("browser_press_key", {"session_id": sid1, "key": "Tab"}, "press_key")
                    await qa.call("browser_select_option", {"session_id": sid1, "selector": "#sel-role", "value": "admin"}, "select_option")
                    await qa.call("browser_check", {"session_id": sid1, "selector": "#chk-agree"}, "check")
                    await qa.call("browser_uncheck", {"session_id": sid1, "selector": "#chk-agree"}, "uncheck")
                    await qa.call("browser_fill_form", {"session_id": sid1, "fields": [{"selector": "#txt-user", "value": "FormUser"}, {"selector": "#chk-agree", "kind": "check"}], "submit_selector": "#btn-submit"}, "fill_form")
                    await qa.call("browser_click", {"session_id": sid1, "selector": "#btn-submit"}, "click")
                    await qa.call("browser_double_click", {"session_id": sid1, "selector": "#btn-dbl"}, "double_click")
                    await qa.call("browser_right_click", {"session_id": sid1, "selector": "#btn-ctx"}, "right_click")
                    await qa.call("browser_hover", {"session_id": sid1, "selector": "#btn-hover"}, "hover")
                    await qa.call("browser_drag", {"session_id": sid1, "source_selector": "#drag-src", "target_selector": "#drag-dst"}, "drag")
                    await qa.call("browser_scroll", {"session_id": sid1, "direction": "bottom"}, "scroll")
                    await qa.call("browser_wait_for_element", {"session_id": sid1, "selector": "#status", "state": "visible"}, "wait_for_element")
                    await qa.call("browser_wait_for_text", {"session_id": sid1, "text": "QA Fixture"}, "wait_for_text")

                    # Dialog, Console, Network, Evaluate, Frames, CDP
                    await qa.call("browser_handle_dialog", {"session_id": sid1, "action": "accept"}, "handle_dialog config")
                    await qa.call("browser_click", {"session_id": sid1, "selector": "#btn-alert"}, "trigger alert")
                    await qa.call("browser_click", {"session_id": sid1, "selector": "#btn-console"}, "trigger console")
                    await qa.call("browser_console_logs", {"session_id": sid1}, "console_logs")
                    await qa.call("browser_click", {"session_id": sid1, "selector": "#btn-fetch"}, "trigger fetch")
                    await asyncio.sleep(0.3)
                    net_reqs = qa.parse_json_text(await qa.call("browser_network_requests", {"session_id": sid1, "url_filter": "/api/ping"}, "network_requests"))
                    if net_reqs.get("requests"):
                        rid = net_reqs["requests"][-1]["request_id"]
                        assert net_reqs["requests"][-1]["headers"].get("authorization") == "[REDACTED]", "Auth header not redacted!"
                        await qa.call("browser_network_response", {"session_id": sid1, "request_id": rid}, "network_response")

                    await qa.call("browser_evaluate", {"session_id": sid1, "expression": "() => document.title"}, "evaluate")
                    await qa.call("browser_get_frames", {"session_id": sid1}, "get_frames")
                    await qa.call("browser_switch_frame", {"session_id": sid1, "frame": "qa_frame"}, "switch_frame")
                    await qa.call("browser_click", {"session_id": sid1, "selector": "#iframe-btn"}, "click inside iframe")
                    await qa.call("browser_switch_frame", {"session_id": sid1, "frame": ""}, "switch back to main frame")
                    await qa.call("browser_cdp_command", {"session_id": sid1, "method": "DOM.getDocument", "params": {"depth": 1}}, "cdp_command allowlisted")

                    # Upload & Download (Bugs 3.2, 3.3, 4.1)
                    await qa.call("browser_stage_upload", {"filename": "qa-tệp.txt", "content": "Upload OK Tiếng Việt", "encoding": "utf-8"}, "stage upload")
                    await qa.call("browser_upload", {"session_id": sid1, "selector": "#file-upload", "files": ["qa-tệp.txt"]}, "upload file")

                    dl_http = qa.parse_json_text(await qa.call("browser_download", {"session_id": sid1, "selector": "#dl-http"}, "download HTTP"))
                    dl_blob = qa.parse_json_text(await qa.call("browser_download", {"session_id": sid1, "selector": "#dl-blob"}, "download Blob"))
                    dl_data = qa.parse_json_text(await qa.call("browser_download", {"session_id": sid1, "selector": "#dl-data"}, "download Data URL"))
                    await qa.call("browser_list_downloads", {"session_id": sid1}, "list_downloads")
                    if isinstance(dl_http, dict) and dl_http.get("filename"):
                        gd_utf8 = await qa.call("browser_get_download", {"filename": dl_http["filename"]}, "get_download UTF-8 non-empty")
                        assert gd_utf8.get("structuredContent") and gd_utf8["structuredContent"].get("content"), f"Empty structuredContent: {gd_utf8}"
                    if isinstance(dl_blob, dict) and dl_blob.get("filename"):
                        gd_b64 = await qa.call("browser_get_download", {"filename": dl_blob["filename"], "as_base64": True}, "get_download base64 non-empty")
                        assert gd_b64.get("structuredContent") and gd_b64["structuredContent"].get("encoding") == "base64", f"Empty base64: {gd_b64}"
                    if isinstance(dl_data, dict) and dl_data.get("filename"):
                        gd_data = await qa.call("browser_get_download", {"filename": dl_data["filename"]}, "get_download data URL non-empty")
                        assert gd_data.get("structuredContent") and gd_data["structuredContent"].get("content") == "DATA_URL_OK", f"Empty data download: {gd_data}"
                    err_nf_raw = await qa.call("browser_get_download", {"filename": "does-not-exist.txt"}, "get_download missing", allow_error=True)
                    err_nf = qa.parse_json_text(err_nf_raw)
                    assert err_nf["error"]["code"] == "FILE_NOT_FOUND" and err_nf_raw.get("structuredContent", {}).get("error", {}).get("code") == "FILE_NOT_FOUND", err_nf_raw
                    err_sec = qa.parse_json_text(await qa.call("browser_get_download", {"filename": "../.env"}, "get_download traversal", allow_error=True))
                    assert err_sec["error"]["code"] == "PERMISSION_DENIED", err_sec

                    # Regression: nonexistent tab_id must return TAB_NOT_FOUND (never fallback)
                    for tname in ("browser_get_url", "browser_snapshot", "browser_console_logs", "browser_network_requests"):
                        err_tab = qa.parse_json_text(await qa.call(tname, {"session_id": sid1, "tab_id": "tab_999"}, f"{tname} TAB_NOT_FOUND", allow_error=True))
                        assert err_tab["error"]["code"] == "TAB_NOT_FOUND", f"{tname} returned {err_tab}"

                    # Regression: detached a.click() Blob button & HTTP URL without Content-Disposition
                    await qa.call("browser_evaluate", {"session_id": sid1, "expression": """() => {
                        const b = document.createElement('button');
                        b.id = 'btn-detached-blob';
                        b.textContent = 'Detached Blob';
                        b.onclick = () => {
                            const blob = new Blob(['DETACHED_BLOB_OK'], {type:'text/plain'});
                            const a = document.createElement('a');
                            a.href = URL.createObjectURL(blob);
                            a.download = 'detached-blob.txt';
                            a.click();
                        };
                        document.body.appendChild(b);
                    }"""}, "inject detached blob button")
                    dl_det = qa.parse_json_text(await qa.call("browser_download", {"session_id": sid1, "selector": "#btn-detached-blob"}, "download detached Blob click"))
                    assert dl_det.get("state") == "completed", dl_det
                    url_before = qa.parse_json_text(await qa.call("browser_get_url", {"session_id": sid1}, "url before http no-disposition download"))["url"]
                    dl_nodisp = qa.parse_json_text(await qa.call("browser_download", {"session_id": sid1, "url": f"{base_url}/api/ping"}, "download HTTP without Content-Disposition"))
                    assert dl_nodisp.get("state") == "completed", dl_nodisp
                    url_after = qa.parse_json_text(await qa.call("browser_get_url", {"session_id": sid1}, "url after http no-disposition download"))["url"]
                    assert url_before == url_after, f"Source tab navigated unexpectedly: {url_before} -> {url_after}"

                    # Regression: browser_download on Data URL in tab_2 must not close tab_2 or switch active tab
                    nt_dl = qa.parse_json_text(await qa.call("browser_new_tab", {"session_id": sid1, "url": base_url}, "open tab_2 for data download"))
                    t2_id = nt_dl["tab_id"]
                    dl_t2 = qa.parse_json_text(await qa.call("browser_download", {"session_id": sid1, "tab_id": t2_id, "url": "data:text/plain;charset=utf-8,TAB2_DATA_OK"}, "download data URL on tab_2"))
                    assert dl_t2.get("state") == "completed", dl_t2
                    tabs_after = qa.parse_json_text(await qa.call("browser_tabs", {"session_id": sid1}, "verify tab_2 kept open and active"))
                    assert any(t["tab_id"] == t2_id and t["active"] for t in tabs_after.get("tabs", [])), f"tab_2 lost/inactive: {tabs_after}"
                    await qa.call("browser_close_tab", {"session_id": sid1, "tab_id": t2_id}, "close tab_2")

                    # PDF, Popup, Permissions, Tabs, Batch, Reconnect, Disconnect
                    await qa.call("browser_pdf", {"session_id": sid1, "filename": "qa-export.pdf", "landscape": True}, "export PDF")
                    await qa.call("browser_handle_permissions", {"session_id": sid1, "action": "grant", "permissions": ["clipboard-read"], "origin": base_url}, "grant permissions")
                    await qa.call("browser_handle_permissions", {"session_id": sid1, "action": "clear"}, "clear permissions")
                    await qa.call("browser_click", {"session_id": sid1, "selector": "#btn-popup"}, "open popup")
                    await asyncio.sleep(0.4)
                    await qa.call("browser_handle_popup", {"session_id": sid1, "action": "list"}, "list popups")
                    await qa.call("browser_tabs", {"session_id": sid1}, "list tabs")
                    nt = qa.parse_json_text(await qa.call("browser_new_tab", {"session_id": sid1, "url": f"{base_url}/page2"}, "new tab"))
                    await qa.call("browser_switch_tab", {"session_id": sid1, "tab_id": "tab_1"}, "switch tab")
                    await qa.call("browser_close_tab", {"session_id": sid1, "tab_id": nt["tab_id"]}, "close tab")
                    await qa.call("browser_batch_actions", {"session_id": sid1, "steps": [
                        {"tool": "browser_get_url", "args": {}},
                        {"tool": "browser_get_title", "args": {}},
                        {"tool": "browser_snapshot", "args": {}},
                    ]}, "batch_actions")
                    await qa.call("browser_reconnect", {"session_id": sid1}, "reconnect")
                    await qa.call("browser_disconnect", {"session_id": sid1}, "disconnect")
                    await qa.call("stop_profile", {"id": qa_profile_1}, "stop profile 1", allow_error=True)

            finally:
                # Cleanup QA resources
                for pid in (qa_profile_1, qa_profile_2):
                    if pid:
                        await qa.call("delete_profile", {"id": pid, "mode": "hard"}, "cleanup QA profile", allow_error=True)
                if qa_proxy_id:
                    await qa.call("delete_proxy", {"id": qa_proxy_id}, "cleanup QA proxy", allow_error=True)
                if qa_group_id:
                    await qa.call("delete_group", {"id": qa_group_id}, "cleanup QA group", allow_error=True)

    srv.shutdown()
    passed_count = sum(1 for r in qa.results if r["pass"])
    failed = [r for r in qa.results if not r["pass"]]
    report_path = ROOT / "tests" / "last_qa_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps({"total": len(qa.results), "passed": passed_count, "failed": len(failed), "results": qa.results}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"QA_SUMMARY: passed={passed_count}/{len(qa.results)} failed={len(failed)}")
    for f in failed:
        print("FAILED:", f)


if __name__ == "__main__":
    asyncio.run(main())
