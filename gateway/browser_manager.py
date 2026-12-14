"""Browser Session Manager using Python Async Playwright over internal GPM CDP."""

import asyncio
import json
import logging
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from playwright.async_api import (
    Browser,
    BrowserContext,
    CDPSession,
    Dialog,
    Download,
    Frame,
    Locator,
    Page,
    Playwright,
    async_playwright,
)

from browser_audit import redact_headers
from browser_workspace import WORKSPACE_ROOT, ensure_workspace_dirs, resolve_workspace_path

log = logging.getLogger("win-gpm-browser")


class BrowserToolError(Exception):
    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable


def _extract_mcp_result_payload(rpc_json: Dict[str, Any]) -> Any:
    if "error" in rpc_json:
        err = rpc_json["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        raise BrowserToolError("GPM_API_ERROR", f"GPM MCP error: {msg}")
    result = rpc_json.get("result", {})
    if result.get("isError"):
        content = result.get("content") or []
        txt = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
        raise BrowserToolError("GPM_TOOL_ERROR", txt or "GPM tool returned an error")
    if "structuredContent" in result and result["structuredContent"] is not None:
        return result["structuredContent"]
    content = result.get("content") or []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            raw = item.get("text", "").strip()
            if raw.startswith("{") or raw.startswith("["):
                try:
                    return json.loads(raw)
                except Exception:
                    return raw
            return raw
    return result


def _parse_rpc_response(resp: httpx.Response) -> Dict[str, Any]:
    ct = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in ct:
        last_data = None
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload and payload != "[DONE]":
                    last_data = payload
        if last_data is not None:
            return json.loads(last_data)
        raise BrowserToolError("GPM_API_ERROR", "Empty SSE response from GPM MCP")
    return resp.json()


class LocalGPMClient:
    """Internal client for calling local GPM Login MCP (127.0.0.1:9495/mcp)."""

    def __init__(self, mcp_url: str, bearer_token: str):
        self.mcp_url = mcp_url
        self.bearer_token = bearer_token
        self._session_id: Optional[str] = None
        self._lock = asyncio.Lock()

    async def _ensure_session(self, http: httpx.AsyncClient) -> str:
        if self._session_id:
            return self._session_id
        headers = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "win-gpm-browser-manager", "version": "2.0.0"},
            },
        }
        r1 = await http.post(self.mcp_url, headers=headers, json=init_payload)
        r1.raise_for_status()
        sid = r1.headers.get("mcp-session-id")
        if sid:
            headers["mcp-session-id"] = sid
            await http.post(
                self.mcp_url,
                headers=headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            self._session_id = sid
        return self._session_id or ""

    async def call_tool(self, http: httpx.AsyncClient, name: str, arguments: Dict[str, Any]) -> Any:
        async with self._lock:
            sid = await self._ensure_session(http)
            headers = {
                "Authorization": f"Bearer {self.bearer_token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
            if sid:
                headers["mcp-session-id"] = sid
            payload = {
                "jsonrpc": "2.0",
                "id": int(time.time() * 1000) % 1000000,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
            resp = await http.post(self.mcp_url, headers=headers, json=payload)
            if resp.status_code in (400, 404) and sid:
                # Session may have expired on GPM side; re-initialize once
                self._session_id = None
                sid = await self._ensure_session(http)
                if sid:
                    headers["mcp-session-id"] = sid
                resp = await http.post(self.mcp_url, headers=headers, json=payload)
            resp.raise_for_status()
            return _extract_mcp_result_payload(_parse_rpc_response(resp))


def _validate_loopback_cdp_url(raw_url: str) -> str:
    if not raw_url or not isinstance(raw_url, str):
        raise BrowserToolError("MISSING_CDP_URL", "GPM API did not return a CDP debugging URL")
    u = raw_url.strip()
    if not (u.startswith("ws://") or u.startswith("http://")):
        u = "http://" + u
    parsed = urlparse(u)
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise BrowserToolError("UNSAFE_CDP_HOST", "Refusing non-loopback CDP endpoint")
    return u


def _find_cdp_in_obj(obj: Any) -> Optional[str]:
    if isinstance(obj, str):
        s = obj.strip()
        if s.startswith("{") or s.startswith("["):
            try:
                return _find_cdp_in_obj(json.loads(s))
            except Exception:
                return None
        return None
    if isinstance(obj, dict):
        for key in (
            "websocket_debugging_url",
            "webSocketDebuggerUrl",
            "ws_url",
            "cdp_url",
            "remote_debugging_address",
            "debugging_address",
            "debug_address",
        ):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for val in obj.values():
            found = _find_cdp_in_obj(val)
            if found:
                return found
        port = obj.get("remote_debugging_port")
        if isinstance(port, int) and port > 0:
            return f"http://127.0.0.1:{port}"
    elif isinstance(obj, list):
        for item in obj:
            found = _find_cdp_in_obj(item)
            if found:
                return found
    return None


@dataclass
class BrowserSession:
    session_id: str
    profile_id: str
    cdp_url: str
    browser: Browser
    context: BrowserContext
    profile_name: str = ""
    tabs: Dict[str, Page] = field(default_factory=dict)
    page_to_tab_id: Dict[int, str] = field(default_factory=dict)
    active_tab_id: str = ""
    active_frame_hint: Optional[str] = None
    tab_counter: int = 0
    connected: bool = True
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    console_logs: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=500))
    network_requests: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=500))
    network_by_id: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    network_responses: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    dialogs: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=50))
    pending_dialog_action: Dict[str, Any] = field(default_factory=lambda: {"action": "dismiss", "prompt_text": ""})
    popups: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=50))
    downloads: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    snapshot_refs: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    cdp_client: Optional[CDPSession] = None
    blocked_resource_types: set[str] = field(default_factory=set)
    blocked_url_patterns: List[str] = field(default_factory=list)
    route_bound: bool = False

    def next_tab_id(self) -> str:
        self.tab_counter += 1
        return f"tab_{self.tab_counter}"


class BrowserSessionManager:
    def __init__(self, gpm_mcp_url: str, gpm_bearer_token: str):
        self._gpm = LocalGPMClient(gpm_mcp_url, gpm_bearer_token)
        self._playwright: Optional[Playwright] = None
        self._sessions: Dict[str, BrowserSession] = {}
        self._profile_to_session: Dict[str, str] = {}
        self._known_cdp_urls: Dict[str, str] = {}
        self._global_lock = asyncio.Lock()

    def remember_cdp_from_gpm_response(self, profile_id: str, payload: Any) -> None:
        if not profile_id:
            return
        cdp_raw = _find_cdp_in_obj(payload)
        if cdp_raw:
            try:
                self._known_cdp_urls[profile_id] = _validate_loopback_cdp_url(cdp_raw)
            except Exception:
                pass

    async def start(self) -> None:
        ensure_workspace_dirs()
        if self._playwright is None:
            self._playwright = await async_playwright().start()

    async def stop(self) -> None:
        for sid in list(self._sessions.keys()):
            try:
                await self.disconnect(sid)
            except Exception:
                pass
        if self._playwright is not None:
            try:
                await self._playwright.stop()
            finally:
                self._playwright = None

    def _register_page(self, session: BrowserSession, page: Page, is_popup: bool = False) -> str:
        pid = id(page)
        if pid in session.page_to_tab_id:
            return session.page_to_tab_id[pid]
        tab_id = session.next_tab_id()
        session.tabs[tab_id] = page
        session.page_to_tab_id[pid] = tab_id
        if not session.active_tab_id:
            session.active_tab_id = tab_id
        if is_popup:
            session.popups.append({
                "tab_id": tab_id,
                "url": page.url,
                "ts": int(time.time()),
            })

        def _on_console(msg: Any) -> None:
            session.console_logs.append({
                "ts": int(time.time()),
                "tab_id": tab_id,
                "type": msg.type,
                "text": (msg.text or "")[:1000],
            })

        def _on_pageerror(err: Any) -> None:
            session.console_logs.append({
                "ts": int(time.time()),
                "tab_id": tab_id,
                "type": "pageerror",
                "text": str(err)[:1000],
            })

        def _on_request(req: Any) -> None:
            req_id = f"req_{id(req)}"
            raw_hdrs = dict(req.headers or {})
            entry = {
                "request_id": req_id,
                "ts": int(time.time()),
                "tab_id": tab_id,
                "method": req.method,
                "url": req.url,
                "resource_type": req.resource_type,
                "headers": redact_headers(raw_hdrs),
                "_raw_headers": raw_hdrs,
                "status": None,
            }
            session.network_requests.append(entry)
            session.network_by_id[req_id] = entry
            if len(session.network_by_id) > 600:
                oldest = next(iter(session.network_by_id))
                session.network_by_id.pop(oldest, None)
                session.network_responses.pop(oldest, None)

        async def _capture_response(resp: Any) -> None:
            req_id = f"req_{id(resp.request)}"
            raw_resp_hdrs = dict(resp.headers or {})
            entry = session.network_by_id.get(req_id)
            if entry is not None:
                entry["status"] = resp.status
                entry["response_headers"] = redact_headers(raw_resp_hdrs)
                entry["_raw_response_headers"] = raw_resp_hdrs
            ct = (resp.headers or {}).get("content-type", "")
            body_preview = ""
            if any(k in ct.lower() for k in ("json", "text", "xml", "javascript")):
                try:
                    raw_text = await resp.text()
                    body_preview = raw_text[:8000]
                except Exception:
                    body_preview = ""
            session.network_responses[req_id] = {
                "request_id": req_id,
                "url": resp.url,
                "status": resp.status,
                "headers": redact_headers(raw_resp_hdrs),
                "_raw_headers": raw_resp_hdrs,
                "body_preview": body_preview,
            }

        def _on_response(resp: Any) -> None:
            asyncio.create_task(_capture_response(resp))

        async def _handle_dialog(dialog: Dialog) -> None:
            act = session.pending_dialog_action.get("action", "dismiss")
            prompt_text = session.pending_dialog_action.get("prompt_text", "")
            session.dialogs.append({
                "ts": int(time.time()),
                "tab_id": tab_id,
                "type": dialog.type,
                "message": dialog.message[:500],
                "handled_with": act,
            })
            try:
                if act == "accept":
                    await dialog.accept(prompt_text or None)
                else:
                    await dialog.dismiss()
            except Exception:
                pass

        def _on_dialog(dialog: Dialog) -> None:
            asyncio.create_task(_handle_dialog(dialog))

        def _on_close(_: Any) -> None:
            session.tabs.pop(tab_id, None)
            session.page_to_tab_id.pop(pid, None)
            if session.active_tab_id == tab_id:
                session.active_tab_id = next(iter(session.tabs.keys()), "")

        page.on("console", _on_console)
        page.on("pageerror", _on_pageerror)
        page.on("request", _on_request)
        page.on("response", _on_response)
        page.on("dialog", _on_dialog)
        page.on("close", _on_close)
        return tab_id

    async def _setup_cdp_downloads(self, session: BrowserSession, page: Page) -> None:
        downloads_dir = (WORKSPACE_ROOT / "downloads").resolve()
        downloads_dir.mkdir(parents=True, exist_ok=True)
        try:
            cdp = await session.browser.new_browser_cdp_session()
        except Exception:
            cdp = await self.get_cdp_session(session, page)

        try:
            await cdp.send("Browser.setDownloadBehavior", {
                "behavior": "allowAndName",
                "downloadPath": str(downloads_dir),
                "eventsEnabled": True,
            })
        except Exception as exc:
            log.warning("Could not configure CDP Browser.setDownloadBehavior: %s", exc)
            return

        if getattr(session, "_cdp_dl_bound", False):
            return
        session._cdp_dl_bound = True  # type: ignore[attr-defined]
        session._browser_cdp_client = cdp  # type: ignore[attr-defined]

        def _on_will_begin(params: Dict[str, Any]) -> None:
            guid = str(params.get("guid") or secrets.token_hex(4))
            suggested = str(params.get("suggestedFilename") or f"download_{guid}")
            safe_name = suggested.replace("/", "_").replace("\\", "_").replace("..", "_").strip() or f"download_{guid}"
            session.downloads[guid] = {
                "download_id": guid,
                "filename": safe_name,
                "url": str(params.get("url") or ""),
                "state": "in_progress",
                "received_bytes": 0,
                "total_bytes": 0,
                "size_bytes": 0,
                "ts": int(time.time()),
            }

        def _on_progress(params: Dict[str, Any]) -> None:
            guid = str(params.get("guid") or "")
            rec = session.downloads.get(guid)
            if rec is None:
                return
            state = str(params.get("state") or "")
            rec["received_bytes"] = int(params.get("receivedBytes") or 0)
            rec["total_bytes"] = int(params.get("totalBytes") or 0)
            if state == "completed":
                raw_path = downloads_dir / guid
                if raw_path.exists():
                    dest = resolve_workspace_path("downloads", rec["filename"], must_exist=False)
                    if dest.exists():
                        dest = resolve_workspace_path("downloads", f"{guid[:6]}_{rec['filename']}", must_exist=False)
                    try:
                        raw_path.replace(dest)
                        rec["filename"] = dest.name
                        rec["size_bytes"] = dest.stat().st_size
                        rec["state"] = "completed"
                    except Exception as exc:
                        rec["state"] = f"failed: {exc}"
                else:
                    rec["state"] = "completed"
            elif state == "canceled":
                rec["state"] = "canceled"

        cdp.on("Browser.downloadWillBegin", _on_will_begin)
        cdp.on("Browser.downloadProgress", _on_progress)
        cdp.on("Page.downloadWillBegin", _on_will_begin)
        cdp.on("Page.downloadProgress", _on_progress)

    async def _attach_cdp(self, profile_id: str, cdp_url: str, existing_session_id: Optional[str] = None, profile_name: str = "") -> BrowserSession:
        await self.start()
        assert self._playwright is not None
        browser = await self._playwright.chromium.connect_over_cdp(cdp_url, timeout=15000)
        contexts = browser.contexts
        if not contexts:
            raise BrowserToolError("NO_CONTEXT", "Connected browser has no active context")
        context = contexts[0]
        sid = existing_session_id or f"sess_{secrets.token_hex(4)}"
        session = BrowserSession(
            session_id=sid,
            profile_id=profile_id,
            cdp_url=cdp_url,
            browser=browser,
            context=context,
            profile_name=profile_name,
        )

        def _on_disconnected(_: Any) -> None:
            session.connected = False

        browser.on("disconnected", _on_disconnected)
        context.on("page", lambda p: self._register_page(session, p, is_popup=True))

        for page in context.pages:
            self._register_page(session, page, is_popup=False)
        if not session.tabs:
            new_page = await context.new_page()
            self._register_page(session, new_page, is_popup=False)

        _, first_page = self.get_active_page(session)
        await self._setup_cdp_downloads(session, first_page)

        self._sessions[sid] = session
        self._profile_to_session[profile_id] = sid
        return session

    async def _prune_stale_sessions_unlocked(self, idle_ttl_sec: int = 7200) -> None:
        now = time.time()
        to_drop: List[BrowserSession] = []
        for s in list(self._sessions.values()):
            is_dead = not s.connected or not s.browser.is_connected()
            is_expired = (now - s.last_used) > idle_ttl_sec
            if is_dead or is_expired:
                to_drop.append(s)
        for s in to_drop:
            self._sessions.pop(s.session_id, None)
            if self._profile_to_session.get(s.profile_id) == s.session_id:
                self._profile_to_session.pop(s.profile_id, None)
            s.connected = False
            try:
                await s.browser.close()
            except Exception:
                pass

    async def connect(self, http: httpx.AsyncClient, profile_id: str, start_if_needed: bool = True) -> BrowserSession:
        if not profile_id:
            raise BrowserToolError("INVALID_ARGUMENT", "profile_id is required")
        async with self._global_lock:
            await self._prune_stale_sessions_unlocked()
            existing_sid = self._profile_to_session.get(profile_id)
            if not existing_sid:
                p_lower = profile_id.strip().lower()
                for s in self._sessions.values():
                    if s.profile_name and s.profile_name.strip().lower() == p_lower:
                        existing_sid = s.session_id
                        break
            if existing_sid and existing_sid in self._sessions:
                sess = self._sessions[existing_sid]
                if sess.connected and sess.browser.is_connected():
                    sess.last_used = time.time()
                    return sess
                # Auto-reconnect stale session
                return await self._reconnect_locked(http, sess)

            status_info: Any = None
            cdp_from_status: Optional[str] = None
            status_is_running: Optional[bool] = None
            resolved_profile_id = profile_id
            resolved_profile_name = ""
            try:
                status_info = await self._gpm.call_tool(http, "get_profile_status", {"id": profile_id})
                if isinstance(status_info, dict):
                    sdata = status_info.get("data") if isinstance(status_info.get("data"), dict) else status_info
                    if isinstance(sdata, dict):
                        resolved_pid = str(sdata.get("profile_id") or "").strip()
                        if resolved_pid:
                            resolved_profile_id = resolved_pid
                        resolved_profile_name = str(sdata.get("profile_name") or "").strip()
                        if "is_running" in sdata:
                            status_is_running = bool(sdata.get("is_running"))
                cdp_from_status = _find_cdp_in_obj(status_info)
            except Exception as exc:
                log.debug("get_profile_status lookup skipped for %s: %s", profile_id, exc)

            if resolved_profile_id != profile_id:
                existing_sid = self._profile_to_session.get(resolved_profile_id)
                if existing_sid and existing_sid in self._sessions:
                    sess = self._sessions[existing_sid]
                    if sess.connected and sess.browser.is_connected():
                        sess.last_used = time.time()
                        return sess
                    return await self._reconnect_locked(http, sess)

            try:
                profile_info = await self._gpm.call_tool(http, "get_profile", {"id": resolved_profile_id})
            except BrowserToolError as exc:
                if "not found" in exc.message.lower() or "404" in exc.message:
                    raise BrowserToolError("PROFILE_NOT_FOUND", exc.message) from exc
                raise
            if isinstance(profile_info, dict) and profile_info.get("success") is False:
                msg = str(profile_info.get("message") or "Profile not found")
                raise BrowserToolError("PROFILE_NOT_FOUND", msg)
            browser_type = ""
            if isinstance(profile_info, dict):
                pdata = profile_info.get("data") if isinstance(profile_info.get("data"), dict) else profile_info
                b_obj = pdata.get("browser") if isinstance(pdata.get("browser"), dict) else {}
                browser_type = str(
                    pdata.get("browser_type")
                    or pdata.get("browserType")
                    or b_obj.get("name")
                    or ""
                )
            if "firefox" in browser_type.lower():
                raise BrowserToolError(
                    "UNSUPPORTED_BROWSER",
                    "Firefox profiles do not use Chromium CDP; WebDriver BiDi is not yet implemented.",
                )

            if not resolved_profile_name and isinstance(profile_info, dict):
                pdata = profile_info.get("data") if isinstance(profile_info.get("data"), dict) else profile_info
                if isinstance(pdata, dict):
                    resolved_profile_name = str(pdata.get("name") or "").strip()
            cached_cdp = None if status_is_running is False else self._known_cdp_urls.get(resolved_profile_id)
            cdp_raw = cdp_from_status or _find_cdp_in_obj(profile_info) or cached_cdp
            if not cdp_raw and start_if_needed:
                started = await self._gpm.call_tool(http, "start_profile", {"id": resolved_profile_id})
                cdp_raw = _find_cdp_in_obj(started)
            cdp_url = _validate_loopback_cdp_url(cdp_raw or "")
            self._known_cdp_urls[resolved_profile_id] = cdp_url
            return await self._attach_cdp(resolved_profile_id, cdp_url, profile_name=resolved_profile_name)

    async def _reconnect_locked(self, http: httpx.AsyncClient, sess: BrowserSession) -> BrowserSession:
        try:
            await sess.browser.close()
        except Exception:
            pass
        try:
            return await self._attach_cdp(sess.profile_id, sess.cdp_url, existing_session_id=sess.session_id, profile_name=sess.profile_name)
        except Exception:
            try:
                status_info = await self._gpm.call_tool(http, "get_profile_status", {"id": sess.profile_id})
                live_cdp = _find_cdp_in_obj(status_info)
                if live_cdp:
                    cdp_url = _validate_loopback_cdp_url(live_cdp)
                    self._known_cdp_urls[sess.profile_id] = cdp_url
                    return await self._attach_cdp(sess.profile_id, cdp_url, existing_session_id=sess.session_id, profile_name=sess.profile_name)
            except Exception:
                pass
            started = await self._gpm.call_tool(http, "start_profile", {"id": sess.profile_id})
            cdp_url = _validate_loopback_cdp_url(_find_cdp_in_obj(started) or "")
            self._known_cdp_urls[sess.profile_id] = cdp_url
            return await self._attach_cdp(sess.profile_id, cdp_url, existing_session_id=sess.session_id, profile_name=sess.profile_name)

    async def reconnect(self, http: httpx.AsyncClient, session_id: Optional[str] = None, profile_id: Optional[str] = None) -> BrowserSession:
        async with self._global_lock:
            sess = self._resolve_session_unlocked(session_id=session_id, profile_id=profile_id)
            return await self._reconnect_locked(http, sess)

    async def disconnect(self, session_id: Optional[str] = None, profile_id: Optional[str] = None) -> Dict[str, Any]:
        async with self._global_lock:
            sess = self._resolve_session_unlocked(session_id=session_id, profile_id=profile_id)
            self._sessions.pop(sess.session_id, None)
            if self._profile_to_session.get(sess.profile_id) == sess.session_id:
                self._profile_to_session.pop(sess.profile_id, None)
            sess.connected = False
            try:
                # For connect_over_cdp, browser.close() detaches Playwright without closing Chrome
                await sess.browser.close()
            except Exception:
                pass
            return {
                "disconnected": True,
                "session_id": sess.session_id,
                "profile_id": sess.profile_id,
                "browser_kept_running": True,
            }

    def _resolve_session_unlocked(self, session_id: Optional[str] = None, profile_id: Optional[str] = None) -> BrowserSession:
        if session_id and session_id in self._sessions:
            return self._sessions[session_id]
        if profile_id:
            if profile_id in self._profile_to_session:
                sid = self._profile_to_session[profile_id]
                if sid in self._sessions:
                    return self._sessions[sid]
            p_lower = profile_id.strip().lower()
            for s in self._sessions.values():
                if s.profile_name and s.profile_name.strip().lower() == p_lower:
                    return s
        if not session_id and not profile_id and len(self._sessions) == 1:
            return next(iter(self._sessions.values()))
        raise BrowserToolError("SESSION_NOT_FOUND", "Browser session not found. Call browser_connect first.")

    async def get_session(self, http: httpx.AsyncClient, session_id: Optional[str] = None, profile_id: Optional[str] = None) -> BrowserSession:
        sess = self._resolve_session_unlocked(session_id=session_id, profile_id=profile_id)
        if not sess.connected or not sess.browser.is_connected():
            sess = await self.reconnect(http, session_id=sess.session_id)
        sess.last_used = time.time()
        return sess

    def get_active_page(self, sess: BrowserSession, tab_id: Optional[str] = None) -> Tuple[str, Page]:
        if tab_id is not None and str(tab_id).strip() != "":
            req_tid = str(tab_id).strip()
            page = sess.tabs.get(req_tid)
            if page is None or page.is_closed():
                raise BrowserToolError("TAB_NOT_FOUND", f"Tab '{req_tid}' not found")
            return req_tid, page
        tid = sess.active_tab_id
        if tid and tid in sess.tabs and not sess.tabs[tid].is_closed():
            return tid, sess.tabs[tid]
        for k, p in list(sess.tabs.items()):
            if not p.is_closed():
                sess.active_tab_id = k
                return k, p
        raise BrowserToolError("NO_ACTIVE_TAB", "No open tab available in browser session")

    def get_target_scope(self, sess: BrowserSession, page: Page) -> Any:
        if not sess.active_frame_hint:
            return page
        hint = sess.active_frame_hint
        for frame in page.frames:
            if frame.name == hint or hint in (frame.url or ""):
                return frame
        return page

    def list_sessions(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for s in list(self._sessions.values()):
            is_conn = bool(s.connected and s.browser.is_connected())
            if not is_conn:
                self._sessions.pop(s.session_id, None)
                if self._profile_to_session.get(s.profile_id) == s.session_id:
                    self._profile_to_session.pop(s.profile_id, None)
                continue
            out.append({
                "session_id": s.session_id,
                "profile_id": s.profile_id,
                "profile_name": s.profile_name,
                "connected": True,
                "active_tab_id": s.active_tab_id,
                "tab_count": len(s.tabs),
                "active_frame": s.active_frame_hint,
                "last_used": int(s.last_used),
            })
        return out

    async def get_cdp_session(self, sess: BrowserSession, page: Page) -> CDPSession:
        if sess.cdp_client is None:
            sess.cdp_client = await sess.context.new_cdp_session(page)
        return sess.cdp_client

    async def resolve_locator(
        self,
        sess: BrowserSession,
        page: Page,
        ref: Optional[str] = None,
        selector: Optional[str] = None,
        xpath: Optional[str] = None,
        role: Optional[str] = None,
        name: Optional[str] = None,
        text: Optional[str] = None,
    ) -> Locator:
        scope = self.get_target_scope(sess, page)
        if ref:
            meta = sess.snapshot_refs.get(ref)
            if not meta:
                raise BrowserToolError("STALE_REF", f"Reference '{ref}' not found. Run browser_snapshot first.")
            css_hint = meta.get("css_hint")
            r_role = meta.get("role")
            r_name = meta.get("name")
            if css_hint:
                loc = scope.locator(css_hint)
                if await loc.count() == 1:
                    return loc.first
            if r_role and r_name:
                loc = scope.get_by_role(r_role, name=r_name)
                if await loc.count() >= 1:
                    return loc.first
            if css_hint:
                return scope.locator(css_hint).first
            raise BrowserToolError("STALE_REF", f"Element for reference '{ref}' is no longer in DOM.")
        if selector:
            return scope.locator(selector).first
        if xpath:
            return scope.locator(f"xpath={xpath}").first
        if role:
            return scope.get_by_role(role, name=name).first if name else scope.get_by_role(role).first
        if text:
            return scope.get_by_text(text).first
        raise BrowserToolError("INVALID_LOCATOR", "Provide one of: ref, selector, xpath, role, or text")
