#!/usr/bin/env python3
"""Local HTTP reverse-proxy for GPMLoginGlobal API & MCP (9495) with CDP Browser.close and live profile status."""
from __future__ import annotations

import base64
import json
import os
import re
import select
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

UPSTREAM = os.environ.get("GPM_UPSTREAM", "http://127.0.0.1:9495").rstrip("/")
LISTEN_HOST = os.environ.get("GPM_PROXY_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("GPM_PROXY_PORT", "9497"))
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _is_tailscale_ipv4(ip: str) -> bool:
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
        return a == 100 and 64 <= b <= 127
    except ValueError:
        return False


def _detect_tailscale_ip() -> str:
    env_ip = os.environ.get("GPM_TAILSCALE_IP", "").strip()
    if env_ip:
        return env_ip
    for exe in ("tailscale", r"C:\Program Files\Tailscale\tailscale.exe"):
        try:
            res = subprocess.run(
                [exe, "ip", "-4"],
                capture_output=True, text=True, timeout=5, creationflags=NO_WINDOW,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    ip = line.strip()
                    if _is_tailscale_ipv4(ip):
                        return ip
        except Exception:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0]).strip()
            if _is_tailscale_ipv4(ip):
                return ip
    except Exception:
        pass
    return ""


class CDPForwardManager:
    """Expose local 127.0.0.1:<cdp_port> strictly on Tailscale IP for remote 2-machine FPlus/Selenium."""

    def __init__(self) -> None:
        self._bind_ip = _detect_tailscale_ip()
        self._lock = threading.Lock()
        self._servers: dict[int, tuple[socket.socket, threading.Event]] = {}

    def ensure_port(self, port: int) -> bool:
        try:
            port = int(port)
        except Exception:
            return False
        if port <= 0:
            return False
        with self._lock:
            if not self._bind_ip:
                self._bind_ip = _detect_tailscale_ip()
            if not self._bind_ip:
                return False
            if port in self._servers:
                return True
            srv: socket.socket | None = None
            for attempt in range(2):
                try:
                    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    srv.bind((self._bind_ip, port))
                    srv.listen(64)
                    srv.settimeout(1.0)
                    break
                except Exception:
                    if srv is not None:
                        try:
                            srv.close()
                        except Exception:
                            pass
                        srv = None
                    if attempt == 0:
                        refreshed = _detect_tailscale_ip()
                        if refreshed and refreshed != self._bind_ip:
                            self._bind_ip = refreshed
                            continue
                    return False
            if srv is None:
                return False
            stop_ev = threading.Event()
            self._servers[port] = (srv, stop_ev)
            t = threading.Thread(target=self._accept_loop, args=(port, srv, stop_ev), daemon=True)
            t.start()
            return True

    def close_port(self, port: int | None) -> None:
        if not port:
            return
        with self._lock:
            entry = self._servers.pop(port, None)
        if entry:
            srv, stop_ev = entry
            stop_ev.set()
            try:
                srv.close()
            except Exception:
                pass

    def _accept_loop(self, port: int, srv: socket.socket, stop_ev: threading.Event) -> None:
        while not stop_ev.is_set():
            try:
                client, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._pipe_conn, args=(client, port), daemon=True).start()

    @staticmethod
    def _pipe_conn(client: socket.socket, port: int) -> None:
        upstream: socket.socket | None = None
        try:
            upstream = socket.create_connection(("127.0.0.1", port), timeout=10)
            client.settimeout(None)
            upstream.settimeout(None)

            def _pump(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while True:
                        data = src.recv(65536)
                        if not data:
                            break
                        dst.sendall(data)
                except Exception:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass

            t1 = threading.Thread(target=_pump, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception:
            pass
        finally:
            for s in (client, upstream):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass


CDP_FORWARDER = CDPForwardManager()

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
CLOSE_RE = re.compile(r"^/api/v1/profiles/(?:stop|close)/([^/?]+)(?:\?.*)?$")
STATUS_ID_RE = re.compile(r"^/api/v1/profiles/status/([^/?]+)(?:\?.*)?$")
STATUS_ALL_RE = re.compile(r"^/api/v1/profiles/status/?(?:\?(.*))?$")

STATUS_TOOL_DEF = {
    "name": "get_profile_status",
    "description": (
        "Check live status of a GPMLogin profile (running/closed) by profile UUID (id) or profile name (name), "
        "returning profile_id, profile_name, remote_debugging_port, websocket_debugging_url, driver_port, and tab count "
        "so callers can attach without restarting. Omit id and name to list all running profiles."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "id": {
                "type": "string",
                "description": "Optional GPMLogin profile UUID or profile name. Omit both id and name to list all running profiles.",
            },
            "name": {
                "type": "string",
                "description": "Optional GPMLogin profile name. When provided, returns the matching profile_id and live status.",
            },
        },
    },
}


def _http_get_json(url: str, timeout: float = 8.0) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def fetch_all_profiles() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for page in range(1, 21):
        d = _http_get_json(f"{UPSTREAM}/api/v1/profiles?page={page}&per_page=100", timeout=8.0)
        if not isinstance(d, dict):
            break
        data_node = d.get("data")
        last_page = 1
        page_items: list[Any] = []
        if isinstance(data_node, dict):
            last_page = int(data_node.get("last_page") or 1)
            raw_list = data_node.get("data") or data_node.get("items") or []
            if isinstance(raw_list, list):
                page_items = raw_list
        elif isinstance(data_node, list):
            page_items = data_node
        if not page_items:
            break
        for p in page_items:
            if isinstance(p, dict):
                pid = str(p.get("id") or "")
                if pid and pid in seen_ids:
                    continue
                if pid:
                    seen_ids.add(pid)
                items.append(p)
        if page >= last_page:
            break
    return items


def resolve_profile_meta(identifier: str) -> tuple[str, str | None, str, bool]:
    """Resolve UUID or profile name to (profile_id, profile_name, storage_path, found)."""
    ident = identifier.strip()
    if not ident:
        return "", None, "", False

    if UUID_RE.match(ident):
        d = _http_get_json(f"{UPSTREAM}/api/v1/profiles/{urllib.parse.quote(ident)}", timeout=8.0)
        pdata = (d or {}).get("data") if isinstance(d, dict) else None
        if isinstance(pdata, dict) and pdata.get("id"):
            pid = str(pdata.get("id") or ident).strip()
            pname = str(pdata.get("name") or "").strip() or None
            sp = str(pdata.get("storage_path") or "").strip() or pid
            return pid, pname, sp, True
        return ident, None, ident, False

    # Not a UUID: search by profile name
    profiles = fetch_all_profiles()
    ident_lower = ident.lower()
    exact_match: dict[str, Any] | None = None
    ci_match: dict[str, Any] | None = None
    for p in profiles:
        pname = str(p.get("name") or "").strip()
        if pname == ident:
            exact_match = p
            break
        if ci_match is None and pname.lower() == ident_lower:
            ci_match = p

    chosen = exact_match or ci_match
    if chosen:
        pid = str(chosen.get("id") or "").strip()
        pname = str(chosen.get("name") or "").strip() or ident
        sp = str(chosen.get("storage_path") or "").strip() or pid
        return pid, pname, sp, True

    return "", ident, ident, False


def find_profile_processes(profile_id: str, storage_path: str) -> tuple[list[int], int | None, int | None]:
    if not profile_id and not storage_path:
        return [], None, None
    conds = []
    if profile_id:
        conds.append(f"$_.CommandLine -like '*{profile_id}*'")
    if storage_path:
        sp_esc = re.escape(storage_path)
        conds.append(f"$_.CommandLine -match 'ProfileGPM[/\\\\]{sp_esc}(\\x22|\\s|\\\\|$)'")
    where_expr = " -or ".join(conds)
    drv_match = f"$d.CommandLine -like '*{profile_id}*'" if profile_id else "$false"
    ps_parts = [
        "$procs = Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | Where-Object { ",
        where_expr,
        " }; ",
        "$pids = @($procs | ForEach-Object { $_.ProcessId }); ",
        "$port = $null; ",
        "foreach ($p in $procs) { if ($p.CommandLine -match '--remote-debugging-port=(\\d+)') { $port = [int]$matches[1]; break } }; ",
        "$drvPort = $null; ",
        "$drvs = Get-CimInstance Win32_Process -Filter \"Name='gpmdriver.exe' OR Name='chromedriver.exe'\"; ",
        f"foreach ($d in $drvs) {{ if ($d.CommandLine -match '--port=(\\d+)' -and ($pids -contains $d.ParentProcessId -or {drv_match})) {{ $drvPort = [int]$matches[1]; break }} }}; ",
        "@{ pids = $pids; port = $port; driver_port = $drvPort } | ConvertTo-Json -Compress",
    ]
    ps = "".join(ps_parts)
    enc = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    res = subprocess.run(
        ["powershell", "-NoProfile", "-EncodedCommand", enc],
        capture_output=True, text=True, timeout=15, creationflags=NO_WINDOW,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return [], None, None
    try:
        info = json.loads(res.stdout.strip())
        pids = info.get("pids") or []
        if isinstance(pids, int):
            pids = [pids]
        port = info.get("port")
        drv = info.get("driver_port")
        return [int(x) for x in pids], (int(port) if port else None), (int(drv) if drv else None)
    except Exception:
        return [], None, None


def inspect_cdp(cdp_port: int | None) -> dict[str, Any]:
    if not cdp_port:
        return {"cdp_ready": False, "websocket_debugging_url": None, "browser_version": None, "tabs_count": 0}
    ws_url = None
    browser_ver = None
    tabs_count = 0
    cdp_ready = False
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/version", timeout=2.5) as r:
            if r.status == 200:
                ver = json.loads(r.read().decode("utf-8"))
                ws_url = ver.get("webSocketDebuggerUrl")
                browser_ver = ver.get("Browser")
                cdp_ready = True
    except Exception:
        pass
    if cdp_ready:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=2.5) as r:
                tabs = json.loads(r.read().decode("utf-8"))
                if isinstance(tabs, list):
                    tabs_count = sum(1 for t in tabs if t.get("type") == "page")
        except Exception:
            pass
    return {
        "cdp_ready": cdp_ready,
        "websocket_debugging_url": ws_url,
        "browser_version": browser_ver,
        "tabs_count": tabs_count,
    }


def list_all_running_profiles() -> list[dict[str, Any]]:
    ps = (
        "$procs = Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | Where-Object { $_.CommandLine -match '--remote-debugging-port=(\\d+)' -and $_.CommandLine -notmatch '--type=' }; "
        "$out = @(); "
        "foreach ($p in $procs) { "
        "  $port = $null; if ($p.CommandLine -match '--remote-debugging-port=(\\d+)') { $port = [int]$matches[1] }; "
        "  $udir = $null; if ($p.CommandLine -match '--user-data-dir=\"?([^\"\\s]+)') { $udir = $matches[1] }; "
        "  $out += @{ pid = $p.ProcessId; remote_debugging_port = $port; user_data_dir = $udir } "
        "}; "
        "@($out) | ConvertTo-Json -Compress"
    )
    enc = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    res = subprocess.run(
        ["powershell", "-NoProfile", "-EncodedCommand", enc],
        capture_output=True, text=True, timeout=15, creationflags=NO_WINDOW,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return []
    try:
        items = json.loads(res.stdout.strip())
        if isinstance(items, dict):
            items = [items]
        if not isinstance(items, list):
            return []
    except Exception:
        return []

    profiles = fetch_all_profiles()
    by_sp: dict[str, dict[str, Any]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    for p in profiles:
        pid = str(p.get("id") or "").strip()
        sp = str(p.get("storage_path") or "").strip()
        if pid:
            by_id[pid.lower()] = p
        if sp:
            by_sp[sp.lower()] = p

    enriched: list[dict[str, Any]] = []
    for item in items:
        udir = str(item.get("user_data_dir") or "").rstrip("\\/")
        leaf = os.path.basename(udir).lower() if udir else ""
        matched = by_id.get(leaf) or by_sp.get(leaf)
        port = item.get("remote_debugging_port")
        cdp_info = inspect_cdp(port if isinstance(port, int) else None)
        enriched.append({
            "profile_id": str(matched.get("id")) if matched else None,
            "profile_name": str(matched.get("name")) if matched else None,
            "storage_path": str(matched.get("storage_path")) if matched else (os.path.basename(udir) if udir else None),
            "pid": item.get("pid"),
            "remote_debugging_port": port,
            "websocket_debugging_url": cdp_info["websocket_debugging_url"],
            "cdp_ready": cdp_info["cdp_ready"],
            "tabs_count": cdp_info["tabs_count"],
            "user_data_dir": item.get("user_data_dir"),
        })
    return enriched


def get_profile_status_real(identifier: str) -> dict[str, Any]:
    pid, pname, sp, found = resolve_profile_meta(identifier)
    if not pid:
        return {
            "profile_id": None,
            "profile_name": pname,
            "storage_path": None,
            "found": False,
            "status": "not_found",
            "is_running": False,
            "remote_debugging_port": None,
            "websocket_debugging_url": None,
            "driver_port": None,
            "cdp_ready": False,
            "browser_version": None,
            "tabs_count": 0,
            "process_count": 0,
            "pids": [],
        }

    pids, cdp_port, driver_port = find_profile_processes(pid, sp)
    is_running = len(pids) > 0
    cdp_info = inspect_cdp(cdp_port if is_running else None)
    if is_running and cdp_port and cdp_info["cdp_ready"]:
        CDP_FORWARDER.ensure_port(cdp_port)
    return {
        "profile_id": pid,
        "profile_name": pname,
        "storage_path": sp,
        "found": found,
        "status": "running" if is_running else "closed",
        "is_running": is_running,
        "remote_debugging_port": cdp_port if is_running else None,
        "websocket_debugging_url": cdp_info["websocket_debugging_url"],
        "driver_port": driver_port if is_running else None,
        "cdp_ready": cdp_info["cdp_ready"],
        "browser_version": cdp_info["browser_version"],
        "tabs_count": cdp_info["tabs_count"],
        "process_count": len(pids),
        "pids": pids,
    }


def send_cdp_browser_close(cdp_port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/version", timeout=3) as r:
            ver = json.loads(r.read().decode("utf-8"))
        ws_url = str(ver.get("webSocketDebuggerUrl") or "")
        if not ws_url:
            return False
        parsed = urllib.parse.urlsplit(ws_url)
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{cdp_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", cdp_port), timeout=4) as sock:
            sock.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    return False
                buf += chunk
            payload = json.dumps({"id": 1, "method": "Browser.close"}).encode("utf-8")
            mask = os.urandom(4)
            length = len(payload)
            header = struct.pack("!BB", 0x81, 0x80 | length) if length < 126 else struct.pack("!BBH", 0x81, 0x80 | 126, length)
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            sock.sendall(header + mask + masked)
            sock.settimeout(2.0)
            try:
                sock.recv(1024)
            except Exception:
                pass
        return True
    except Exception:
        return False


def force_kill_pids(pids: list[int]) -> None:
    if not pids:
        return
    pid_list = ",".join(str(p) for p in pids)
    ps = f"Stop-Process -Id {pid_list} -Force -ErrorAction SilentlyContinue"
    enc = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", enc], capture_output=True, timeout=12, creationflags=NO_WINDOW)


def close_profile_real(identifier: str) -> dict[str, Any]:
    pid, pname, sp, found = resolve_profile_meta(identifier)
    if not pid:
        return {
            "profile_id": None,
            "profile_name": pname,
            "storage_path": None,
            "found": False,
            "cdp_port": None,
            "cdp_closed": False,
            "remaining_processes": 0,
        }
    pids, cdp_port, _ = find_profile_processes(pid, sp)
    CDP_FORWARDER.close_port(cdp_port)
    cdp_closed = False
    if cdp_port:
        cdp_closed = send_cdp_browser_close(cdp_port)
        if cdp_closed:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                time.sleep(0.4)
                rem_pids, _, _ = find_profile_processes(pid, sp)
                if not rem_pids:
                    return {
                        "profile_id": pid,
                        "profile_name": pname,
                        "storage_path": sp,
                        "found": found,
                        "cdp_port": cdp_port,
                        "cdp_closed": True,
                        "remaining_processes": 0,
                    }
    rem_pids, _, _ = find_profile_processes(pid, sp)
    if rem_pids:
        force_kill_pids(rem_pids)
        time.sleep(0.5)
        rem_pids, _, _ = find_profile_processes(pid, sp)
    return {
        "profile_id": pid,
        "profile_name": pname,
        "storage_path": sp,
        "found": found,
        "cdp_port": cdp_port,
        "cdp_closed": cdp_closed,
        "remaining_processes": len(rem_pids),
    }


def inject_status_tool_into_tools_list(raw: bytes, content_type: str) -> bytes:
    text = raw.decode("utf-8", errors="replace")
    if "text/event-stream" in content_type.lower():
        out_lines = []
        for line in text.splitlines():
            if line.startswith("data: "):
                try:
                    obj = json.loads(line[6:])
                    tools = (obj.get("result") or {}).get("tools")
                    if isinstance(tools, list) and not any(t.get("name") == "get_profile_status" for t in tools):
                        tools.append(STATUS_TOOL_DEF)
                        line = "data: " + json.dumps(obj, ensure_ascii=False)
                except Exception:
                    pass
            out_lines.append(line)
        return ("\n".join(out_lines) + ("\n" if text.endswith("\n") else "")).encode("utf-8")
    try:
        obj = json.loads(text)
        tools = (obj.get("result") or {}).get("tools")
        if isinstance(tools, list) and not any(t.get("name") == "get_profile_status" for t in tools):
            tools.append(STATUS_TOOL_DEF)
            return json.dumps(obj, ensure_ascii=False).encode("utf-8")
    except Exception:
        pass
    return raw


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _send_json(self, code: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _handle(self, method: str) -> None:
        m_close = CLOSE_RE.match(self.path)
        if m_close and method in ("GET", "POST"):
            ident = urllib.parse.unquote(m_close.group(1)).strip()
            try:
                res = close_profile_real(ident)
                ok = bool(res.get("found", True)) and res["remaining_processes"] == 0
                self._send_json(200, {
                    "success": ok,
                    "data": res,
                    "message": "OK" if res.get("found", True) else "Profile not found",
                    "sender": "GPMLogin-CDP-Close-Proxy",
                })
            except Exception as exc:
                self._send_json(500, {"success": False, "data": None, "message": str(exc), "sender": "GPMLogin-CDP-Close-Proxy"})
            return

        m_status = STATUS_ID_RE.match(self.path)
        if m_status and method in ("GET", "POST"):
            ident = urllib.parse.unquote(m_status.group(1)).strip()
            try:
                res = get_profile_status_real(ident)
                self._send_json(200, {
                    "success": bool(res.get("found", False)),
                    "data": res,
                    "message": "OK" if res.get("found") else "Profile not found",
                    "sender": "GPMLogin-CDP-Close-Proxy",
                })
            except Exception as exc:
                self._send_json(500, {"success": False, "data": None, "message": str(exc), "sender": "GPMLogin-CDP-Close-Proxy"})
            return

        m_all = STATUS_ALL_RE.match(self.path)
        if m_all and method in ("GET", "POST"):
            try:
                qs = urllib.parse.parse_qs(m_all.group(1) or "")
                ident = ""
                for key in ("id", "profile_id", "name", "profile_name", "profile"):
                    if key in qs and qs[key]:
                        ident = str(qs[key][0]).strip()
                        if ident:
                            break
                if ident:
                    res = get_profile_status_real(ident)
                    self._send_json(200, {
                        "success": bool(res.get("found", False)),
                        "data": res,
                        "message": "OK" if res.get("found") else "Profile not found",
                        "sender": "GPMLogin-CDP-Close-Proxy",
                    })
                else:
                    items = list_all_running_profiles()
                    self._send_json(200, {
                        "success": True,
                        "data": {"running_count": len(items), "profiles": items},
                        "message": "OK",
                        "sender": "GPMLogin-CDP-Close-Proxy",
                    })
            except Exception as exc:
                self._send_json(500, {"success": False, "data": None, "message": str(exc), "sender": "GPMLogin-CDP-Close-Proxy"})
            return

        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length > 0 else None

        is_tools_list = False
        if method == "POST" and self.path.split("?", 1)[0] == "/mcp" and body:
            try:
                rpc = json.loads(body.decode("utf-8"))
                if isinstance(rpc, dict):
                    rpc_method = rpc.get("method")
                    if rpc_method == "tools/list":
                        is_tools_list = True
                    elif rpc_method == "tools/call":
                        params = rpc.get("params") or {}
                        tname = str(params.get("name") or "").strip()
                        args = params.get("arguments") or {}
                        session_hdr = self.headers.get("Mcp-Session-Id") or self.headers.get("mcp-session-id")
                        extra = {"Mcp-Session-Id": session_hdr} if session_hdr else None
                        if tname in ("stop_profile", "close_profile"):
                            ident = str(
                                args.get("id")
                                or args.get("profile_id")
                                or args.get("name")
                                or args.get("profile_name")
                                or ""
                            ).strip()
                            if ident:
                                res = close_profile_real(ident)
                                ok = bool(res.get("found", True)) and res["remaining_processes"] == 0
                                self._send_json(200, {
                                    "jsonrpc": "2.0",
                                    "id": rpc.get("id"),
                                    "result": {
                                        "content": [{
                                            "type": "text",
                                            "text": json.dumps({
                                                "success": ok,
                                                "data": res,
                                                "message": "OK" if ok else ("Profile not found" if not res.get("found") else "Failed to close profile"),
                                                "sender": "GPMLogin-CDP-Close-Proxy",
                                            }, ensure_ascii=False),
                                        }],
                                        "isError": not ok,
                                    },
                                }, extra_headers=extra)
                                return
                        elif tname in ("get_profile_status", "profile_status", "check_profile_status"):
                            ident = str(
                                args.get("id")
                                or args.get("profile_id")
                                or args.get("name")
                                or args.get("profile_name")
                                or ""
                            ).strip()
                            if ident:
                                res_data = get_profile_status_real(ident)
                                ok = bool(res_data.get("found", False))
                                msg = "OK" if ok else "Profile not found"
                            else:
                                items = list_all_running_profiles()
                                res_data = {"running_count": len(items), "profiles": items}
                                ok = True
                                msg = "OK"
                            self._send_json(200, {
                                "jsonrpc": "2.0",
                                "id": rpc.get("id"),
                                "result": {
                                    "content": [{
                                        "type": "text",
                                        "text": json.dumps({
                                            "success": ok,
                                            "data": res_data,
                                            "message": msg,
                                            "sender": "GPMLogin-CDP-Close-Proxy",
                                        }, ensure_ascii=False),
                                    }],
                                    "isError": False,
                                },
                            }, extra_headers=extra)
                            return
            except Exception:
                pass

        fwd_path = self.path
        if "/profiles/start/" in fwd_path and "ChromeExtensions" in urllib.parse.unquote(fwd_path):
            parsed_url = urllib.parse.urlsplit(fwd_path)
            pairs = urllib.parse.parse_qsl(parsed_url.query, keep_blank_values=True)
            new_pairs = []
            for k, v in pairs:
                if k == "addition_args":
                    v = re.sub(
                        r'[A-Za-z]:\\[^"]*?ChromeExtensions\\',
                        r'D:\\Drive\\FPlusExtensions\\',
                        v,
                        flags=re.IGNORECASE,
                    )
                new_pairs.append((k, v))
            fwd_path = urllib.parse.urlunsplit((
                parsed_url.scheme,
                parsed_url.netloc,
                parsed_url.path,
                urllib.parse.urlencode(new_pairs, quote_via=urllib.parse.quote),
                parsed_url.fragment,
            ))

        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection")}
        req = urllib.request.Request(f"{UPSTREAM}{fwd_path}", data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                if resp.status == 200 and "/profiles/start/" in self.path:
                    try:
                        s_obj = json.loads(raw.decode("utf-8", errors="replace"))
                        data_node = (s_obj.get("data") or {}) if isinstance(s_obj, dict) else {}
                        port_val = data_node.get("remote_debugging_port")
                        if not port_val and isinstance(data_node.get("remote_debugging_address"), str) and ":" in data_node["remote_debugging_address"]:
                            port_val = data_node["remote_debugging_address"].rsplit(":", 1)[1]
                        if port_val:
                            CDP_FORWARDER.ensure_port(int(port_val))
                    except Exception:
                        pass
                if is_tools_list and resp.status == 200:
                    raw = inject_status_tool_into_tools_list(raw, ctype)
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        except urllib.error.HTTPError as e:
            raw = e.read()
            self.send_response(e.code)
            self.send_header("Content-Type", e.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except Exception as exc:
            self._send_json(502, {"success": False, "data": None, "message": f"Upstream error: {exc}"})

    def do_GET(self) -> None: self._handle("GET")
    def do_POST(self) -> None: self._handle("POST")
    def do_PUT(self) -> None: self._handle("PUT")
    def do_DELETE(self) -> None: self._handle("DELETE")


if __name__ == "__main__":
    srv = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), ProxyHandler)
    srv.serve_forever()
