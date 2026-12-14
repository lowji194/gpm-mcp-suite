#!/usr/bin/env python3
"""Local client-side bridge service for 2-machine FPlus/Selenium <-> remote win-gpm over Tailscale."""
from __future__ import annotations

import json
import os
import re
import select
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

REMOTE_API = os.environ.get("GPM_REMOTE_API_URL", "").rstrip("/")
REMOTE_CDP_HOST = os.environ.get("GPM_REMOTE_CDP_HOST", "100.83.164.91").strip()
LISTEN_HOST = os.environ.get("GPM_BRIDGE_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("GPM_BRIDGE_PORT", "9498"))

CLOSE_RE = re.compile(r"^/api/v\d+/profiles/(?:stop|close)/([^/?]+)")


class LocalCDPTunnelManager:
    """Bind 127.0.0.1:<cdp_port> locally and tunnel TCP traffic to REMOTE_CDP_HOST:<cdp_port>."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tunnels: dict[int, tuple[socket.socket, threading.Event]] = {}
        self._profile_ports: dict[str, int] = {}

    def ensure_tunnel(self, port: int, profile_id: str | None = None) -> bool:
        if not port or port <= 0:
            return False
        with self._lock:
            if profile_id:
                self._profile_ports[profile_id] = port
            if port in self._tunnels:
                return True
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", port))
                srv.listen(64)
                srv.settimeout(1.0)
            except Exception:
                return False
            stop_ev = threading.Event()
            self._tunnels[port] = (srv, stop_ev)
            threading.Thread(target=self._accept_loop, args=(port, srv, stop_ev), daemon=True).start()
            return True

    def close_by_profile(self, profile_id: str) -> None:
        with self._lock:
            port = self._profile_ports.pop(profile_id, None)
        if port:
            self.close_port(port)

    def close_port(self, port: int) -> None:
        with self._lock:
            entry = self._tunnels.pop(port, None)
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
            upstream = socket.create_connection((REMOTE_CDP_HOST, port), timeout=10)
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


TUNNELS = LocalCDPTunnelManager()


def _rewrite_driver_path(driver_path: str) -> str:
    if not driver_path or os.path.exists(driver_path):
        return driver_path
    m = re.search(r"(GPMLoginGlobal[\\/]Browsers[\\/].+)$", driver_path, flags=re.IGNORECASE)
    if m:
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            candidate = os.path.join(appdata, m.group(1))
            if os.path.exists(candidate):
                return candidate
    return driver_path


class BridgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length > 0 else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection")}

        m_close = CLOSE_RE.match(self.path)
        if m_close:
            TUNNELS.close_by_profile(m_close.group(1))

        req = urllib.request.Request(f"{REMOTE_API}{self.path}", data=body, headers=headers, method=method)
        try:
            resp = None
            last_exc: Exception | None = None
            attempts = 2 if method == "GET" and "/profiles/start/" not in self.path else 1
            for attempt in range(attempts):
                try:
                    resp = urllib.request.urlopen(req, timeout=60)
                    break
                except urllib.error.HTTPError:
                    raise
                except Exception as exc:
                    last_exc = exc
                    if attempt + 1 < attempts:
                        time.sleep(1.0)
            if resp is None and last_exc is not None:
                raise last_exc
            with resp:
                raw = resp.read()
                if resp.status == 200 and "/profiles/start/" in self.path:
                    try:
                        obj = json.loads(raw.decode("utf-8", errors="replace"))
                        data = obj.get("data") if isinstance(obj, dict) else None
                        if isinstance(data, dict):
                            port = data.get("remote_debugging_port")
                            if not port and isinstance(data.get("remote_debugging_address"), str) and ":" in data["remote_debugging_address"]:
                                port = data["remote_debugging_address"].rsplit(":", 1)[1]
                            pid = str(data.get("profile_id") or "").strip() or None
                            if port and int(port) > 0:
                                TUNNELS.ensure_tunnel(int(port), pid)
                            if isinstance(data.get("driver_path"), str):
                                data["driver_path"] = _rewrite_driver_path(data["driver_path"])
                            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                    except Exception:
                        pass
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
            err = json.dumps({"success": False, "data": None, "message": f"Bridge error: {exc}"}).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)

    def do_GET(self) -> None: self._handle("GET")
    def do_POST(self) -> None: self._handle("POST")
    def do_PUT(self) -> None: self._handle("PUT")
    def do_DELETE(self) -> None: self._handle("DELETE")


if __name__ == "__main__":
    srv = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), BridgeHandler)
    srv.serve_forever()
