#!/usr/bin/env python3
"""Local stdio MCP bridge forwarding MCP client calls (Antigravity/Cursor/Claude) to WIN-GPM Gateway with Admin Bearer auth."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import httpx
import mcp.server.stdio
import mcp.types as types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"


def _load_env() -> tuple[str, str, str]:
    url = os.getenv("GPM_MCP_URL", "").strip()
    fallback_url = os.getenv("GPM_FALLBACK_URL", "").strip()
    token = os.getenv("GPM_ADMIN_TOKEN", "").strip()
    if ENV_FILE.is_file():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k == "GPM_MCP_URL" and not url:
                url = v
            elif k == "GPM_FALLBACK_URL" and not fallback_url:
                fallback_url = v
            elif k == "GPM_ADMIN_TOKEN" and not token:
                token = v
    if not url:
        url = "https://your-gpm-host.ts.net:8443/mcp"
    if not token:
        raise RuntimeError(f"Missing GPM_ADMIN_TOKEN in {ENV_FILE}")
    return url, fallback_url, token


class RemoteMCPClient:
    def __init__(self, url: str, token: str, fallback_url: str = "") -> None:
        self.url = url
        self.fallback_url = fallback_url
        self.token = token
        self.session_id: str | None = None
        self._req_id = 0
        self._lock = asyncio.Lock()
        self._http: httpx.AsyncClient | None = None

    async def _client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(timeout=httpx.Timeout(300.0, connect=10.0))
        return self._http

    async def aclose(self) -> None:
        if self._http is not None and not self._http.is_closed:
            await self._http.aclose()
            self._http = None

    def _headers(self) -> dict[str, str]:
        h = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            h["mcp-session-id"] = self.session_id
        return h

    @staticmethod
    def _parse_response(resp: httpx.Response) -> dict[str, Any]:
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
            raise RuntimeError("Empty SSE response from remote MCP")
        return resp.json()

    async def _post(self, payload: dict[str, Any], read_timeout: float = 300.0) -> httpx.Response:
        client = await self._client()
        timeout = httpx.Timeout(read_timeout, connect=10.0)
        try:
            return await client.post(self.url, headers=self._headers(), json=payload, timeout=timeout)
        except httpx.ConnectError:
            if self.fallback_url and self.fallback_url != self.url:
                self.url = self.fallback_url
                self.session_id = None
                return await client.post(self.url, headers=self._headers(), json=payload, timeout=timeout)
            raise

    async def _ensure_initialized(self) -> None:
        if self.session_id:
            return
        self._req_id += 1
        init_payload = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "gpm-mcp-stdio-bridge", "version": "1.1.0"},
            },
        }
        resp = await self._post(init_payload, read_timeout=30.0)
        resp.raise_for_status()
        sid = resp.headers.get("mcp-session-id")
        if sid:
            self.session_id = sid
        self._parse_response(resp)
        try:
            await self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}, read_timeout=15.0)
        except Exception:
            pass

    @staticmethod
    def _calc_timeout(params: dict[str, Any] | None) -> float:
        if not isinstance(params, dict):
            return 300.0
        args = params.get("arguments")
        if not isinstance(args, dict):
            return 300.0
        ms = args.get("total_timeout_ms") or args.get("timeout_ms")
        if isinstance(ms, (int, float)) and ms > 0:
            return max(300.0, (float(ms) / 1000.0) + 30.0)
        return 300.0

    async def rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        read_timeout = self._calc_timeout(params)
        async with self._lock:
            await self._ensure_initialized()
            for attempt in range(2):
                self._req_id += 1
                payload: dict[str, Any] = {"jsonrpc": "2.0", "id": self._req_id, "method": method}
                if params is not None:
                    payload["params"] = params
                resp = await self._post(payload, read_timeout=read_timeout)
                if resp.status_code in (400, 404) and attempt == 0:
                    self.session_id = None
                    await self._ensure_initialized()
                    continue
                resp.raise_for_status()
                sid = resp.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid
                data = self._parse_response(resp)
                if "error" in data and data["error"]:
                    err = data["error"]
                    msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
                    if attempt == 0 and "session" in msg.lower():
                        self.session_id = None
                        await self._ensure_initialized()
                        continue
                    raise RuntimeError(msg)
                return data.get("result") or {}
            raise RuntimeError("Remote MCP RPC failed after retry")


URL, FALLBACK_URL, TOKEN = _load_env()
REMOTE = RemoteMCPClient(URL, TOKEN, fallback_url=FALLBACK_URL)
SERVER = Server("gpm_mcp")


@SERVER.list_tools()
async def handle_list_tools() -> list[types.Tool]:
    res = await REMOTE.rpc("tools/list", {})
    out: list[types.Tool] = []
    for raw in res.get("tools", []):
        out.append(
            types.Tool(
                name=raw["name"],
                description=raw.get("description") or "",
                inputSchema=raw.get("inputSchema") or {"type": "object", "properties": {}},
            )
        )
    return out


@SERVER.call_tool(validate_input=False)
async def handle_call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
    try:
        res = await REMOTE.rpc("tools/call", {"name": name, "arguments": arguments or {}})
        blocks: list[types.ContentBlock] = []
        for item in res.get("content", []):
            if not isinstance(item, dict):
                continue
            itype = item.get("type")
            if itype == "image" and item.get("data"):
                blocks.append(
                    types.ImageContent(
                        type="image",
                        data=item["data"],
                        mimeType=item.get("mimeType") or "image/png",
                    )
                )
            elif itype == "text":
                blocks.append(types.TextContent(type="text", text=str(item.get("text") or "")))
            else:
                blocks.append(types.TextContent(type="text", text=json.dumps(item, ensure_ascii=False)))
        if not blocks:
            blocks.append(types.TextContent(type="text", text=json.dumps(res, ensure_ascii=False)))
        return types.CallToolResult(
            content=blocks,
            structuredContent=res.get("structuredContent"),
            isError=bool(res.get("isError", False)),
        )
    except Exception as exc:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"GPM MCP error: {exc}")],
            isError=True,
        )


async def main() -> None:
    try:
        async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
            await SERVER.run(
                read_stream,
                write_stream,
                InitializationOptions(
                    server_name="gpm_mcp",
                    server_version="1.1.0",
                    capabilities=SERVER.get_capabilities(
                        notification_options=NotificationOptions(),
                        experimental_capabilities={},
                    ),
                ),
            )
    finally:
        await REMOTE.aclose()


if __name__ == "__main__":
    asyncio.run(main())
