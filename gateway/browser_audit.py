"""Audit logging and header/secret redaction for WIN-GPM Browser Automation."""

import json
import logging
import re
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, Optional

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
}

SENSITIVE_CDP_METHODS = {
    "Storage.getCookies",
    "Network.getAllCookies",
    "Network.getCookies",
    "Browser.close",
    "Browser.crash",
}

ALLOWED_CDP_METHODS = {
    "Accessibility.getFullAXTree",
    "Accessibility.getPartialAXTree",
    "DOM.getDocument",
    "DOM.querySelector",
    "DOM.querySelectorAll",
    "DOM.getOuterHTML",
    "DOM.getBoxModel",
    "DOM.describeNode",
    "Page.getLayoutMetrics",
    "Page.getFrameTree",
    "Page.captureScreenshot",
    "Page.printToPDF",
    "Page.bringToFront",
    "Emulation.setDeviceMetricsOverride",
    "Emulation.clearDeviceMetricsOverride",
    "Network.getResponseBody",
    "Runtime.evaluate",
    "Input.dispatchMouseEvent",
    "Input.dispatchKeyEvent",
}


class AuditLogger:
    def __init__(self, log_path: Path):
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self._logger = logging.getLogger("win-gpm-browser-audit")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        if not self._logger.handlers:
            handler = RotatingFileHandler(
                log_path,
                maxBytes=5 * 1024 * 1024,
                backupCount=5,
                encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)

    def record(
        self,
        tool_name: str,
        status: str,
        profile_id: Optional[str] = None,
        session_id: Optional[str] = None,
        duration_ms: Optional[int] = None,
        error: Optional[str] = None,
    ) -> None:
        entry: Dict[str, Any] = {
            "ts": int(time.time()),
            "tool": tool_name,
            "profile_id": profile_id,
            "session_id": session_id,
            "status": status,
            "duration_ms": duration_ms,
        }
        if error:
            entry["error"] = error[:300]
        self._logger.info(json.dumps(entry, ensure_ascii=False))


def redact_headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    if not headers:
        return {}
    out: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            out[k] = "[REDACTED]"
        else:
            out[k] = v
    return out


_URL_CRED_RE = re.compile(r"([a-zA-Z0-9+.-]+://)([^:/@\s]+):([^@/\s]+)@")
_BARE_AT_PROXY_RE = re.compile(r"^([^:/@\s]+):([^@/\s]+)@([^:\s]+:\d{1,5})$")
_COLON_PROXY_RE = re.compile(r"^((?:[a-zA-Z0-9+.-]+://)?)([^:\s]+):(\d{1,5}):([^:\s]+):([^\s]+)$")


def mask_raw_proxy(raw_proxy: str) -> str:
    if not raw_proxy or not isinstance(raw_proxy, str):
        return raw_proxy
    s = raw_proxy.strip()
    if not s:
        return s
    s = _URL_CRED_RE.sub(r"\1[REDACTED]:[REDACTED]@", s)
    s = _BARE_AT_PROXY_RE.sub(r"[REDACTED]:[REDACTED]@\3", s)
    m = _COLON_PROXY_RE.match(s)
    if m:
        return f"{m.group(1)}{m.group(2)}:{m.group(3)}:[REDACTED]:[REDACTED]"
    return s


def redact_proxy_credentials(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = k.lower()
            if kl in ("raw_proxy", "proxy", "proxy_string") and isinstance(v, str):
                out[k] = mask_raw_proxy(v)
            elif kl in ("proxy_password", "password", "auth_password") and isinstance(v, str) and v:
                out[k] = "[REDACTED]"
            elif kl in ("proxy_username", "username", "auth_username") and isinstance(v, str) and v:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_proxy_credentials(v)
        return out
    if isinstance(obj, list):
        return [redact_proxy_credentials(item) for item in obj]
    return obj
