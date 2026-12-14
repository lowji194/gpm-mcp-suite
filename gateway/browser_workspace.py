"""Workspace file sandboxing for WIN-GPM Browser Automation."""

import base64
import os
from pathlib import Path
from typing import Dict, List

WORKSPACE_ROOT = Path(os.getenv("WORKSPACE_DIR", r"C:\ProgramData\GPM-OAuth-MCP-Gateway\workspace")).resolve()
ALLOWED_AREAS = ("uploads", "downloads", "screenshots", "exports", "temporary")
MAX_READ_BYTES = 2 * 1024 * 1024  # 2 MB cap for MCP responses


class WorkspaceSecurityError(ValueError):
    """Raised when a requested path violates workspace sandboxing."""


def ensure_workspace_dirs() -> None:
    WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
    for area in ALLOWED_AREAS:
        (WORKSPACE_ROOT / area).mkdir(parents=True, exist_ok=True)


def resolve_workspace_path(area: str, filename: str, must_exist: bool = False) -> Path:
    if area not in ALLOWED_AREAS:
        raise WorkspaceSecurityError(f"Invalid workspace area '{area}'. Allowed: {', '.join(ALLOWED_AREAS)}")
    if not filename or not isinstance(filename, str):
        raise WorkspaceSecurityError("Filename is required")
    clean = filename.strip().replace("\\", "/")
    if clean.startswith("/") or ":" in clean or "\x00" in clean:
        raise WorkspaceSecurityError("Absolute paths, drive letters, and null bytes are not allowed")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise WorkspaceSecurityError("Path traversal segments are not allowed")

    area_root = (WORKSPACE_ROOT / area).resolve()
    area_root.mkdir(parents=True, exist_ok=True)
    candidate = area_root.joinpath(*parts)

    # Reject symlinks anywhere along the path
    cur = area_root
    for part in parts:
        cur = cur / part
        if cur.exists() and cur.is_symlink():
            raise WorkspaceSecurityError("Symbolic links are not allowed in workspace")

    resolved = candidate.resolve()
    try:
        resolved.relative_to(area_root)
    except ValueError as exc:
        raise WorkspaceSecurityError("Resolved path escapes workspace boundary") from exc

    if must_exist and not resolved.is_file():
        raise FileNotFoundError(f"File not found in workspace/{area}: {filename}")
    return resolved


def list_workspace_files(area: str) -> List[Dict[str, object]]:
    if area not in ALLOWED_AREAS:
        raise WorkspaceSecurityError(f"Invalid workspace area '{area}'")
    area_root = (WORKSPACE_ROOT / area).resolve()
    area_root.mkdir(parents=True, exist_ok=True)
    items: List[Dict[str, object]] = []
    for entry in sorted(area_root.rglob("*")):
        if entry.is_file() and not entry.is_symlink():
            stat = entry.stat()
            items.append({
                "name": entry.relative_to(area_root).as_posix(),
                "area": area,
                "size_bytes": stat.st_size,
                "modified_ts": int(stat.st_mtime),
            })
    return items


def read_workspace_file(area: str, filename: str, as_base64: bool = False, max_read_bytes: int = MAX_READ_BYTES) -> Dict[str, object]:
    path = resolve_workspace_path(area, filename, must_exist=True)
    size = path.stat().st_size
    if size > max_read_bytes:
        raise ValueError(f"File size ({size} bytes) exceeds {max_read_bytes} byte limit")
    data = path.read_bytes()
    if as_base64:
        return {
            "name": filename,
            "area": area,
            "size_bytes": size,
            "encoding": "base64",
            "content": base64.b64encode(data).decode("ascii"),
        }
    try:
        text = data.decode("utf-8")
        return {
            "name": filename,
            "area": area,
            "size_bytes": size,
            "encoding": "utf-8",
            "content": text,
        }
    except UnicodeDecodeError:
        return {
            "name": filename,
            "area": area,
            "size_bytes": size,
            "encoding": "base64",
            "content": base64.b64encode(data).decode("ascii"),
        }
