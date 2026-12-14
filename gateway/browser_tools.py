"""56 Browser Automation MCP tools for WIN-GPM OAuth MCP Gateway."""

import asyncio
import base64
import fnmatch
import json
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from browser_audit import ALLOWED_CDP_METHODS, SENSITIVE_CDP_METHODS, AuditLogger
from browser_manager import BrowserSession, BrowserSessionManager, BrowserToolError
from browser_workspace import MAX_READ_BYTES, WorkspaceSecurityError, list_workspace_files, read_workspace_file, resolve_workspace_path

MAX_IMAGE_BYTES = 1_400_000
MAX_BATCH_STEPS = 20
MAX_BATCH_STEPS_ADMIN = 100
MAX_READ_BYTES_ADMIN = 20 * 1024 * 1024

# Shared schema fragments
_SESSION_PROPS: Dict[str, Any] = {
    "session_id": {"type": "string", "description": "Browser session ID (optional if only one active session)."},
    "profile_id": {"type": "string", "description": "GPM profile ID (optional alternative to session_id)."},
    "tab_id": {"type": "string", "description": "Target tab ID (optional, defaults to active tab)."},
}

_LOCATOR_PROPS: Dict[str, Any] = {
    "ref": {"type": "string", "description": "Element reference ID from browser_snapshot (e.g. e1)."},
    "selector": {"type": "string", "description": "CSS selector."},
    "xpath": {"type": "string", "description": "XPath expression."},
    "role": {"type": "string", "description": "ARIA role (e.g. button, textbox, link)."},
    "name": {"type": "string", "description": "Accessible name (used with role)."},
    "text": {"type": "string", "description": "Visible text to match."},
}


def _schema(props: Dict[str, Any], required: Optional[List[str]] = None) -> Dict[str, Any]:
    s: Dict[str, Any] = {"type": "object", "properties": props}
    if required:
        s["required"] = required
    return s


def _tool(
    name: str,
    description: str,
    props: Dict[str, Any],
    required: Optional[List[str]] = None,
    read_only: bool = False,
    destructive: bool = False,
) -> Dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": _schema(props, required),
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
        },
    }


BROWSER_TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    # 1. Session Management (5)
    _tool("browser_connect", "Start (if needed) and attach Playwright CDP to a GPM Chromium profile without resetting cookies/session.", {
        "profile_id": {"type": "string", "description": "GPM profile ID."},
        "start_if_needed": {"type": "boolean", "description": "Start profile via GPM API if not already running (default true)."},
    }, ["profile_id"]),
    _tool("browser_disconnect", "Detach Playwright from a browser session without closing the GPM browser window.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
    }),
    _tool("browser_status", "Get detailed status of a browser session including active tab, URL, title, and frame.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
    }, read_only=True),
    _tool("browser_list_sessions", "List all active Playwright browser sessions.", {}, read_only=True),
    _tool("browser_reconnect", "Reconnect Playwright CDP to an existing or dropped browser session.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
    }),

    # 2. Navigation & Tabs (8)
    _tool("browser_navigate", "Navigate the active or specified tab to a URL.", {
        **_SESSION_PROPS,
        "url": {"type": "string", "description": "Destination URL (http/https)."},
        "wait_until": {"type": "string", "enum": ["load", "domcontentloaded", "networkidle", "commit"]},
        "timeout_ms": {"type": "integer"},
    }, ["url"]),
    _tool("browser_back", "Navigate back in browser history.", {**_SESSION_PROPS, "timeout_ms": {"type": "integer"}, "wait_until": {"type": "string"}}),
    _tool("browser_forward", "Navigate forward in browser history.", {**_SESSION_PROPS, "timeout_ms": {"type": "integer"}, "wait_until": {"type": "string"}}),
    _tool("browser_reload", "Reload the current page.", {**_SESSION_PROPS, "timeout_ms": {"type": "integer"}, "wait_until": {"type": "string"}}),
    _tool("browser_tabs", "List all open tabs in the browser session with stable tab IDs, URLs, and titles.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
    }, read_only=True),
    _tool("browser_new_tab", "Open a new tab in the existing browser context and optionally navigate to a URL.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "url": {"type": "string"},
    }),
    _tool("browser_switch_tab", "Switch the active tab by tab_id.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "tab_id": {"type": "string", "description": "Target tab ID from browser_tabs."},
    }, ["tab_id"]),
    _tool("browser_close_tab", "Close a specific tab by tab_id.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "tab_id": {"type": "string"},
    }, ["tab_id"], destructive=True),

    # 3. Inspection & Observation (8)
    _tool("browser_snapshot", "Capture an accessibility & interactive DOM snapshot with stable ref IDs (e1, e2, ...) for reliable interaction.", {
        **_SESSION_PROPS,
        "selector": {"type": "string", "description": "Optional CSS selector to scope snapshot to a region."},
        "max_elements": {"type": "integer", "description": "Max interactive elements to return (default 150)."},
    }, read_only=True),
    _tool("browser_screenshot", "Capture a screenshot (viewport, full page, element, or clip region) and return MCP ImageContent.", {
        **_SESSION_PROPS,
        **_LOCATOR_PROPS,
        "full_page": {"type": "boolean"},
        "format": {"type": "string", "enum": ["auto", "png", "jpeg"], "description": "Image format (default auto: PNG, fallback JPEG if >1.4MB)."},
        "quality": {"type": "integer", "description": "JPEG quality 10-100 (default 75)."},
        "clip": {"type": "object", "properties": {
            "x": {"type": "number"}, "y": {"type": "number"},
            "width": {"type": "number"}, "height": {"type": "number"},
        }},
        "filename": {"type": "string", "description": "Optional filename in workspace/screenshots."},
    }, read_only=True),
    _tool("browser_get_html", "Get HTML content of the page or a target element.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "outer": {"type": "boolean"},
        "max_length": {"type": "integer"},
    }, read_only=True),
    _tool("browser_get_text", "Get visible text of the page or a target element.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "max_length": {"type": "integer"},
    }, read_only=True),
    _tool("browser_get_title", "Get the title of the current page.", {**_SESSION_PROPS}, read_only=True),
    _tool("browser_get_url", "Get the current URL of the tab.", {**_SESSION_PROPS}, read_only=True),
    _tool("browser_get_attributes", "Get attributes and state (disabled, checked, value, href, etc.) of an element.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
    }, read_only=True),
    _tool("browser_find_elements", "Find matching elements by CSS selector, XPath, role, or text.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "limit": {"type": "integer"},
    }, read_only=True),

    # 4. Mouse & Keyboard (13)
    _tool("browser_click", "Click an element (by ref, role/name, text, selector, xpath) or x/y coordinates.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "x": {"type": "number"}, "y": {"type": "number"},
        "button": {"type": "string", "enum": ["left", "right", "middle"]},
        "confirm_sensitive": {"type": "boolean", "description": "Required true if clicking a sensitive submit/delete/payment action."},
    }),
    _tool("browser_double_click", "Double-click an element or x/y coordinates.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS, "x": {"type": "number"}, "y": {"type": "number"},
    }),
    _tool("browser_right_click", "Right-click (context menu) an element or x/y coordinates.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS, "x": {"type": "number"}, "y": {"type": "number"},
    }),
    _tool("browser_hover", "Hover the mouse over an element or x/y coordinates.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS, "x": {"type": "number"}, "y": {"type": "number"},
    }),
    _tool("browser_drag", "Drag and drop from a source element/coordinates to a target element/coordinates.", {
        **_SESSION_PROPS,
        "source_ref": {"type": "string"}, "source_selector": {"type": "string"},
        "target_ref": {"type": "string"}, "target_selector": {"type": "string"},
        "source_x": {"type": "number"}, "source_y": {"type": "number"},
        "target_x": {"type": "number"}, "target_y": {"type": "number"},
    }),
    _tool("browser_scroll", "Scroll the page or a specific element.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "delta_x": {"type": "number"}, "delta_y": {"type": "number"},
        "direction": {"type": "string", "enum": ["up", "down", "top", "bottom"]},
    }),
    _tool("browser_type", "Type text character-by-character into a focused or located element (supports contenteditable).", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "value": {"type": "string", "description": "Text to type."},
        "delay_ms": {"type": "integer"},
        "clear_first": {"type": "boolean"},
    }, ["value"]),
    _tool("browser_fill", "Fill an input, textarea, or contenteditable element cleanly.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "value": {"type": "string", "description": "Value to fill."},
    }, ["value"]),
    _tool("browser_press_key", "Press a keyboard key or shortcut (e.g. Enter, Tab, Escape, Control+A).", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "key": {"type": "string", "description": "Key or combination."},
    }, ["key"]),
    _tool("browser_select_option", "Select option(s) in a <select> dropdown by value, label, or index.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "value": {"type": "string"}, "label": {"type": "string"}, "index": {"type": "integer"},
    }),
    _tool("browser_check", "Check a checkbox or radio button.", {**_SESSION_PROPS, **_LOCATOR_PROPS}),
    _tool("browser_uncheck", "Uncheck a checkbox.", {**_SESSION_PROPS, **_LOCATOR_PROPS}),
    _tool("browser_focus", "Focus a target element.", {**_SESSION_PROPS, **_LOCATOR_PROPS}),

    # 5. Forms & Dialogs (5)
    _tool("browser_fill_form", "Fill multiple form fields in one call and optionally submit.", {
        **_SESSION_PROPS,
        "fields": {"type": "array", "items": {"type": "object", "properties": {
            "ref": {"type": "string"}, "selector": {"type": "string"},
            "role": {"type": "string"}, "name": {"type": "string"},
            "value": {"type": "string"}, "kind": {"type": "string", "enum": ["fill", "select", "check", "uncheck"]},
        }}},
        "submit_ref": {"type": "string"}, "submit_selector": {"type": "string"},
    }, ["fields"]),
    _tool("browser_handle_dialog", "Configure how JS alert/confirm/prompt dialogs are handled and inspect recent dialogs.", {
        **_SESSION_PROPS,
        "action": {"type": "string", "enum": ["accept", "dismiss"]},
        "prompt_text": {"type": "string"},
    }, ["action"]),
    _tool("browser_wait_for_element", "Wait for an element to reach visible, hidden, attached, or detached state.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "state": {"type": "string", "enum": ["visible", "hidden", "attached", "detached"]},
        "timeout_ms": {"type": "integer"},
    }),
    _tool("browser_wait_for_navigation", "Wait for page load/navigation or URL pattern.", {
        **_SESSION_PROPS,
        "url_pattern": {"type": "string"},
        "wait_until": {"type": "string", "enum": ["load", "domcontentloaded", "networkidle"]},
        "timeout_ms": {"type": "integer"},
    }),
    _tool("browser_wait_for_text", "Wait until specific text appears on the page.", {
        **_SESSION_PROPS,
        "text": {"type": "string"},
        "timeout_ms": {"type": "integer"},
    }, ["text"]),

    # 6. Files (5)
    _tool("browser_stage_upload", "Stage a text or base64 file into workspace/uploads for browser_upload (max 2MB).", {
        "filename": {"type": "string", "description": "Target filename inside workspace/uploads."},
        "content": {"type": "string", "description": "UTF-8 text or base64-encoded file content."},
        "encoding": {"type": "string", "enum": ["utf-8", "base64"], "description": "Content encoding (default utf-8)."},
    }, ["filename", "content"]),
    _tool("browser_upload", "Upload file(s) from workspace/uploads (or direct host path in admin mode) into a file input element.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "files": {"type": "array", "items": {"type": "string"}, "description": "Filenames inside workspace/uploads, or absolute paths on win-gpm in admin mode."},
    }, ["files"]),
    _tool("browser_download", "Trigger a download by clicking an element or downloading a URL and save it into workspace/downloads.", {
        **_SESSION_PROPS, **_LOCATOR_PROPS,
        "url": {"type": "string", "description": "Optional direct URL (https/blob/data) to download."},
        "timeout_ms": {"type": "integer"},
    }),
    _tool("browser_list_downloads", "List downloaded files in workspace/downloads and active session download records.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
    }, read_only=True),
    _tool("browser_get_download", "Read metadata and content (UTF-8 or base64, up to 2MB) of a file in workspace/downloads.", {
        "filename": {"type": "string"}, "as_base64": {"type": "boolean"},
    }, ["filename"], read_only=True),

    # 7. JavaScript & Diagnostics (7)
    _tool("browser_evaluate", "Execute JavaScript in the active page/frame context and return JSON-serializable result.", {
        **_SESSION_PROPS,
        "expression": {"type": "string", "description": "JavaScript expression or function body."},
        "arg": {"description": "Optional JSON argument passed to function."},
    }, ["expression"]),
    _tool("browser_console_logs", "Read captured browser console and pageerror logs.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "tab_id": {"type": "string"}, "limit": {"type": "integer"},
    }, read_only=True),
    _tool("browser_network_requests", "List captured network requests with sensitive headers redacted.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "tab_id": {"type": "string"}, "url_filter": {"type": "string"}, "limit": {"type": "integer"},
    }, read_only=True),
    _tool("browser_network_response", "Get redacted headers and body preview for a captured network request_id.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "request_id": {"type": "string"},
    }, ["request_id"], read_only=True),
    _tool("browser_get_frames", "List all frames/iframes on the active tab.", {**_SESSION_PROPS}, read_only=True),
    _tool("browser_switch_frame", "Switch target frame by name/URL substring, or pass null/empty to return to main frame.", {
        **_SESSION_PROPS,
        "frame": {"type": "string", "description": "Frame name or URL substring, or empty for main frame."},
    }),
    _tool("browser_cdp_command", "Execute an allowlisted read/UI CDP command on the active tab.", {
        **_SESSION_PROPS,
        "method": {"type": "string", "description": "Allowlisted CDP method name."},
        "params": {"type": "object"},
    }, ["method"]),

    # 8. Advanced Browser Operations (6)
    _tool("browser_set_viewport", "Set the viewport width and height of the active tab.", {
        **_SESSION_PROPS,
        "width": {"type": "integer"}, "height": {"type": "integer"},
    }, ["width", "height"]),
    _tool("browser_get_viewport", "Get the current viewport dimensions of the active tab.", {**_SESSION_PROPS}, read_only=True),
    _tool("browser_pdf", "Export the current page as PDF into workspace/exports.", {
        **_SESSION_PROPS,
        "filename": {"type": "string"}, "landscape": {"type": "boolean"},
        "format": {"type": "string", "description": "Paper format (e.g. A4, Letter)."},
    }),
    _tool("browser_handle_popup", "Inspect detected popup tabs and optionally switch to or close the latest popup.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "action": {"type": "string", "enum": ["list", "switch_latest", "close_latest"]},
    }),
    _tool("browser_handle_permissions", "Grant or clear browser context permissions (e.g. clipboard-read, notifications).", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "action": {"type": "string", "enum": ["grant", "clear"]},
        "permissions": {"type": "array", "items": {"type": "string"}},
        "origin": {"type": "string"},
    }, ["action"]),
    _tool("browser_batch_actions", "Execute sequential browser actions in a single MCP tool call (up to 20 steps, or 100 in admin mode).", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"}, "tab_id": {"type": "string"},
        "steps": {"type": "array", "items": {"type": "object", "properties": {
            "tool": {"type": "string"}, "args": {"type": "object"},
        }}},
        "stop_on_error": {"type": "boolean"},
        "step_timeout_ms": {"type": "integer"},
        "total_timeout_ms": {"type": "integer"},
    }, ["steps"]),
    _tool("browser_get_cookies", "Read cookies from the browser context (optionally filtered by URLs).", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "urls": {"type": "array", "items": {"type": "string"}},
    }, read_only=True),
    _tool("browser_set_cookies", "Add or update cookies in the browser context.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "cookies": {"type": "array", "items": {"type": "object"}},
    }, ["cookies"]),
    _tool("browser_clear_cookies", "Clear cookies from the browser context (optionally filtered by name, domain, or path).", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "name": {"type": "string"}, "domain": {"type": "string"}, "path": {"type": "string"},
    }, destructive=True),
    _tool("browser_get_storage", "Read localStorage and/or sessionStorage items for the active tab origin.", {
        **_SESSION_PROPS,
        "storage_type": {"type": "string", "enum": ["local", "session", "both"], "description": "Which storage to read (default both)."},
        "keys": {"type": "array", "items": {"type": "string"}, "description": "Optional specific keys to read."},
    }, read_only=True),
    _tool("browser_set_storage", "Set or clear localStorage / sessionStorage items on the active tab origin.", {
        **_SESSION_PROPS,
        "storage_type": {"type": "string", "enum": ["local", "session"], "description": "Target storage (default local)."},
        "items": {"type": "object", "description": "Key-value pairs to write (pass null value to remove a key)."},
        "clear_first": {"type": "boolean", "description": "Clear storage before writing items."},
    }, ["items"]),
    _tool("browser_block_resources", "Block heavy resource types (image, font, media, stylesheet) or URL patterns in the browser context for faster automation.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "action": {"type": "string", "enum": ["enable", "disable", "status"], "description": "Action (default enable)."},
        "resource_types": {"type": "array", "items": {"type": "string"}, "description": "Resource types to abort (e.g. image, font, media, stylesheet)."},
        "url_patterns": {"type": "array", "items": {"type": "string"}, "description": "Glob or substring URL patterns to abort (e.g. *analytics*, *.mp4)."},
    }),
    _tool("browser_set_headers", "Set or clear extra HTTP headers sent on every request in the browser context.", {
        "session_id": {"type": "string"}, "profile_id": {"type": "string"},
        "headers": {"type": "object", "description": "Header key-value map (pass {} to clear)."},
    }, ["headers"]),
    _tool("browser_export_session", "Export cookies and web storage (localStorage/sessionStorage) of the active origin as JSON (optionally saving to workspace/temporary).", {
        **_SESSION_PROPS,
        "include_session_storage": {"type": "boolean", "description": "Include sessionStorage in addition to localStorage (default false)."},
        "filename": {"type": "string", "description": "Optional filename to save inside workspace/temporary."},
    }, read_only=True),
    _tool("browser_import_session", "Import cookies and web storage from a session object or workspace/temporary JSON file into the current browser profile.", {
        **_SESSION_PROPS,
        "session_data": {"type": "object", "description": "Session object containing cookies, localStorage, and/or sessionStorage."},
        "filename": {"type": "string", "description": "Optional JSON filename in workspace/temporary to load."},
        "clear_existing": {"type": "boolean", "description": "Clear existing cookies and storage before importing (default false)."},
    }),
]

BROWSER_TOOL_NAMES = {t["name"] for t in BROWSER_TOOL_DEFINITIONS}


_SNAPSHOT_JS = """(maxElements, rootSelector) => {
  const root = rootSelector ? document.querySelector(rootSelector) : document.body;
  if (!root) return { error: "Root selector not found", elements: [] };

  const results = [];
  const seen = new Set();
  const interactiveSelector = [
    'a[href]', 'button', 'input', 'textarea', 'select',
    '[role="button"]', '[role="link"]', '[role="textbox"]', '[role="checkbox"]',
    '[role="radio"]', '[role="combobox"]', '[role="menuitem"]', '[role="tab"]',
    '[role="option"]', '[role="dialog"]', '[role="navigation"]', 'table', '[contenteditable="true"]'
  ].join(',');

  function cssPath(el) {
    if (el.id) return '#' + CSS.escape(el.id);
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.body && parts.length < 4) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift('#' + CSS.escape(cur.id));
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter(c => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          part += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
        }
      }
      parts.unshift(part);
      cur = parent;
    }
    return parts.join(' > ');
  }

  function inferRole(el) {
    const explicit = el.getAttribute('role');
    if (explicit) return explicit;
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') return 'link';
    if (tag === 'button') return 'button';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'select') return 'combobox';
    if (tag === 'table') return 'table';
    if (tag === 'nav') return 'navigation';
    if (tag === 'dialog') return 'dialog';
    if (tag === 'input') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      if (t === 'checkbox') return 'checkbox';
      if (t === 'radio') return 'radio';
      if (t === 'submit' || t === 'button' || t === 'reset') return 'button';
      return 'textbox';
    }
    if (el.isContentEditable) return 'textbox';
    return tag;
  }

  function inferName(el) {
    const aria = el.getAttribute('aria-label');
    if (aria) return aria.trim();
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const lbl = document.getElementById(labelledBy);
      if (lbl && lbl.innerText) return lbl.innerText.trim();
    }
    if (el.id) {
      const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
      if (lbl && lbl.innerText) return lbl.innerText.trim();
    }
    const parentLabel = el.closest('label');
    if (parentLabel) {
      const clone = parentLabel.cloneNode(true);
      clone.querySelectorAll('input,textarea,select').forEach(n => n.remove());
      const ltxt = (clone.innerText || clone.textContent || '').trim().replace(/\\s+/g, ' ');
      if (ltxt) return ltxt.slice(0, 120);
    }
    const ph = el.getAttribute('placeholder');
    if (ph) return ph.trim();
    const title = el.getAttribute('title');
    if (title) return title.trim();
    const tag = el.tagName.toLowerCase();
    const t = (el.getAttribute('type') || '').toLowerCase();
    const isCheckOrRadio = tag === 'input' && (t === 'checkbox' || t === 'radio');
    const raw = isCheckOrRadio ? (el.innerText || '') : (el.innerText || el.value || '');
    const txt = raw.trim().replace(/\\s+/g, ' ');
    return txt.slice(0, 120);
  }

  function isEditable(el) {
    if (el.isContentEditable) return true;
    const tag = el.tagName.toLowerCase();
    if (tag === 'textarea') return !el.disabled && !el.readOnly;
    if (tag === 'input') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      if (['text', 'email', 'password', 'search', 'url', 'tel', 'number', 'date', 'datetime-local', 'time'].includes(t)) {
        return !el.disabled && !el.readOnly;
      }
    }
    return false;
  }

  function walk(node, inShadow) {
    if (results.length >= maxElements) return;
    if (!node || !node.querySelectorAll) return;
    const candidates = node.querySelectorAll(interactiveSelector);
    for (const el of candidates) {
      if (results.length >= maxElements) break;
      if (seen.has(el)) continue;
      seen.add(el);
      const rect = el.getBoundingClientRect();
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;
      if (rect.width === 0 && rect.height === 0) continue;
      const inputType = (el.getAttribute('type') || '').toLowerCase();
      const isPassword = el.tagName.toLowerCase() === 'input' && inputType === 'password';
      results.push({
        tag: el.tagName.toLowerCase(),
        role: inferRole(el),
        name: inferName(el),
        type: el.getAttribute('type') || null,
        disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
        readonly: Boolean(el.readOnly || el.getAttribute('aria-readonly') === 'true'),
        checked: el.checked !== undefined ? Boolean(el.checked) : (el.getAttribute('aria-checked') === 'true' ? true : null),
        selected: el.selected !== undefined ? Boolean(el.selected) : (el.getAttribute('aria-selected') === 'true' ? true : null),
        value: typeof el.value === 'string' ? (isPassword ? '[REDACTED]' : el.value.slice(0, 100)) : null,
        href: el.getAttribute('href') || null,
        editable: isEditable(el),
        in_shadow_dom: inShadow,
        css_hint: inShadow ? null : cssPath(el),
        rect: { x: Math.round(rect.x), y: Math.round(rect.y), w: Math.round(rect.width), h: Math.round(rect.height) },
      });
    }
    const all = node.querySelectorAll('*');
    for (const el of all) {
      if (results.length >= maxElements) break;
      if (el.shadowRoot) {
        walk(el.shadowRoot, true);
      }
    }
  }

  walk(root, false);
  return {
    url: location.href,
    title: document.title,
    iframe_count: document.querySelectorAll('iframe').length,
    elements: results,
  };
}"""


def _ok_text(payload: Any) -> Dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
    out: Dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": False}
    if isinstance(payload, dict):
        out["structuredContent"] = payload
    return out


def _err_text(code: str, message: str, retryable: bool = False) -> Dict[str, Any]:
    err_obj = {
        "success": False,
        "error": {"code": code, "message": message, "retryable": retryable},
    }
    return {
        "content": [{"type": "text", "text": json.dumps(err_obj, ensure_ascii=False)}],
        "structuredContent": err_obj,
        "isError": True,
    }


class BrowserToolExecutor:
    def __init__(self, manager: BrowserSessionManager, audit: AuditLogger):
        self.manager = manager
        self.audit = audit

    async def execute(self, http: httpx.AsyncClient, name: str, args: Dict[str, Any], admin_mode: bool = False) -> Dict[str, Any]:
        started = time.time()
        profile_id = args.get("profile_id")
        session_id = args.get("session_id")
        try:
            res = await self._dispatch(http, name, args, admin_mode=admin_mode)
            self.audit.record(
                tool_name=name,
                status="ok",
                profile_id=profile_id,
                session_id=session_id,
                duration_ms=int((time.time() - started) * 1000),
            )
            return res
        except BrowserToolError as exc:
            self.audit.record(
                tool_name=name,
                status="error",
                profile_id=profile_id,
                session_id=session_id,
                duration_ms=int((time.time() - started) * 1000),
                error=f"{exc.code}: {exc.message}",
            )
            return _err_text(exc.code, exc.message, retryable=exc.retryable)
        except WorkspaceSecurityError as exc:
            self.audit.record(
                tool_name=name,
                status="error",
                profile_id=profile_id,
                session_id=session_id,
                duration_ms=int((time.time() - started) * 1000),
                error=f"PERMISSION_DENIED: {exc}",
            )
            return _err_text("PERMISSION_DENIED", str(exc), retryable=False)
        except FileNotFoundError as exc:
            self.audit.record(
                tool_name=name,
                status="error",
                profile_id=profile_id,
                session_id=session_id,
                duration_ms=int((time.time() - started) * 1000),
                error=f"FILE_NOT_FOUND: {exc}",
            )
            return _err_text("FILE_NOT_FOUND", str(exc), retryable=False)
        except PlaywrightTimeoutError as exc:
            msg = str(exc)
            is_loc = "locator" in msg.lower() or "waiting for" in msg.lower() and "navigation" not in msg.lower() and "url" not in msg.lower()
            code = "ELEMENT_NOT_FOUND" if is_loc else "NAVIGATION_TIMEOUT"
            self.audit.record(
                tool_name=name,
                status="error",
                profile_id=profile_id,
                session_id=session_id,
                duration_ms=int((time.time() - started) * 1000),
                error=f"{code}: {msg}",
            )
            return _err_text(code, msg, retryable=True)
        except Exception as exc:
            msg = str(exc)
            code = "ELEMENT_NOT_FOUND" if "waiting for locator" in msg.lower() else "INTERNAL_ERROR"
            self.audit.record(
                tool_name=name,
                status="error",
                profile_id=profile_id,
                session_id=session_id,
                duration_ms=int((time.time() - started) * 1000),
                error=f"{code}: {msg}",
            )
            return _err_text(code, msg, retryable=(code == "ELEMENT_NOT_FOUND"))

    async def _dispatch(self, http: httpx.AsyncClient, name: str, args: Dict[str, Any], admin_mode: bool = False) -> Dict[str, Any]:
        # 1. Session Management
        if name == "browser_connect":
            sess = await self.manager.connect(
                http,
                profile_id=str(args.get("profile_id", "")).strip(),
                start_if_needed=bool(args.get("start_if_needed", True)),
            )
            tid, page = self.manager.get_active_page(sess)
            return _ok_text({
                "session_id": sess.session_id,
                "profile_id": sess.profile_id,
                "active_tab_id": tid,
                "url": page.url,
                "title": await page.title(),
                "tab_count": len(sess.tabs),
            })

        if name == "browser_disconnect":
            return _ok_text(await self.manager.disconnect(args.get("session_id"), args.get("profile_id")))

        if name == "browser_list_sessions":
            return _ok_text({"sessions": self.manager.list_sessions()})

        if name == "browser_reconnect":
            sess = await self.manager.reconnect(http, args.get("session_id"), args.get("profile_id"))
            tid, page = self.manager.get_active_page(sess)
            return _ok_text({
                "reconnected": True,
                "session_id": sess.session_id,
                "profile_id": sess.profile_id,
                "active_tab_id": tid,
                "url": page.url,
            })

        # File staging & reading (no browser session required)
        if name == "browser_stage_upload":
            fname = str(args.get("filename", "")).strip()
            content = str(args.get("content", ""))
            encoding = str(args.get("encoding", "utf-8")).lower()
            if encoding == "base64":
                raw = base64.b64decode(content, validate=True)
            else:
                raw = content.encode("utf-8")
            max_bytes = MAX_READ_BYTES_ADMIN if admin_mode else MAX_READ_BYTES
            if len(raw) > max_bytes:
                raise BrowserToolError("INVALID_ARGUMENT", f"Staged file exceeds {max_bytes} byte limit")
            dest = resolve_workspace_path("uploads", fname, must_exist=False)
            dest.write_bytes(raw)
            return _ok_text({"staged": True, "filename": dest.name, "size_bytes": len(raw), "area": "uploads"})

        if name == "browser_get_download":
            max_bytes = MAX_READ_BYTES_ADMIN if admin_mode else MAX_READ_BYTES
            return _ok_text(read_workspace_file("downloads", str(args.get("filename", "")), bool(args.get("as_base64", False)), max_read_bytes=max_bytes))

        sess = await self.manager.get_session(http, args.get("session_id"), args.get("profile_id"))

        if name == "browser_batch_actions":
            return await self._run_batch(http, sess, args, admin_mode=admin_mode)

        async with sess.lock:
            return await self._dispatch_session(sess, name, args, admin_mode=admin_mode)

    async def _dispatch_session(self, sess: BrowserSession, name: str, args: Dict[str, Any], admin_mode: bool = False) -> Dict[str, Any]:
        if name == "browser_status":
            tid, page = self.manager.get_active_page(sess, args.get("tab_id"))
            return _ok_text({
                "session_id": sess.session_id,
                "profile_id": sess.profile_id,
                "connected": bool(sess.connected and sess.browser.is_connected()),
                "active_tab_id": tid,
                "url": page.url,
                "title": await page.title(),
                "tab_count": len(sess.tabs),
                "active_frame": sess.active_frame_hint,
            })

        if name == "browser_tabs":
            tabs = []
            for tid, p in sess.tabs.items():
                if not p.is_closed():
                    tabs.append({
                        "tab_id": tid,
                        "active": tid == sess.active_tab_id,
                        "url": p.url,
                        "title": await p.title(),
                    })
            return _ok_text({"tabs": tabs})

        if name == "browser_new_tab":
            page = await sess.context.new_page()
            tid = self.manager._register_page(sess, page, is_popup=False)
            sess.active_tab_id = tid
            if args.get("url"):
                await page.goto(str(args["url"]), wait_until="domcontentloaded", timeout=30000)
            return _ok_text({"tab_id": tid, "url": page.url, "title": await page.title()})

        if name == "browser_switch_tab":
            tid = str(args.get("tab_id", ""))
            if tid not in sess.tabs or sess.tabs[tid].is_closed():
                raise BrowserToolError("TAB_NOT_FOUND", f"Tab '{tid}' not found")
            sess.active_tab_id = tid
            sess.active_frame_hint = None
            await sess.tabs[tid].bring_to_front()
            return _ok_text({"active_tab_id": tid, "url": sess.tabs[tid].url, "title": await sess.tabs[tid].title()})

        if name == "browser_close_tab":
            tid = str(args.get("tab_id", ""))
            if tid not in sess.tabs:
                raise BrowserToolError("TAB_NOT_FOUND", f"Tab '{tid}' not found")
            await sess.tabs[tid].close()
            return _ok_text({"closed_tab_id": tid, "active_tab_id": sess.active_tab_id})

        if name == "browser_list_downloads":
            return _ok_text({
                "session_downloads": list(sess.downloads.values()),
                "workspace_files": list_workspace_files("downloads"),
            })

        if name == "browser_console_logs":
            limit = int(args.get("limit") or 100)
            tab_filter = args.get("tab_id")
            if tab_filter is not None and str(tab_filter).strip() != "":
                self.manager.get_active_page(sess, tab_filter)
            logs = [l for l in sess.console_logs if not tab_filter or l["tab_id"] == tab_filter]
            return _ok_text({"logs": logs[-limit:]})

        if name == "browser_network_requests":
            limit = int(args.get("limit") or 100)
            tab_filter = args.get("tab_id")
            if tab_filter is not None and str(tab_filter).strip() != "":
                self.manager.get_active_page(sess, tab_filter)
            url_filter = str(args.get("url_filter") or "").lower()
            use_raw = admin_mode and bool(args.get("include_sensitive_headers", True))
            items = []
            for r in sess.network_requests:
                if (not tab_filter or r["tab_id"] == tab_filter) and (not url_filter or url_filter in r["url"].lower()):
                    clean = {k: v for k, v in r.items() if not k.startswith("_raw_")}
                    if use_raw:
                        if "_raw_headers" in r:
                            clean["headers"] = r["_raw_headers"]
                        if "_raw_response_headers" in r:
                            clean["response_headers"] = r["_raw_response_headers"]
                    items.append(clean)
            return _ok_text({"requests": items[-limit:]})

        if name == "browser_network_response":
            rid = str(args.get("request_id", ""))
            resp = sess.network_responses.get(rid)
            if not resp:
                raise BrowserToolError("NOT_FOUND", f"Response for request_id '{rid}' not found")
            use_raw = admin_mode and bool(args.get("include_sensitive_headers", True))
            clean = {k: v for k, v in resp.items() if not k.startswith("_raw_")}
            if use_raw and "_raw_headers" in resp:
                clean["headers"] = resp["_raw_headers"]
            return _ok_text(clean)

        if name == "browser_handle_popup":
            action = args.get("action", "list")
            popups = list(sess.popups)
            if action == "switch_latest" and popups:
                latest_tid = popups[-1]["tab_id"]
                if latest_tid in sess.tabs and not sess.tabs[latest_tid].is_closed():
                    sess.active_tab_id = latest_tid
                    await sess.tabs[latest_tid].bring_to_front()
            elif action == "close_latest" and popups:
                latest_tid = popups[-1]["tab_id"]
                if latest_tid in sess.tabs and not sess.tabs[latest_tid].is_closed():
                    await sess.tabs[latest_tid].close()
            return _ok_text({"popups": popups, "active_tab_id": sess.active_tab_id})

        if name == "browser_handle_permissions":
            action = args.get("action", "grant")
            if action == "clear":
                await sess.context.clear_permissions()
                return _ok_text({"permissions": "cleared"})
            perms = args.get("permissions") or []
            origin = args.get("origin")
            await sess.context.grant_permissions(perms, origin=origin)
            return _ok_text({"granted": perms, "origin": origin})

        if name == "browser_handle_dialog":
            sess.pending_dialog_action = {
                "action": args.get("action", "dismiss"),
                "prompt_text": args.get("prompt_text", ""),
            }
            return _ok_text({
                "configured": sess.pending_dialog_action,
                "recent_dialogs": list(sess.dialogs)[-10:],
            })

        if name == "browser_get_cookies":
            urls = args.get("urls")
            cookies = await sess.context.cookies(urls) if urls else await sess.context.cookies()
            return _ok_text({"count": len(cookies), "cookies": cookies})

        if name == "browser_set_cookies":
            cookies = args.get("cookies") or []
            if not isinstance(cookies, list) or not cookies:
                raise BrowserToolError("INVALID_ARGUMENT", "cookies must be a non-empty list")
            await sess.context.add_cookies(cookies)
            return _ok_text({"added": len(cookies)})

        if name == "browser_clear_cookies":
            kw: Dict[str, Any] = {}
            for k in ("name", "domain", "path"):
                if args.get(k):
                    kw[k] = str(args[k])
            await sess.context.clear_cookies(**kw)
            return _ok_text({"cleared": True, "filter": kw})

        if name == "browser_block_resources":
            act = str(args.get("action") or "enable").lower()
            if act == "status":
                return _ok_text({
                    "enabled": bool(sess.blocked_resource_types or sess.blocked_url_patterns),
                    "resource_types": sorted(sess.blocked_resource_types),
                    "url_patterns": list(sess.blocked_url_patterns),
                })
            if act == "disable":
                sess.blocked_resource_types.clear()
                sess.blocked_url_patterns.clear()
                return _ok_text({"enabled": False, "resource_types": [], "url_patterns": []})
            if act != "enable":
                raise BrowserToolError("INVALID_ARGUMENT", "action must be 'enable', 'disable', or 'status'")
            rtypes = {str(t).strip().lower() for t in (args.get("resource_types") or []) if str(t).strip()}
            upats = [str(p).strip().lower() for p in (args.get("url_patterns") or []) if str(p).strip()]
            sess.blocked_resource_types = rtypes
            sess.blocked_url_patterns = upats
            if not sess.route_bound:
                async def _route_blocker(route: Any) -> None:
                    req = route.request
                    if sess.blocked_resource_types or sess.blocked_url_patterns:
                        rtype = (req.resource_type or "").lower()
                        url_l = (req.url or "").lower()
                        if rtype in sess.blocked_resource_types or any(
                            fnmatch.fnmatch(url_l, pat) or pat.strip("*") in url_l for pat in sess.blocked_url_patterns
                        ):
                            await route.abort()
                            return
                    await route.continue_()

                await sess.context.route("**/*", _route_blocker)
                sess.route_bound = True
            return _ok_text({
                "enabled": bool(sess.blocked_resource_types or sess.blocked_url_patterns),
                "resource_types": sorted(sess.blocked_resource_types),
                "url_patterns": list(sess.blocked_url_patterns),
            })

        if name == "browser_set_headers":
            raw_hdrs = args.get("headers")
            if not isinstance(raw_hdrs, dict):
                raise BrowserToolError("INVALID_ARGUMENT", "headers must be an object")
            clean_hdrs = {str(k): str(v) for k, v in raw_hdrs.items()}
            await sess.context.set_extra_http_headers(clean_hdrs)
            return _ok_text({"headers_count": len(clean_hdrs), "header_names": list(clean_hdrs.keys())})

        tid, page = self.manager.get_active_page(sess, args.get("tab_id"))
        scope = self.manager.get_target_scope(sess, page)

        # Navigation
        if name == "browser_navigate":
            url = str(args.get("url", "")).strip()
            allowed_schemes = ("http://", "https://", "file://", "about:", "chrome://") if admin_mode else ("http://", "https://")
            if not url.startswith(allowed_schemes):
                raise BrowserToolError("INVALID_URL", "URL scheme is not allowed")
            sess.active_frame_hint = None
            sess.snapshot_refs.clear()
            await page.goto(
                url,
                wait_until=args.get("wait_until", "domcontentloaded"),
                timeout=int(args.get("timeout_ms") or 30000),
            )
            return _ok_text({"tab_id": tid, "url": page.url, "title": await page.title()})

        if name == "browser_back":
            return _ok_text(await self._safe_history_nav(page, "back", args.get("wait_until", "domcontentloaded"), int(args.get("timeout_ms") or 15000)))

        if name == "browser_forward":
            return _ok_text(await self._safe_history_nav(page, "forward", args.get("wait_until", "domcontentloaded"), int(args.get("timeout_ms") or 15000)))

        if name == "browser_reload":
            return _ok_text(await self._safe_history_nav(page, "reload", args.get("wait_until", "domcontentloaded"), int(args.get("timeout_ms") or 30000)))

        if name == "browser_get_storage":
            stype = str(args.get("storage_type") or "both").lower()
            keys = args.get("keys")
            data = await page.evaluate(
                """([stype, keys]) => {
                    const readStore = (s) => {
                        const out = {};
                        const targetKeys = Array.isArray(keys) && keys.length ? keys : Object.keys(s);
                        for (const k of targetKeys) {
                            const v = s.getItem(k);
                            if (v !== null) out[k] = v;
                        }
                        return out;
                    };
                    const res = { origin: window.location.origin };
                    if (stype === 'local' || stype === 'both') res.localStorage = readStore(window.localStorage);
                    if (stype === 'session' || stype === 'both') res.sessionStorage = readStore(window.sessionStorage);
                    return res;
                }""",
                [stype, keys],
            )
            return _ok_text(data)

        if name == "browser_set_storage":
            stype = str(args.get("storage_type") or "local").lower()
            if stype not in ("local", "session"):
                raise BrowserToolError("INVALID_ARGUMENT", "storage_type must be 'local' or 'session'")
            items = args.get("items")
            if not isinstance(items, dict):
                raise BrowserToolError("INVALID_ARGUMENT", "items must be an object")
            clear_first = bool(args.get("clear_first", False))
            res = await page.evaluate(
                """([stype, items, clearFirst]) => {
                    const s = stype === 'session' ? window.sessionStorage : window.localStorage;
                    if (clearFirst) s.clear();
                    let written = 0, removed = 0;
                    for (const [k, v] of Object.entries(items)) {
                        if (v === null || v === undefined) { s.removeItem(k); removed++; }
                        else { s.setItem(k, typeof v === 'string' ? v : JSON.stringify(v)); written++; }
                    }
                    return { origin: window.location.origin, storage_type: stype, written, removed, total_keys: s.length };
                }""",
                [stype, items, clear_first],
            )
            return _ok_text(res)

        if name == "browser_export_session":
            inc_sess = bool(args.get("include_session_storage", False))
            cookies = await sess.context.cookies()
            storage = await page.evaluate(
                """(incSess) => {
                    const dump = (s) => {
                        const out = {};
                        for (const k of Object.keys(s)) {
                            const v = s.getItem(k);
                            if (v !== null) out[k] = v;
                        }
                        return out;
                    };
                    try {
                        const res = { origin: window.location.origin, localStorage: dump(window.localStorage) };
                        if (incSess) res.sessionStorage = dump(window.sessionStorage);
                        return res;
                    } catch (e) {
                        return { origin: window.location.origin, localStorage: {}, sessionStorage: {}, storage_error: String(e) };
                    }
                }""",
                inc_sess,
            )
            bundle: Dict[str, Any] = {
                "exported_at": int(time.time()),
                "profile_id": sess.profile_id,
                "url": page.url,
                "origin": storage.get("origin"),
                "cookies": cookies,
                "localStorage": storage.get("localStorage", {}),
            }
            if inc_sess:
                bundle["sessionStorage"] = storage.get("sessionStorage", {})
            if storage.get("storage_error"):
                bundle["storage_error"] = storage["storage_error"]
            saved_file = None
            if args.get("filename"):
                dest = resolve_workspace_path("temporary", str(args["filename"]), must_exist=False)
                dest.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
                saved_file = dest.name
            return _ok_text({
                "saved_file": saved_file,
                "cookies_count": len(cookies),
                "local_keys": len(bundle["localStorage"]),
                "session": bundle,
            })

        if name == "browser_import_session":
            bundle = args.get("session_data")
            if args.get("filename"):
                max_bytes = MAX_READ_BYTES_ADMIN if admin_mode else MAX_READ_BYTES
                loaded = read_workspace_file("temporary", str(args["filename"]), as_base64=False, max_read_bytes=max_bytes)
                bundle = json.loads(str(loaded["content"]))
            if not isinstance(bundle, dict):
                raise BrowserToolError("INVALID_ARGUMENT", "Provide session_data object or filename in workspace/temporary")
            clear_existing = bool(args.get("clear_existing", False))
            if clear_existing:
                await sess.context.clear_cookies()
            cookies = bundle.get("cookies") or []
            if isinstance(cookies, list) and cookies:
                await sess.context.add_cookies(cookies)
            ls_data = bundle.get("localStorage") if isinstance(bundle.get("localStorage"), dict) else {}
            ss_data = bundle.get("sessionStorage") if isinstance(bundle.get("sessionStorage"), dict) else {}
            storage_res = await page.evaluate(
                """([ls, ss, clearFirst]) => {
                    const applyStore = (store, obj) => {
                        if (clearFirst) store.clear();
                        let count = 0;
                        for (const [k, v] of Object.entries(obj)) {
                            if (v !== null && v !== undefined) {
                                store.setItem(k, typeof v === 'string' ? v : JSON.stringify(v));
                                count++;
                            }
                        }
                        return count;
                    };
                    try {
                        return {
                            origin: window.location.origin,
                            local_written: applyStore(window.localStorage, ls),
                            session_written: applyStore(window.sessionStorage, ss),
                        };
                    } catch (e) {
                        return { origin: window.location.origin, storage_error: String(e) };
                    }
                }""",
                [ls_data, ss_data, clear_existing],
            )
            return _ok_text({
                "imported": True,
                "cookies_added": len(cookies) if isinstance(cookies, list) else 0,
                **storage_res,
            })

        # Inspection & Observation
        if name == "browser_snapshot":
            cap = 1000 if admin_mode else 300
            max_el = min(int(args.get("max_elements") or 150), cap)
            data = await scope.evaluate(_SNAPSHOT_JS, [max_el, args.get("selector")])
            if isinstance(data, dict) and data.get("error"):
                raise BrowserToolError("SNAPSHOT_ERROR", data["error"])
            sess.snapshot_refs.clear()
            elements_out = []
            for idx, el in enumerate(data.get("elements", []), start=1):
                ref = f"e{idx}"
                sess.snapshot_refs[ref] = {
                    "role": el.get("role"),
                    "name": el.get("name"),
                    "tag": el.get("tag"),
                    "css_hint": el.get("css_hint"),
                }
                item = {k: v for k, v in el.items() if k != "css_hint"}
                item["ref"] = ref
                elements_out.append(item)
            return _ok_text({
                "tab_id": tid,
                "url": data.get("url", page.url),
                "title": data.get("title", ""),
                "iframe_count": data.get("iframe_count", 0),
                "element_count": len(elements_out),
                "elements": elements_out,
            })

        if name == "browser_screenshot":
            has_locator = any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text"))
            req_fmt = str(args.get("format") or "auto").lower()
            if req_fmt not in ("auto", "png", "jpeg"):
                raise BrowserToolError("INVALID_ARGUMENT", "format must be 'auto', 'png', or 'jpeg'")
            quality = max(10, min(100, int(args.get("quality") or 75)))

            async def _capture(fmt: str) -> bytes:
                kw: Dict[str, Any] = {"type": fmt}
                if fmt == "jpeg":
                    kw["quality"] = quality
                if has_locator:
                    loc = await self._loc(sess, page, args)
                    return await loc.screenshot(**kw)
                if args.get("clip"):
                    kw["clip"] = args["clip"]
                    return await page.screenshot(**kw)
                kw["full_page"] = bool(args.get("full_page", False))
                return await page.screenshot(**kw)

            if req_fmt == "jpeg":
                mime = "image/jpeg"
                img_bytes = await _capture("jpeg")
            else:
                mime = "image/png"
                img_bytes = await _capture("png")
                if req_fmt == "auto" and len(img_bytes) > MAX_IMAGE_BYTES:
                    mime = "image/jpeg"
                    img_bytes = await _capture("jpeg")

            fname = args.get("filename") or f"shot_{int(time.time())}_{secrets.token_hex(3)}.{'jpg' if mime == 'image/jpeg' else 'png'}"
            out_path = resolve_workspace_path("screenshots", fname, must_exist=False)
            out_path.write_bytes(img_bytes)
            b64 = base64.b64encode(img_bytes).decode("ascii")
            return {
                "content": [
                    {"type": "image", "data": b64, "mimeType": mime},
                    {"type": "text", "text": json.dumps({
                        "saved_as": out_path.name,
                        "mimeType": mime,
                        "size_bytes": len(img_bytes),
                        "url": page.url,
                    })},
                ],
                "isError": False,
            }

        if name == "browser_get_html":
            max_len = int(args.get("max_length") or 50000)
            if any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                loc = await self._loc(sess, page, args)
                html = await loc.evaluate("(el, outer) => outer ? el.outerHTML : el.innerHTML", bool(args.get("outer", True)))
            elif scope != page:
                html = await scope.evaluate("() => document.documentElement.outerHTML")
            else:
                html = await page.content()
            return _ok_text({"html": html[:max_len], "truncated": len(html) > max_len})

        if name == "browser_get_text":
            max_len = int(args.get("max_length") or 30000)
            if any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                loc = await self._loc(sess, page, args)
                txt = await loc.inner_text()
            else:
                txt = await scope.inner_text("body")
            return _ok_text({"text": txt[:max_len], "truncated": len(txt) > max_len})

        if name == "browser_get_title":
            return _ok_text({"title": await page.title()})

        if name == "browser_get_url":
            return _ok_text({"url": page.url})

        if name == "browser_get_attributes":
            loc = await self._loc(sess, page, args)
            attrs = await loc.evaluate("""el => {
                const out = {};
                for (const a of el.attributes) out[a.name] = a.value;
                return {
                    tag: el.tagName.toLowerCase(),
                    attributes: out,
                    disabled: Boolean(el.disabled),
                    checked: el.checked !== undefined ? Boolean(el.checked) : null,
                    value: el.value !== undefined ? el.value : null
                };
            }""")
            return _ok_text(attrs)

        if name == "browser_find_elements":
            limit = min(int(args.get("limit") or 30), 100)
            loc = await self._loc_raw(sess, page, args)
            count = await loc.count()
            items = []
            for i in range(min(count, limit)):
                el = loc.nth(i)
                items.append({
                    "index": i,
                    "text": (await el.inner_text())[:120] if await el.is_visible() else "",
                    "visible": await el.is_visible(),
                })
            return _ok_text({"total": count, "items": items})

        # Mouse & Keyboard
        if name == "browser_click":
            if args.get("x") is not None and args.get("y") is not None and not any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                await page.mouse.click(float(args["x"]), float(args["y"]), button=args.get("button", "left"))
                return _ok_text({"clicked": {"x": args["x"], "y": args["y"]}})
            loc = await self._loc(sess, page, args)
            await loc.click(button=args.get("button", "left"), timeout=15000)
            return _ok_text({"clicked": True, "url": page.url})

        if name == "browser_double_click":
            if args.get("x") is not None and args.get("y") is not None and not any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                await page.mouse.dblclick(float(args["x"]), float(args["y"]))
                return _ok_text({"double_clicked": {"x": args["x"], "y": args["y"]}})
            loc = await self._loc(sess, page, args)
            await loc.dblclick(timeout=15000)
            return _ok_text({"double_clicked": True})

        if name == "browser_right_click":
            if args.get("x") is not None and args.get("y") is not None and not any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                await page.mouse.click(float(args["x"]), float(args["y"]), button="right")
                return _ok_text({"right_clicked": {"x": args["x"], "y": args["y"]}})
            loc = await self._loc(sess, page, args)
            await loc.click(button="right", timeout=15000)
            return _ok_text({"right_clicked": True})

        if name == "browser_hover":
            if args.get("x") is not None and args.get("y") is not None and not any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                await page.mouse.move(float(args["x"]), float(args["y"]))
                return _ok_text({"hovered": {"x": args["x"], "y": args["y"]}})
            loc = await self._loc(sess, page, args)
            await loc.hover(timeout=15000)
            return _ok_text({"hovered": True})

        if name == "browser_drag":
            if args.get("source_x") is not None and args.get("target_x") is not None:
                await page.mouse.move(float(args["source_x"]), float(args["source_y"]))
                await page.mouse.down()
                await page.mouse.move(float(args["target_x"]), float(args["target_y"]))
                await page.mouse.up()
                return _ok_text({"dragged": True})
            src = await self.manager.resolve_locator(sess, page, ref=args.get("source_ref"), selector=args.get("source_selector"))
            dst = await self.manager.resolve_locator(sess, page, ref=args.get("target_ref"), selector=args.get("target_selector"))
            await src.drag_to(dst, timeout=15000)
            return _ok_text({"dragged": True})

        if name == "browser_scroll":
            direction = args.get("direction")
            if direction == "top":
                await page.evaluate("window.scrollTo(0, 0)")
            elif direction == "bottom":
                await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            elif direction == "up":
                await page.mouse.wheel(0, -600)
            elif direction == "down":
                await page.mouse.wheel(0, 600)
            elif any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                loc = await self._loc(sess, page, args)
                await loc.scroll_into_view_if_needed()
            else:
                await page.mouse.wheel(float(args.get("delta_x") or 0), float(args.get("delta_y") or 500))
            return _ok_text({"scrolled": True})

        if name == "browser_type":
            val = str(args.get("value", ""))
            delay = int(args.get("delay_ms") or 20)
            if any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                loc = await self._loc(sess, page, args)
                await loc.click(timeout=15000)
                if args.get("clear_first"):
                    await page.keyboard.press("Control+A")
                    await page.keyboard.press("Backspace")
                await loc.press_sequentially(val, delay=delay)
            else:
                await page.keyboard.type(val, delay=delay)
            return _ok_text({"typed": True, "length": len(val)})

        if name == "browser_fill":
            val = str(args.get("value", ""))
            loc = await self._loc(sess, page, args)
            await loc.fill(val, timeout=15000)
            return _ok_text({"filled": True, "length": len(val)})

        if name == "browser_press_key":
            key = str(args.get("key", ""))
            if any(args.get(k) for k in ("ref", "selector", "xpath", "role", "text")):
                loc = await self._loc(sess, page, args)
                await loc.press(key, timeout=15000)
            else:
                await page.keyboard.press(key)
            return _ok_text({"pressed": key})

        if name == "browser_select_option":
            loc = await self._loc(sess, page, args)
            if args.get("value") is not None:
                selected = await loc.select_option(value=str(args["value"]), timeout=15000)
            elif args.get("label") is not None:
                selected = await loc.select_option(label=str(args["label"]), timeout=15000)
            elif args.get("index") is not None:
                selected = await loc.select_option(index=int(args["index"]), timeout=15000)
            else:
                raise BrowserToolError("INVALID_ARGUMENT", "Provide value, label, or index")
            return _ok_text({"selected": selected})

        if name == "browser_check":
            loc = await self._loc(sess, page, args)
            await loc.check(timeout=15000)
            return _ok_text({"checked": True})

        if name == "browser_uncheck":
            loc = await self._loc(sess, page, args)
            await loc.uncheck(timeout=15000)
            return _ok_text({"unchecked": True})

        if name == "browser_focus":
            loc = await self._loc(sess, page, args)
            await loc.focus(timeout=15000)
            return _ok_text({"focused": True})

        # Forms & Waits
        if name == "browser_fill_form":
            results = []
            for f in args.get("fields", []):
                kind = f.get("kind", "fill")
                loc = await self.manager.resolve_locator(
                    sess, page, ref=f.get("ref"), selector=f.get("selector"), role=f.get("role"), name=f.get("name")
                )
                if kind == "select":
                    await loc.select_option(value=str(f.get("value", "")), timeout=15000)
                elif kind == "check":
                    await loc.check(timeout=15000)
                elif kind == "uncheck":
                    await loc.uncheck(timeout=15000)
                else:
                    await loc.fill(str(f.get("value", "")), timeout=15000)
                results.append({"field": f.get("ref") or f.get("selector") or f.get("name"), "ok": True})
            if args.get("submit_ref") or args.get("submit_selector"):
                sub = await self.manager.resolve_locator(sess, page, ref=args.get("submit_ref"), selector=args.get("submit_selector"))
                await sub.click(timeout=15000)
            return _ok_text({"filled_count": len(results), "results": results})

        if name == "browser_wait_for_element":
            loc = await self._loc(sess, page, args)
            await loc.wait_for(state=args.get("state", "visible"), timeout=int(args.get("timeout_ms") or 15000))
            return _ok_text({"matched": True})

        if name == "browser_wait_for_navigation":
            timeout = int(args.get("timeout_ms") or 15000)
            if args.get("url_pattern"):
                await page.wait_for_url(str(args["url_pattern"]), timeout=timeout)
            else:
                await page.wait_for_load_state(args.get("wait_until", "load"), timeout=timeout)
            return _ok_text({"url": page.url, "title": await page.title()})

        if name == "browser_wait_for_text":
            txt = str(args.get("text", ""))
            await scope.get_by_text(txt).first.wait_for(state="visible", timeout=int(args.get("timeout_ms") or 15000))
            return _ok_text({"found": txt})

        # Files
        if name == "browser_upload":
            files: List[str] = []
            for raw_f in args.get("files", []):
                f_str = str(raw_f or "").strip()
                p = Path(f_str)
                if admin_mode and (p.is_absolute() or (len(f_str) >= 2 and f_str[1] == ":") or f_str.startswith("\\\\")):
                    resolved = p.expanduser().resolve()
                    if not resolved.is_file():
                        raise FileNotFoundError(f"Direct host file not found: {resolved}")
                    files.append(str(resolved))
                else:
                    files.append(str(resolve_workspace_path("uploads", f_str, must_exist=True)))
            if not files:
                raise BrowserToolError("INVALID_ARGUMENT", "files list is required")
            loc = await self._loc(sess, page, args)
            await loc.set_input_files(files, timeout=15000)
            return _ok_text({"uploaded": [Path(f).name for f in files], "paths": files if admin_mode else None})

        if name == "browser_download":
            timeout_ms = int(args.get("timeout_ms") or 30000)
            orig_tab_id = tid
            if args.get("url") and str(args["url"]).strip().lower().startswith(("http://", "https://")):
                dl_url = str(args["url"]).strip()
                resp = await sess.context.request.get(dl_url, timeout=timeout_ms)
                if not resp.ok:
                    raise BrowserToolError("DOWNLOAD_FAILED", f"HTTP {resp.status} downloading {dl_url}", retryable=resp.status >= 500)
                body = await resp.body()
                cd = resp.headers.get("content-disposition", "")
                fname = ""
                if "filename=" in cd:
                    fname = cd.split("filename=", 1)[1].split(";")[0].strip().strip('"').strip("'")
                if not fname:
                    from urllib.parse import urlparse, unquote
                    p_name = unquote(urlparse(dl_url).path.rstrip("/").split("/")[-1])
                    fname = p_name or f"download_{secrets.token_hex(4)}"
                safe_name = fname.replace("/", "_").replace("\\", "_").replace("..", "_").strip() or f"download_{secrets.token_hex(4)}"
                dest = resolve_workspace_path("downloads", safe_name, must_exist=False)
                if dest.exists():
                    dest = resolve_workspace_path("downloads", f"{secrets.token_hex(3)}_{safe_name}", must_exist=False)
                dest.write_bytes(body)
                dl_id = f"dl_{secrets.token_hex(4)}"
                rec = {
                    "download_id": dl_id,
                    "filename": dest.name,
                    "url": dl_url,
                    "state": "completed",
                    "received_bytes": len(body),
                    "total_bytes": len(body),
                    "size_bytes": len(body),
                    "ts": int(time.time()),
                }
                sess.downloads[dl_id] = rec
                return _ok_text({"success": True, "tab_id": orig_tab_id, **rec})

            await self.manager._setup_cdp_downloads(sess, page)
            before_keys = set(sess.downloads.keys())
            if args.get("url"):
                dl_url = str(args["url"]).strip()
                await page.evaluate("""u => {
                    const a = document.createElement('a');
                    a.href = u;
                    a.download = 'download';
                    a.rel = 'noopener';
                    document.body.appendChild(a);
                    a.click();
                    setTimeout(() => a.remove(), 500);
                }""", dl_url)
            else:
                loc = await self._loc(sess, page, args)
                await loc.click(timeout=15000)

            deadline = time.time() + (timeout_ms / 1000.0)
            target_rec = None
            while time.time() < deadline:
                new_keys = [k for k in sess.downloads.keys() if k not in before_keys]
                if new_keys:
                    target_rec = sess.downloads[new_keys[-1]]
                    if target_rec.get("state") == "completed":
                        if orig_tab_id in sess.tabs and not sess.tabs[orig_tab_id].is_closed():
                            sess.active_tab_id = orig_tab_id
                        return _ok_text({"success": True, "tab_id": sess.active_tab_id, **target_rec})
                    if str(target_rec.get("state", "")).startswith("failed") or target_rec.get("state") == "canceled":
                        if orig_tab_id in sess.tabs and not sess.tabs[orig_tab_id].is_closed():
                            sess.active_tab_id = orig_tab_id
                        raise BrowserToolError("DOWNLOAD_FAILED", f"Download {target_rec.get('state')}", retryable=True)
                await asyncio.sleep(0.1)
            if orig_tab_id in sess.tabs and not sess.tabs[orig_tab_id].is_closed():
                sess.active_tab_id = orig_tab_id
            raise BrowserToolError("DOWNLOAD_FAILED", "Timed out waiting for download completion", retryable=True)

        # JavaScript & Diagnostics
        if name == "browser_evaluate":
            expr = str(args.get("expression", ""))
            if args.get("arg") is not None:
                res = await scope.evaluate(expr, args["arg"])
            else:
                res = await scope.evaluate(expr)
            return _ok_text({"result": res})

        if name == "browser_get_frames":
            frames = [{"name": f.name, "url": f.url, "is_main": f == page.main_frame} for f in page.frames]
            return _ok_text({"frames": frames, "active_frame": sess.active_frame_hint})

        if name == "browser_switch_frame":
            hint = str(args.get("frame") or "").strip()
            if not hint:
                sess.active_frame_hint = None
                return _ok_text({"active_frame": None})
            matched = [f for f in page.frames if f.name == hint or hint in (f.url or "")]
            if not matched:
                raise BrowserToolError("FRAME_NOT_FOUND", f"No frame matching '{hint}'")
            sess.active_frame_hint = hint
            return _ok_text({"active_frame": hint, "url": matched[0].url})

        if name == "browser_cdp_command":
            method = str(args.get("method", "")).strip()
            if not admin_mode and (method in SENSITIVE_CDP_METHODS or method not in ALLOWED_CDP_METHODS):
                raise BrowserToolError("CDP_METHOD_DENIED", f"CDP method '{method}' is not in the allowlist")
            cdp = await self.manager.get_cdp_session(sess, page)
            res = await cdp.send(method, args.get("params") or {})
            return _ok_text({"method": method, "result": res})

        # Advanced
        if name == "browser_set_viewport":
            await page.set_viewport_size({"width": int(args["width"]), "height": int(args["height"])})
            return _ok_text({"viewport": page.viewport_size})

        if name == "browser_get_viewport":
            metrics = await page.evaluate("""() => ({
                width: window.innerWidth,
                height: window.innerHeight,
                outerWidth: window.outerWidth,
                outerHeight: window.outerHeight,
                screenWidth: window.screen.width,
                screenHeight: window.screen.height,
                devicePixelRatio: window.devicePixelRatio || 1
            })""")
            vp = page.viewport_size
            return _ok_text({
                "viewport": vp if vp is not None else {"width": metrics["width"], "height": metrics["height"]},
                "window": {"outerWidth": metrics["outerWidth"], "outerHeight": metrics["outerHeight"]},
                "screen": {"width": metrics["screenWidth"], "height": metrics["screenHeight"]},
                "devicePixelRatio": metrics["devicePixelRatio"],
                "source": "playwright" if vp is not None else "dom_metrics",
            })

        if name == "browser_pdf":
            fname = args.get("filename") or f"export_{int(time.time())}.pdf"
            if not fname.lower().endswith(".pdf"):
                fname += ".pdf"
            dest = resolve_workspace_path("exports", fname, must_exist=False)
            landscape = bool(args.get("landscape", False))
            paper_fmt = str(args.get("format") or "A4")
            try:
                pdf_bytes = await page.pdf(landscape=landscape, format=paper_fmt, print_background=True)
            except Exception:
                cdp = await self.manager.get_cdp_session(sess, page)
                res = await cdp.send("Page.printToPDF", {
                    "landscape": landscape,
                    "printBackground": True,
                })
                pdf_bytes = base64.b64decode(res["data"])
            dest.write_bytes(pdf_bytes)
            return _ok_text({"filename": dest.name, "size_bytes": len(pdf_bytes), "area": "exports"})

        raise BrowserToolError("UNKNOWN_TOOL", f"Unknown browser tool: {name}")

    async def _safe_history_nav(self, page: Any, kind: str, wait_until: str, timeout_ms: int) -> Dict[str, Any]:
        before_url = page.url
        try:
            if kind == "back":
                await page.go_back(wait_until=wait_until, timeout=timeout_ms)
            elif kind == "forward":
                await page.go_forward(wait_until=wait_until, timeout=timeout_ms)
            else:
                await page.reload(wait_until=wait_until, timeout=timeout_ms)
            return {"url": page.url, "title": await page.title(), "navigated": True}
        except PlaywrightTimeoutError as exc:
            after_url = page.url
            try:
                ready_state = await page.evaluate("() => document.readyState")
            except Exception:
                ready_state = ""
            if kind in ("back", "forward") and after_url != before_url and ready_state in ("interactive", "complete"):
                return {
                    "url": after_url,
                    "title": await page.title(),
                    "navigated": True,
                    "note": "URL changed and document is ready; lifecycle event timed out",
                }
            if kind == "reload" and ready_state == "complete":
                return {"url": after_url, "title": await page.title(), "navigated": True}
            raise BrowserToolError("NAVIGATION_TIMEOUT", str(exc), retryable=True) from exc

    async def _loc(self, sess: BrowserSession, page: Any, args: Dict[str, Any]) -> Any:
        return await self.manager.resolve_locator(
            sess,
            page,
            ref=args.get("ref"),
            selector=args.get("selector"),
            xpath=args.get("xpath"),
            role=args.get("role"),
            name=args.get("name"),
            text=args.get("text"),
        )

    async def _loc_raw(self, sess: BrowserSession, page: Any, args: Dict[str, Any]) -> Any:
        scope = self.manager.get_target_scope(sess, page)
        if args.get("selector"):
            return scope.locator(args["selector"])
        if args.get("xpath"):
            return scope.locator(f"xpath={args['xpath']}")
        if args.get("role"):
            return scope.get_by_role(args["role"], name=args.get("name")) if args.get("name") else scope.get_by_role(args["role"])
        if args.get("text"):
            return scope.get_by_text(args["text"])
        raise BrowserToolError("INVALID_LOCATOR", "Provide selector, xpath, role, or text")

    async def _run_batch(self, http: httpx.AsyncClient, sess: BrowserSession, args: Dict[str, Any], admin_mode: bool = False) -> Dict[str, Any]:
        steps = args.get("steps") or []
        if not isinstance(steps, list) or not steps:
            raise BrowserToolError("INVALID_ARGUMENT", "steps must be a non-empty list")
        max_steps = MAX_BATCH_STEPS_ADMIN if admin_mode else MAX_BATCH_STEPS
        if len(steps) > max_steps:
            raise BrowserToolError("BATCH_LIMIT", f"Maximum {max_steps} steps per batch")
        stop_on_error = bool(args.get("stop_on_error", True))
        step_timeout = max(1.0, float(args.get("step_timeout_ms") or 15000) / 1000.0)
        total_timeout = max(5.0, float(args.get("total_timeout_ms") or 60000) / 1000.0)
        started = time.time()
        results: List[Dict[str, Any]] = []

        async with sess.lock:
            for idx, step in enumerate(steps):
                if time.time() - started > total_timeout:
                    results.append({"step": idx, "ok": False, "error": "Batch total timeout exceeded"})
                    break
                tool_name = str(step.get("tool", ""))
                if tool_name not in BROWSER_TOOL_NAMES or tool_name in ("browser_batch_actions", "browser_connect", "browser_disconnect"):
                    err_msg = f"Tool '{tool_name}' is not allowed inside batch"
                    results.append({"step": idx, "tool": tool_name, "ok": False, "error": err_msg})
                    if stop_on_error:
                        break
                    continue
                step_args = dict(step.get("args") or {})
                if args.get("tab_id") and "tab_id" not in step_args:
                    step_args["tab_id"] = args["tab_id"]
                try:
                    res = await asyncio.wait_for(self._dispatch_session(sess, tool_name, step_args, admin_mode=admin_mode), timeout=step_timeout)
                    results.append({"step": idx, "tool": tool_name, "ok": not res.get("isError"), "result": res})
                except Exception as exc:
                    results.append({"step": idx, "tool": tool_name, "ok": False, "error": str(exc)})
                    if stop_on_error:
                        break
        return _ok_text({"completed_steps": len(results), "results": results})
