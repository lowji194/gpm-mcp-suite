import os
import re
import json
import time
import base64
import hashlib
import secrets
import sqlite3
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs, urlencode
from contextlib import asynccontextmanager, contextmanager
from html import escape

import httpx
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, HTMLResponse, RedirectResponse, Response, StreamingResponse, FileResponse
from starlette.background import BackgroundTask
from dotenv import load_dotenv

from browser_audit import AuditLogger, redact_proxy_credentials
from browser_manager import BrowserSessionManager
from browser_tools import BROWSER_TOOL_DEFINITIONS, BROWSER_TOOL_NAMES, BrowserToolExecutor

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    handlers=[
        logging.StreamHandler(),
        RotatingFileHandler(
            Path(__file__).resolve().parent / "data" / "gateway.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        ),
    ],
)
log = logging.getLogger("win-gpm-oauth")

PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:9496").rstrip("/")
ISSUER = os.getenv("OAUTH_ISSUER", PUBLIC_BASE_URL).rstrip("/")
RESOURCE = os.getenv("MCP_RESOURCE", PUBLIC_BASE_URL + "/mcp").rstrip("/")
GPM_MCP_URL = os.getenv("GPM_MCP_URL", "http://127.0.0.1:9495/mcp").strip()
GPM_BEARER_TOKEN = os.getenv("GPM_BEARER_TOKEN", "").strip()
PASSWORD_HASH = os.getenv("GATEWAY_PASSWORD_HASH", "").strip()
OWNER_SUBJECT = os.getenv("OWNER_SUBJECT", "gpm-owner").strip()
DATA_DIR = Path(os.getenv("DATA_DIR", str(Path(__file__).resolve().parent / "data")))
DB_PATH = DATA_DIR / "gateway.sqlite3"
PRIVATE_KEY_PATH = DATA_DIR / "signing-key.pem"
ACCESS_TOKEN_SECONDS = int(os.getenv("ACCESS_TOKEN_SECONDS", "600"))
REFRESH_TOKEN_SECONDS = int(os.getenv("REFRESH_TOKEN_SECONDS", str(30 * 24 * 3600)))
LOGIN_MAX_FAILURES = int(os.getenv("LOGIN_MAX_FAILURES", "8"))
LOGIN_LOCK_SECONDS = int(os.getenv("LOGIN_LOCK_SECONDS", "900"))
REQUIRED_SCOPE = "gpm:access"
OAUTH_CLIENT_ID = os.getenv("OAUTH_CLIENT_ID", "gpm-chatgpt-connector").strip()
OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "https://chatgpt.com/connector/oauth/WSCk_ROssXZC").strip()
OAUTH_TOKEN_AUTH_METHOD = os.getenv("OAUTH_TOKEN_AUTH_METHOD", "none").strip()
RESOURCE_METADATA_URL = PUBLIC_BASE_URL + "/.well-known/oauth-protected-resource"
AUTH_METADATA_URL = ISSUER + "/.well-known/oauth-authorization-server"
ADMIN_BEARER_TOKEN = os.getenv("ADMIN_BEARER_TOKEN", "").strip()
ADMIN_UNREDACT = os.getenv("ADMIN_UNREDACT", "true").strip().lower() in ("1", "true", "yes")

PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
_client_metadata_cache = {}
_private_key = None
_public_key = None
_key_id = None

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}
REQUEST_HEADER_ALLOWLIST = {
    "accept", "content-type", "mcp-protocol-version", "mcp-session-id",
    "last-event-id", "user-agent",
}
RESPONSE_HEADER_ALLOWLIST = {
    "content-type", "cache-control", "mcp-session-id", "mcp-protocol-version",
    "last-modified", "etag", "retry-after",
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@contextmanager
def db_connect():
    con = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA foreign_keys=ON")
        yield con
    finally:
        con.close()


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with db_connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS auth_flows (
            flow_id TEXT PRIMARY KEY,
            csrf_hash TEXT NOT NULL,
            client_id TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            state TEXT NOT NULL,
            scope TEXT NOT NULL,
            code_challenge TEXT NOT NULL,
            resource TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS auth_codes (
            code_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            scope TEXT NOT NULL,
            code_challenge TEXT NOT NULL,
            resource TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS refresh_tokens (
            token_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            scope TEXT NOT NULL,
            resource TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            replaced_by_hash TEXT
        );
        CREATE TABLE IF NOT EXISTS login_guard (
            guard_key TEXT PRIMARY KEY,
            window_started INTEGER NOT NULL,
            failures INTEGER NOT NULL,
            locked_until INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS gateway_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL
        );
        """)
        con.execute("DELETE FROM auth_flows WHERE expires_at < ?", (int(time.time()),))
        con.execute("DELETE FROM auth_codes WHERE expires_at < ?", (int(time.time()),))
        con.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (int(time.time()),))


def load_or_create_signing_key():
    global _private_key, _public_key, _key_id
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if PRIVATE_KEY_PATH.exists():
        _private_key = serialization.load_pem_private_key(
            PRIVATE_KEY_PATH.read_bytes(), password=None
        )
    else:
        _private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        pem = _private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        PRIVATE_KEY_PATH.write_bytes(pem)
    _public_key = _private_key.public_key()
    pub_pem = _public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _key_id = b64url(hashlib.sha256(pub_pem).digest()[:12])


def config_errors():
    errors = []
    if not PUBLIC_BASE_URL.startswith("https://"):
        errors.append("PUBLIC_BASE_URL must use HTTPS")
    if not ISSUER.startswith("https://"):
        errors.append("OAUTH_ISSUER must use HTTPS")
    if not RESOURCE.startswith("https://"):
        errors.append("MCP_RESOURCE must use HTTPS")
    if not GPM_MCP_URL.startswith("http://127.0.0.1:"):
        errors.append("GPM_MCP_URL must point to a loopback HTTP endpoint")
    if not GPM_BEARER_TOKEN:
        errors.append("GPM_BEARER_TOKEN is not configured")
    if not PASSWORD_HASH.startswith("$argon2id$"):
        errors.append("GATEWAY_PASSWORD_HASH is not configured; run set-password.ps1")
    if not PRIVATE_KEY_PATH.exists():
        errors.append("OAuth signing key is not initialized")
    return errors


def security_headers(response: Response):
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Pragma", "no-cache")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; "
        "form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'"
    )
    return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    load_or_create_signing_key()
    app.state.http = httpx.AsyncClient(
        timeout=httpx.Timeout(connect=12.0, read=None, write=30.0, pool=15.0),
        follow_redirects=False,
        trust_env=False,
    )
    app.state.audit_logger = AuditLogger(DATA_DIR / "audit.log")
    app.state.browser_manager = BrowserSessionManager(GPM_MCP_URL, GPM_BEARER_TOKEN)
    await app.state.browser_manager.start()
    app.state.browser_executor = BrowserToolExecutor(
        app.state.browser_manager,
        app.state.audit_logger,
    )
    yield
    await app.state.browser_manager.stop()
    await app.state.http.aclose()


app = FastAPI(title="WIN-GPM OAuth MCP Gateway", version="2.0.0", lifespan=lifespan)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    log.info("HTTP %s %s -> %s", request.method, request.url.path, response.status_code)
    return security_headers(response)


def oauth_error(error: str, description: str = "", status: int = 400):
    body = {"error": error}
    if description:
        body["error_description"] = description
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


def unauthorized():
    challenge = (
        f'Bearer resource_metadata="{RESOURCE_METADATA_URL}", '
        f'scope="{REQUIRED_SCOPE}"'
    )
    return JSONResponse(
        {"error": "unauthorized", "detail": "OAuth access token required"},
        status_code=401,
        headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"},
    )


def safe_redirect_uri(uri: str) -> bool:
    try:
        p = urlparse(uri)
        if p.scheme != "https" or p.hostname != ALLOWED_CIMD_HOST:
            return False
        if p.port is not None or p.username or p.password or p.fragment:
            return False
        if p.path.startswith("/connector/oauth/") and len(p.path.split("/")) >= 4:
            return not p.query
        if p.path == "/connector_platform_oauth_redirect":
            return True
        return False
    except Exception:
        return False


def safe_cimd_url(client_id: str) -> bool:
    try:
        p = urlparse(client_id)
        return (
            p.scheme == "https"
            and p.hostname == ALLOWED_CIMD_HOST
            and p.port is None
            and p.username is None
            and p.password is None
            and p.query == ""
            and p.fragment == ""
            and p.path.startswith("/oauth/")
            and p.path.endswith("/client.json")
        )
    except Exception:
        return False


async def fetch_client_metadata(request: Request, client_id: str):
    if not safe_cimd_url(client_id):
        raise ValueError("Only ChatGPT Client ID Metadata Documents are accepted")
    cached = _client_metadata_cache.get(client_id)
    if cached and cached["expires_at"] > time.time():
        return cached["metadata"]

    response = await request.app.state.http.get(
        client_id,
        headers={"Accept": "application/json"},
    )
    if response.status_code != 200:
        raise ValueError("Could not retrieve the ChatGPT client metadata document")
    if len(response.content) > 64 * 1024:
        raise ValueError("ChatGPT client metadata document is too large")
    metadata = response.json()
    if not isinstance(metadata, dict) or metadata.get("client_id") != client_id:
        raise ValueError("Client metadata client_id does not match its URL")

    redirect_uris = metadata.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris:
        raise ValueError("Client metadata does not contain redirect_uris")
    if not all(isinstance(uri, str) and safe_redirect_uri(uri) for uri in redirect_uris):
        raise ValueError("Client metadata contains a redirect URI outside the ChatGPT callback domain")

    methods = metadata.get("token_endpoint_auth_methods_supported", ["none"])
    if "none" not in methods:
        raise ValueError("This gateway supports the ChatGPT public-client token method 'none'")
    if "code" not in metadata.get("response_types", ["code"]):
        raise ValueError("ChatGPT client metadata does not support authorization code")
    _client_metadata_cache[client_id] = {
        "metadata": metadata,
        "expires_at": time.time() + 600,
    }
    return metadata


STATIC_DIR = Path(__file__).resolve().parent / "static"


@app.get("/static/oauth-authorize.js")
async def oauth_authorize_js():
    return FileResponse(
        STATIC_DIR / "oauth-authorize.js",
        media_type="application/javascript; charset=utf-8",
    )


def render_login(flow_id: str, csrf_token: str, message: str = ""):
    error_html = f'<div id="status-box" class="status error">{escape(message)}</div>' if message else '<div id="status-box" class="status info">Sẵn sàng xác thực. Nhập mật khẩu quản trị để tiếp tục.</div>'
    html = f"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize GPM Login</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#10141c;color:#e9edf5;font:15px system-ui,-apple-system,Segoe UI,Arial;min-height:100vh;display:grid;place-items:center;padding:24px}}
.card{{width:min(440px,100%);background:#1b2230;border:1px solid #303a4b;border-radius:18px;padding:28px;box-shadow:0 24px 70px #0008}}
.brand{{font-size:12px;letter-spacing:.12em;color:#8fa3c4;font-weight:700}}h1{{font-size:25px;margin:12px 0 8px}}p{{color:#aab6c8;line-height:1.55}}label{{display:block;margin:22px 0 8px;font-weight:600}}
input[type=password]{{width:100%;background:#111722;color:#fff;border:1px solid #3b4659;border-radius:10px;padding:13px;font-size:16px;outline:none}}input:focus{{border-color:#7aa2ff}}
.consent{{display:flex;gap:10px;align-items:flex-start;margin:18px 0;color:#c2ccda;font-size:13px}}
button{{width:100%;border:0;border-radius:10px;padding:13px;background:#4779e8;color:white;font-size:15px;font-weight:700;cursor:pointer;transition:background .15s,opacity .15s}}
button:hover:not(:disabled){{background:#5a89f2}}
button:disabled{{opacity:.65;cursor:not-allowed}}
.status{{padding:11px 12px;border-radius:9px;margin-top:14px;font-size:13px;line-height:1.45}}
.status.info{{background:#1a2740;color:#bfd5ff;border:1px solid #324a78}}
.status.loading{{background:#242b3d;color:#dce6ff;border:1px solid #486299}}
.status.success{{background:#163829;color:#a8f5cc;border:1px solid #2b7a56}}
.status.error{{background:#49252b;color:#ffb8bd;border:1px solid #87414a}}
.small{{font-size:12px;color:#7f8ca1;margin-top:18px}}
</style></head>
<body><main class="card">
<div class="brand">WIN-GPM · PRIVATE MCP</div>
<h1>Authorize GPM Login</h1>
<p>Enter your fixed gateway password to authorize ChatGPT to access your GPM browser profiles. This does not expose your GPM API token to ChatGPT.</p>
{error_html}
<form id="auth-form" action="javascript:void(0)" method="post" autocomplete="off">
<input id="flow_id" type="hidden" name="flow_id" value="{escape(flow_id)}">
<input id="csrf_token" type="hidden" name="csrf_token" value="{escape(csrf_token)}">
<label for="password">Gateway password</label>
<input id="password" name="password" type="password" minlength="16" maxlength="256" required autocomplete="current-password" autofocus>
<label class="consent"><input id="consent" type="checkbox" name="consent" value="yes" required> <span>I authorize this ChatGPT connection to use GPM Login tools on this machine.</span></label>
<button id="submit-btn" type="button">Verify and authorize</button>
</form>
<div class="small">Only the owner who knows this password can authorize a new connection. Access tokens are short-lived and refresh tokens can be revoked.</div>
</main>
<script src="/static/oauth-authorize.js" defer></script>
</body></html>"""
    return HTMLResponse(html, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


def check_login_guard():
    now = int(time.time())
    with db_connect() as con:
        row = con.execute("SELECT * FROM login_guard WHERE guard_key='global'").fetchone()
        if row and row["locked_until"] > now:
            return False, row["locked_until"] - now
    return True, 0


def record_login_failure():
    now = int(time.time())
    with db_connect() as con:
        row = con.execute("SELECT * FROM login_guard WHERE guard_key='global'").fetchone()
        if not row or now - row["window_started"] > LOGIN_LOCK_SECONDS:
            con.execute(
                "INSERT OR REPLACE INTO login_guard(guard_key,window_started,failures,locked_until) VALUES('global',?,?,0)",
                (now, 1),
            )
            failures = 1
        else:
            failures = row["failures"] + 1
            locked_until = now + LOGIN_LOCK_SECONDS if failures >= LOGIN_MAX_FAILURES else 0
            con.execute(
                "UPDATE login_guard SET failures=?, locked_until=? WHERE guard_key='global'",
                (failures, locked_until),
            )
    return failures


def clear_login_guard():
    with db_connect() as con:
        con.execute("DELETE FROM login_guard WHERE guard_key='global'")


def get_pinned_client_id():
    with db_connect() as con:
        row = con.execute(
            "SELECT setting_value FROM gateway_settings WHERE setting_key='pinned_chatgpt_client_id'"
        ).fetchone()
    return row["setting_value"] if row else None


def pin_or_check_client_id(client_id: str) -> bool:
    # The first successful password authorization pins this gateway to one
    # ChatGPT connector CIMD client. Different connector instances are rejected.
    with db_connect() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute(
            "SELECT setting_value FROM gateway_settings WHERE setting_key='pinned_chatgpt_client_id'"
        ).fetchone()
        if row:
            con.rollback()
            return secrets.compare_digest(row["setting_value"], client_id)
        con.execute(
            "INSERT INTO gateway_settings(setting_key,setting_value) VALUES('pinned_chatgpt_client_id',?)",
            (client_id,),
        )
        con.commit()
        return True


def make_access_token(client_id: str, scope: str, resource: str):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": OWNER_SUBJECT,
        "aud": resource,
        "iat": now,
        "nbf": now - 2,
        "exp": now + ACCESS_TOKEN_SECONDS,
        "jti": secrets.token_urlsafe(18),
        "scope": scope,
        "azp": client_id,
    }
    return jwt.encode(claims, _private_key, algorithm="RS256", headers={"kid": _key_id, "typ": "JWT"})


def store_refresh_token(client_id: str, scope: str, resource: str):
    token = secrets.token_urlsafe(48)
    with db_connect() as con:
        con.execute(
            "INSERT INTO refresh_tokens(token_hash,client_id,scope,resource,expires_at,revoked) VALUES(?,?,?,?,?,0)",
            (sha256_hex(token), client_id, scope, resource, int(time.time()) + REFRESH_TOKEN_SECONDS),
        )
    return token


def token_response(client_id: str, scope: str, resource: str):
    access = make_access_token(client_id, scope, resource)
    refresh = store_refresh_token(client_id, scope, resource)
    return JSONResponse(
        {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_SECONDS,
            "refresh_token": refresh,
            "scope": scope,
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.get("/")
async def root():
    return HTMLResponse(
        "<!doctype html><meta charset='utf-8'><title>WIN-GPM OAuth MCP</title>"
        "<h2>WIN-GPM OAuth MCP Gateway</h2><p>Protected MCP endpoint: <code>/mcp</code></p>"
        "<p>Health: <a href='/healthz'>/healthz</a></p>"
    )


@app.get("/healthz")
async def healthz():
    errors = config_errors()
    return JSONResponse(
        {"service": "win-gpm-oauth-mcp-gateway", "status": "ready" if not errors else "needs_configuration"},
        status_code=200 if not errors else 503,
    )


@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
async def protected_resource_metadata():
    return {
        "resource": RESOURCE,
        "authorization_servers": [ISSUER],
        "scopes_supported": [REQUIRED_SCOPE, "offline_access"],
        "resource_documentation": PUBLIC_BASE_URL + "/",
    }


@app.get("/.well-known/oauth-authorization-server")
async def authorization_server_metadata():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": ISSUER + "/authorize",
        "token_endpoint": ISSUER + "/token",
        "jwks_uri": ISSUER + "/oauth/jwks.json",
        "revocation_endpoint": ISSUER + "/revoke",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": [OAUTH_TOKEN_AUTH_METHOD],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": [REQUIRED_SCOPE, "offline_access"],
    }


@app.get("/oauth/jwks.json")
async def jwks():
    numbers = _public_key.public_numbers()
    return {
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": _key_id,
            "n": b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
            "e": b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
        }]
    }


@app.get("/authorize")
async def authorize(request: Request):
    q = request.query_params
    response_type = q.get("response_type", "")
    client_id = q.get("client_id", "")
    redirect_uri = q.get("redirect_uri", "")
    state = q.get("state", "")
    challenge = q.get("code_challenge", "")
    method = q.get("code_challenge_method", "")
    resource = q.get("resource", "")
    scope = q.get("scope", REQUIRED_SCOPE + " offline_access")

    if response_type != "code":
        return oauth_error("unsupported_response_type")
    if not state or len(state) > 1024:
        return oauth_error("invalid_request", "state is required")
    if method != "S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", challenge):
        return oauth_error("invalid_request", "PKCE S256 is required")
    if resource != RESOURCE:
        return oauth_error("invalid_target", "resource does not match this MCP server")
    requested_scopes = set(scope.split())
    if REQUIRED_SCOPE not in requested_scopes or requested_scopes - {REQUIRED_SCOPE, "offline_access"}:
        return oauth_error("invalid_scope", "Only gpm:access and offline_access are supported")

    if not client_id or not secrets.compare_digest(client_id, OAUTH_CLIENT_ID):
        return oauth_error("invalid_client", "Invalid client_id", 400)

    if not redirect_uri or not secrets.compare_digest(redirect_uri, OAUTH_REDIRECT_URI):
        log.warning("Rejected redirect_uri: received=%r expected=%r", redirect_uri, OAUTH_REDIRECT_URI)
        return oauth_error("invalid_request", "redirect_uri is not registered for this client")

    pinned_client = get_pinned_client_id()
    if pinned_client and not secrets.compare_digest(pinned_client, client_id):
        return oauth_error("unauthorized_client", "This gateway is already linked to a different ChatGPT connector")

    flow_id = secrets.token_urlsafe(24)
    csrf = secrets.token_urlsafe(32)
    with db_connect() as con:
        con.execute(
            "INSERT INTO auth_flows(flow_id,csrf_hash,client_id,redirect_uri,state,scope,code_challenge,resource,expires_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (flow_id, sha256_hex(csrf), client_id, redirect_uri, state, " ".join(sorted(requested_scopes)),
             challenge, resource, int(time.time()) + 600),
        )
    return render_login(flow_id, csrf)


def auth_json_error(error: str, message: str, status_code: int):
    return JSONResponse(
        {"success": False, "error": error, "message": message},
        status_code=status_code,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.post("/authorize/submit")
async def authorize_submit(request: Request):
    content_type = request.headers.get("content-type", "").lower()
    raw = (await request.body()).decode("utf-8", errors="replace")
    if "application/json" in content_type:
        try:
            payload = json.loads(raw) if raw else {}
        except Exception:
            return auth_json_error("invalid_request", "Dữ liệu yêu cầu không hợp lệ.", 400)
        if not isinstance(payload, dict):
            return auth_json_error("invalid_request", "Dữ liệu yêu cầu không hợp lệ.", 400)
        flow_id = str(payload.get("flow_id", ""))
        csrf = str(payload.get("csrf_token", ""))
        password = str(payload.get("password", ""))
        consent = str(payload.get("consent", ""))
    else:
        form = {k: v[-1] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        flow_id = form.get("flow_id", "")
        csrf = form.get("csrf_token", "")
        password = form.get("password", "")
        consent = form.get("consent", "")

    with db_connect() as con:
        flow = con.execute("SELECT * FROM auth_flows WHERE flow_id=?", (flow_id,)).fetchone()

    if not flow or flow["expires_at"] < int(time.time()):
        return auth_json_error(
            "authorization_expired",
            "Phiên xác thực đã hết hạn. Vui lòng quay lại ChatGPT và kết nối lại.",
            400,
        )
    if not csrf or not secrets.compare_digest(sha256_hex(csrf), flow["csrf_hash"]):
        return auth_json_error(
            "invalid_request",
            "Yêu cầu xác thực không hợp lệ. Vui lòng quay lại ChatGPT và thử lại.",
            400,
        )
    if consent != "yes":
        return auth_json_error(
            "consent_required",
            "Bạn phải tích chọn đồng ý cấp quyền trước khi tiếp tục.",
            400,
        )
    allowed, wait_seconds = check_login_guard()
    if not allowed:
        return auth_json_error(
            "too_many_attempts",
            f"Nhập sai quá nhiều lần. Vui lòng thử lại sau khoảng {max(1, wait_seconds // 60)} phút.",
            429,
        )

    if not PASSWORD_HASH:
        return auth_json_error(
            "server_not_configured",
            "Chưa cấu hình mật khẩu quản trị trên WIN-GPM.",
            503,
        )
    try:
        valid = PH.verify(PASSWORD_HASH, password)
    except (VerifyMismatchError, VerificationError, Exception):
        valid = False

    if not valid:
        failures = record_login_failure()
        log.warning("Rejected gateway password; failure count=%s", failures)
        return auth_json_error("invalid_credentials", "Mật khẩu không chính xác", 401)
    clear_login_guard()

    if not pin_or_check_client_id(flow["client_id"]):
        return auth_json_error(
            "unauthorized_client",
            "Gateway đã được liên kết với một kết nối ChatGPT khác.",
            403,
        )

    code = secrets.token_urlsafe(32)
    now = int(time.time())
    with db_connect() as con:
        con.execute("BEGIN IMMEDIATE")
        locked_flow = con.execute("SELECT * FROM auth_flows WHERE flow_id=?", (flow_id,)).fetchone()
        if not locked_flow or locked_flow["expires_at"] < now:
            con.rollback()
            return auth_json_error(
                "authorization_expired",
                "Phiên xác thực đã hết hạn. Vui lòng quay lại ChatGPT và kết nối lại.",
                400,
            )
        con.execute(
            "INSERT INTO auth_codes(code_hash,client_id,redirect_uri,scope,code_challenge,resource,expires_at,used) "
            "VALUES(?,?,?,?,?,?,?,0)",
            (sha256_hex(code), locked_flow["client_id"], locked_flow["redirect_uri"], locked_flow["scope"],
             locked_flow["code_challenge"], locked_flow["resource"], now + 300),
        )
        con.execute("DELETE FROM auth_flows WHERE flow_id=?", (flow_id,))
        con.commit()

    log.info("Authorization code issued and committed flow_prefix=%s db=%s", flow_id[:6], DB_PATH.name)
    callback = locked_flow["redirect_uri"] + ("&" if "?" in locked_flow["redirect_uri"] else "?") + urlencode({
        "code": code,
        "state": locked_flow["state"],
    })
    return JSONResponse(
        {"success": True, "redirect_url": callback},
        status_code=200,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.post("/token")
async def token(request: Request):
    raw = (await request.body()).decode("utf-8", errors="replace")
    form = {k: v[-1] for k, v in parse_qs(raw, keep_blank_values=True).items()}
    grant_type = form.get("grant_type", "")
    client_id = form.get("client_id", "")
    if not client_id:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8", errors="replace")
                if ":" in decoded:
                    client_id = decoded.split(":", 1)[0]
            except Exception:
                client_id = ""
    resource = form.get("resource", "").strip()

    if not client_id or not secrets.compare_digest(client_id, OAUTH_CLIENT_ID):
        log.warning("Token rejected: invalid_client grant_type=%s has_client_id=%s ct=%s", grant_type, bool(client_id), request.headers.get("content-type", ""))
        return oauth_error("invalid_client", "Invalid client_id")
    if resource and resource != RESOURCE:
        log.warning("Token rejected: invalid_target grant_type=%s", grant_type)
        return oauth_error("invalid_target", "resource does not match this MCP server")

    if grant_type == "authorization_code":
        code = form.get("code", "")
        verifier = form.get("code_verifier", "")
        redirect_uri = form.get("redirect_uri", "")
        if not code or not verifier or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier):
            log.warning("Token rejected: invalid_grant (missing/bad code or verifier)")
            return oauth_error("invalid_grant", "Invalid authorization code or PKCE verifier")
        challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        with db_connect() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT * FROM auth_codes WHERE code_hash=?",
                (sha256_hex(code),),
            ).fetchone()
            if (
                not row or row["used"] or row["expires_at"] < int(time.time())
                or row["client_id"] != client_id or row["redirect_uri"] != redirect_uri
                or (resource and row["resource"] != resource)
                or not secrets.compare_digest(row["code_challenge"], challenge)
            ):
                con.rollback()
                log.warning(
                    "Token rejected: invalid_grant code_found=%s used=%s redirect_match=%s pkce_match=%s",
                    bool(row),
                    bool(row["used"]) if row else None,
                    (row["redirect_uri"] == redirect_uri) if row else None,
                    secrets.compare_digest(row["code_challenge"], challenge) if row else None,
                )
                return oauth_error("invalid_grant", "Authorization code, redirect URI, resource or PKCE check failed")
            con.execute("UPDATE auth_codes SET used=1 WHERE code_hash=?", (sha256_hex(code),))
            con.commit()
        effective_resource = resource or row["resource"]
        log.info("Token issued via authorization_code has_resource_param=%s", bool(resource))
        return token_response(client_id, row["scope"], effective_resource)

    if grant_type == "refresh_token":
        refresh = form.get("refresh_token", "")
        if not refresh:
            return oauth_error("invalid_request", "refresh_token is required")
        old_hash = sha256_hex(refresh)
        new_token = secrets.token_urlsafe(48)
        with db_connect() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT * FROM refresh_tokens WHERE token_hash=?", (old_hash,)).fetchone()
            if (
                not row or row["revoked"] or row["expires_at"] < int(time.time())
                or row["client_id"] != client_id or (resource and row["resource"] != resource)
            ):
                con.rollback()
                log.warning("Token rejected: invalid_grant (refresh_token)")
                return oauth_error("invalid_grant", "Refresh token is invalid, expired or already rotated")
            effective_resource = resource or row["resource"]
            new_hash = sha256_hex(new_token)
            con.execute("UPDATE refresh_tokens SET revoked=1,replaced_by_hash=? WHERE token_hash=?", (new_hash, old_hash))
            con.execute(
                "INSERT INTO refresh_tokens(token_hash,client_id,scope,resource,expires_at,revoked) VALUES(?,?,?,?,?,0)",
                (new_hash, client_id, row["scope"], effective_resource, int(time.time()) + REFRESH_TOKEN_SECONDS),
            )
            con.commit()
        access = make_access_token(client_id, row["scope"], effective_resource)
        log.info("Token rotated via refresh_token has_resource_param=%s", bool(resource))
        return JSONResponse(
            {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TOKEN_SECONDS,
             "refresh_token": new_token, "scope": row["scope"]},
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    log.warning("Token rejected: unsupported_grant_type=%s", grant_type)
    return oauth_error("unsupported_grant_type")


@app.post("/revoke")
async def revoke(request: Request):
    raw = (await request.body()).decode("utf-8", errors="replace")
    form = {k: v[-1] for k, v in parse_qs(raw, keep_blank_values=True).items()}
    token_value = form.get("token", "")
    client_id = form.get("client_id", "")
    if token_value and client_id and secrets.compare_digest(client_id, OAUTH_CLIENT_ID):
        with db_connect() as con:
            con.execute(
                "UPDATE refresh_tokens SET revoked=1 WHERE token_hash=? AND client_id=?",
                (sha256_hex(token_value), client_id),
            )
    return Response(status_code=200, headers={"Cache-Control": "no-store"})


def is_admin_token(token_value: str) -> bool:
    return bool(ADMIN_BEARER_TOKEN and token_value and secrets.compare_digest(token_value, ADMIN_BEARER_TOKEN))


def verify_access_token(token_value: str):
    claims = jwt.decode(
        token_value,
        _public_key,
        algorithms=["RS256"],
        issuer=ISSUER,
        audience=RESOURCE,
        options={"require": ["exp", "iat", "nbf", "iss", "sub", "aud"]},
        leeway=5,
    )
    scopes = set((claims.get("scope") or "").split())
    if claims.get("sub") != OWNER_SUBJECT or REQUIRED_SCOPE not in scopes:
        raise jwt.InvalidTokenError("Token is not authorized for GPM MCP")
    client_id = claims.get("azp", "")
    if not client_id or not secrets.compare_digest(client_id, OAUTH_CLIENT_ID):
        raise jwt.InvalidTokenError("OAuth client is not an accepted client")
    return claims


@app.api_route("/mcp", methods=["GET", "POST", "DELETE"])
async def mcp_proxy(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return unauthorized()
    token_value = auth[7:].strip()
    is_admin = is_admin_token(token_value)
    if not is_admin:
        try:
            verify_access_token(token_value)
        except Exception:
            return unauthorized()

    headers = {}
    for key, value in request.headers.items():
        if key.lower() in REQUEST_HEADER_ALLOWLIST:
            headers[key] = value
    headers["Authorization"] = "Bearer " + GPM_BEARER_TOKEN
    headers["Accept-Encoding"] = "identity"

    upstream_url = GPM_MCP_URL
    if request.url.query:
        upstream_url += "?" + str(request.url.query)

    body = await request.body()
    rpc = None
    if request.method == "POST" and body:
        try:
            rpc = json.loads(body.decode("utf-8"))
        except Exception:
            rpc = None

    if isinstance(rpc, dict) and rpc.get("method") == "tools/call":
        params = rpc.get("params") or {}
        tool_name = str(params.get("name", ""))
        if tool_name in BROWSER_TOOL_NAMES:
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_args, dict):
                tool_args = {}
            result = await request.app.state.browser_executor.execute(
                request.app.state.http,
                tool_name,
                tool_args,
                admin_mode=is_admin,
            )
            resp_headers = {"Cache-Control": "no-store"}
            if "mcp-session-id" in request.headers:
                resp_headers["mcp-session-id"] = request.headers["mcp-session-id"]
            return JSONResponse(
                {"jsonrpc": "2.0", "id": rpc.get("id"), "result": result},
                status_code=200,
                headers=resp_headers,
            )
        if tool_name in ("stop_profile", "close_profile", "delete_profile"):
            targs = params.get("arguments") or {}
            stop_ident = str(
                targs.get("id") or targs.get("profile_id") or targs.get("name") or targs.get("profile_name") or ""
            ).strip()
            if stop_ident:
                try:
                    await request.app.state.browser_manager.disconnect(profile_id=stop_ident)
                except Exception:
                    pass

    try:
        upstream_request = request.app.state.http.build_request(
            method=request.method,
            url=upstream_url,
            headers=headers,
            content=body if body else None,
        )
        upstream_response = await request.app.state.http.send(upstream_request, stream=True)
    except httpx.TimeoutException:
        log.exception("Timed out connecting to local GPM MCP")
        return JSONResponse({"error": "GPM MCP upstream timeout"}, status_code=504)
    except httpx.HTTPError:
        log.exception("Could not connect to local GPM MCP")
        return JSONResponse({"error": "GPM MCP upstream unavailable"}, status_code=502)

    response_headers = {
        key: value for key, value in upstream_response.headers.items()
        if key.lower() in RESPONSE_HEADER_ALLOWLIST
    }

    if isinstance(rpc, dict) and rpc.get("method") == "tools/list" and upstream_response.status_code == 200:
        try:
            raw_resp = await upstream_response.aread()
        finally:
            await upstream_response.aclose()
        try:
            data = json.loads(raw_resp.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("result"), dict):
                existing = data["result"].get("tools")
                if isinstance(existing, list):
                    existing_names = {t.get("name") for t in existing if isinstance(t, dict)}
                    for btool in BROWSER_TOOL_DEFINITIONS:
                        if btool["name"] not in existing_names:
                            existing.append(btool)
            response_headers.pop("content-length", None)
            return JSONResponse(
                data,
                status_code=200,
                headers=response_headers,
            )
        except Exception:
            return Response(
                content=raw_resp,
                status_code=upstream_response.status_code,
                headers=response_headers,
            )

    if (
        isinstance(rpc, dict)
        and rpc.get("method") == "tools/call"
        and upstream_response.status_code == 200
        and (rpc.get("params") or {}).get("name") in ("list_profiles", "get_profile", "list_proxies", "get_proxy", "create_proxy", "update_proxy", "start_profile")
    ):
        tool_called = (rpc.get("params") or {}).get("name")
        try:
            raw_resp = await upstream_response.aread()
        finally:
            await upstream_response.aclose()
        try:
            data = json.loads(raw_resp.decode("utf-8"))
            if tool_called == "start_profile":
                pid = str(((rpc.get("params") or {}).get("arguments") or {}).get("id") or "")
                request.app.state.browser_manager.remember_cdp_from_gpm_response(pid, data.get("result"))
            elif not (is_admin and ADMIN_UNREDACT) and isinstance(data, dict) and isinstance(data.get("result"), dict):
                res_obj = data["result"]
                if "structuredContent" in res_obj and res_obj["structuredContent"] is not None:
                    res_obj["structuredContent"] = redact_proxy_credentials(res_obj["structuredContent"])
                if isinstance(res_obj.get("content"), list):
                    for item in res_obj["content"]:
                        if isinstance(item, dict) and item.get("type") == "text":
                            txt = item.get("text", "")
                            try:
                                parsed = json.loads(txt)
                                item["text"] = json.dumps(redact_proxy_credentials(parsed), ensure_ascii=False)
                            except Exception:
                                pass
            response_headers.pop("content-length", None)
            return JSONResponse(data, status_code=200, headers=response_headers)
        except Exception:
            return Response(
                content=raw_resp,
                status_code=upstream_response.status_code,
                headers=response_headers,
            )

    return StreamingResponse(
        upstream_response.aiter_raw(),
        status_code=upstream_response.status_code,
        headers=response_headers,
        background=BackgroundTask(upstream_response.aclose),
    )


@app.options("/mcp")
async def mcp_options():
    return Response(status_code=204)
