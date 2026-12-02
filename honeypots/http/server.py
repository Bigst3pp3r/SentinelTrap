# SentinelTrap HTTP Honeypot Server (server.py)
# -------------------------------------------------------------------------
# FastAPI-based HTTP honeypot that captures and logs suspicious web activity.
# Listens on 127.0.0.1:8080. All requests are logged but return harmless responses.
#
# Architecture:
#   - FastAPI app with decoy routes and catch-all handler
#   - Request middleware for logging and size limiting
#   - JSONL event logging to logs/http_events.jsonl
#   - Canonical event schema matching SSH honeypot structure
# -------------------------------------------------------------------------

import json
import uuid
import time
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Optional
from urllib.parse import unquote_plus

from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.middleware.base import BaseHTTPMiddleware

# ==========================================
# CONFIGURATION
# ==========================================

HOST = "127.0.0.1"
PORT = 8081

BASE_DIR = Path(__file__).resolve().parents[2]
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "http_events.jsonl"
MAX_BODY_SIZE = 1024 * 1024  # 1 MB

LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(level=logging.ERROR)

# ==========================================
# SUSPICIOUS PATH PATTERNS
# ==========================================

SENSITIVE_PATHS = {
    "/.env", "/config.json", "/.git/config", "/wp-config.php",
    "/config.php", "/.htaccess", "/web.config", "/server.xml",
    "/docker-compose.yml", "/docker-compose.yaml", "/.dockerignore",
    "/id_rsa", "/id_dsa", "/.ssh/id_rsa", "/.aws/credentials",
    "/.npmrc", "/.pypirc", "/.dockercfg", "/config.yaml",
    "/application.yml", "/application.properties", "/settings.py",
    "/local.py", "/secrets.yml", "/vault.yaml", "/.env.local",
    "/.env.production", "/.env.staging", "/.env.development",
}

ADMIN_PANELS = {
    "/admin", "/administrator", "/wp-admin", "/phpmyadmin",
    "/pma", "/mysql", "/adminer", "/dashboard", "/panel",
    "/cpanel", "/whm", "/plesk", "/webmin", "/usermin",
    "/manager", "/host-manager", "/admin-console", "/console",
    "/backend", "/control", "/cp", "/moderator",
}

SCANNER_PATHS = {
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/crossdomain.xml", "/clientaccesspolicy.xml", "/security.txt",
    "/.git", "/.svn", "/.hg", "/.bzr", "/CVS",
    "/backup", "/backups", "/bak", "/old", "/temp", "/tmp",
    "/test", "/testing", "/dev", "/staging", "/stage",
    "/api", "/api/v1", "/api/v2", "/graphql", "/swagger",
    "/openapi.json", "/docs", "/redoc",
}

SHELL_PATHS = {
    "/shell", "/cmd", "/command", "/exec", "/terminal",
    "/webshell", "/c99", "/r57", "/b374k", "/wso",
}

ALL_SUSPICIOUS = SENSITIVE_PATHS | ADMIN_PANELS | SCANNER_PATHS | SHELL_PATHS

# Decoy routes that return realistic but harmless responses
DECOY_ROUTES = {
    "/": {"status": 200, "content": "<html><body><h1>Welcome</h1><p>Server is running.</p></body></html>", "type": "html"},
    "/login": {"status": 200, "content": "<html><body><form method='post'><input name='username'><input name='password' type='password'><button>Login</button></form></body></html>", "type": "html"},
    "/admin": {"status": 403, "content": "Forbidden", "type": "text"},
    "/phpmyadmin": {"status": 404, "content": "Not Found", "type": "text"},
    "/wp-login.php": {"status": 404, "content": "Not Found", "type": "text"},
    "/api": {"status": 200, "content": '{"version": "1.0", "status": "ok"}', "type": "json"},
    "/health": {"status": 200, "content": "OK", "type": "text"},
    "/robots.txt": {"status": 200, "content": "User-agent: *\nDisallow: /admin\nDisallow: /private\n", "type": "text"},
    "/server-status": {"status": 403, "content": "Forbidden", "type": "text"},
    "/server-info": {"status": 403, "content": "Forbidden", "type": "text"},
}

# ==========================================
# EVENT LOGGER
# ==========================================

def record_event(event: Dict[str, Any]) -> None:
    """Write HTTP event to JSONL log file."""
    event["event_id"] = str(uuid.uuid4())
    event["timestamp"] = datetime.now(timezone.utc).isoformat()

    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

    print(f"[HTTP EVENT] {event['event_type']} | {event.get('method', '')} {event.get('path', '')} | IP: {event.get('source_ip', '')}")


def classify_request(path: str, method: str, query_params: Dict[str, str] = None, body: str = "") -> str:
    """Classify request type for event logging."""
    path_lower = path.lower()
    query_str = "&".join(f"{k}={v}" for k, v in (query_params or {}).items()).lower()
    body_lower = body.lower()

    check_strings = [path_lower, query_str, body_lower]

    # Check attack patterns FIRST (before method check)
    if any(any(susp in s for s in check_strings) for susp in ["../", "..\\", "%2e%2e", "%252e%252e"]):
        return "path_traversal_attempt"
    elif any(any(susp in s for s in check_strings) for susp in ["<script", "alert(", "onerror", "onload", "javascript:"]):
        return "xss_probe"
    elif any(any(susp in s for s in check_strings) for susp in [
        "union select", "or 1=1", "or '1'='1", "or '1'='1'", "'--", "';", "sleep(", "benchmark(",
        "or 1=1--", "or '1'='1'--", "' or '1'='1", "' or '1'='1'",
    ]):
        return "sqli_probe"
    elif path_lower in SENSITIVE_PATHS:
        return "sensitive_file_request"
    elif path_lower in ADMIN_PANELS:
        return "admin_panel_probe"
    elif path_lower in SCANNER_PATHS:
        return "scanner_probe"
    elif path_lower in SHELL_PATHS:
        return "shell_probe"
    elif method in ("POST", "PUT", "PATCH", "DELETE"):
        return "state_changing_request"
    else:
        return "generic_request"


def extract_client_ip(request: Request) -> str:
    """Extract client IP from request, handling proxies."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip
    if request.client:
        return request.client.host
    return "unknown"


# ==========================================
# MIDDLEWARE
# ==========================================

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Middleware to log all HTTP requests."""

    async def dispatch(self, request: Request, call_next):
        start_time = time.monotonic()

        # Check body size
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > MAX_BODY_SIZE:
            return JSONResponse(
                {"detail": "Request entity too large"},
                status_code=413
            )

        # Read body for logging (limited)
        body = b""
        try:
            body = await request.body()
            if len(body) > MAX_BODY_SIZE:
                body = body[:MAX_BODY_SIZE] + b"... [truncated]"
        except Exception:
            pass

        # Process request
        try:
            response = await call_next(request)
        except Exception as e:
            duration = round(time.monotonic() - start_time, 4)
            record_event({
                "event_type": "http_error",
                "source_ip": extract_client_ip(request),
                "method": request.method,
                "path": request.url.path,
                "query_params": dict(request.query_params),
                "user_agent": request.headers.get("user-agent", ""),
                "error_type": type(e).__name__,
                "duration_seconds": duration,
                "result": "error"
            })
            raise

        duration = round(time.monotonic() - start_time, 4)

        # Determine event type
        body_str = body[:500].decode("utf-8", errors="replace") if body else ""
        body_decoded = unquote_plus(body_str)
        event_type = classify_request(
            request.url.path,
            request.method,
            dict(request.query_params),
            body_decoded
        )

        # Build event record
        event = {
            "event_type": f"http_{event_type}",
            "source_ip": extract_client_ip(request),
            "method": request.method,
            "path": request.url.path,
            "query_params": dict(request.query_params),
            "headers": {
                k: v for k, v in request.headers.items()
                if k.lower() in ("user-agent", "referer", "origin", "x-forwarded-for", "x-real-ip", "authorization", "cookie")
            },
            "user_agent": request.headers.get("user-agent", ""),
            "status_code": response.status_code,
            "response_size": response.headers.get("content-length", "unknown"),
            "duration_seconds": duration,
            "body_size": len(body),
            "body_preview": body[:500].decode("utf-8", errors="replace") if body else "",
            "is_suspicious": event_type != "generic_request",
            "classification": event_type,
        }

        record_event(event)

        return response


# ==========================================
# FASTAPI APP
# ==========================================

app = FastAPI(
    title="SentinelTrap HTTP Honeypot",
    description="Decoy web service for capturing suspicious HTTP activity",
    version="0.1.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.add_middleware(RequestLoggingMiddleware)


# ==========================================
# DECOY ROUTES
# ==========================================

for route_path, route_config in DECOY_ROUTES.items():
    if route_config["type"] == "html":
        @app.get(route_path, response_class=HTMLResponse)
        @app.post(route_path, response_class=HTMLResponse)
        @app.put(route_path, response_class=HTMLResponse)
        @app.delete(route_path, response_class=HTMLResponse)
        @app.patch(route_path, response_class=HTMLResponse)
        async def decoy_html(request: Request, path=route_path, content=route_config["content"], status=route_config["status"]):
            return HTMLResponse(content=content, status_code=status)

    elif route_config["type"] == "json":
        @app.get(route_path, response_class=JSONResponse)
        @app.post(route_path, response_class=JSONResponse)
        @app.put(route_path, response_class=JSONResponse)
        @app.delete(route_path, response_class=JSONResponse)
        @app.patch(route_path, response_class=JSONResponse)
        async def decoy_json(request: Request, path=route_path, content=route_config["content"], status=route_config["status"]):
            return JSONResponse(content=json.loads(content), status_code=status)

    else:
        @app.get(route_path, response_class=PlainTextResponse)
        @app.post(route_path, response_class=PlainTextResponse)
        @app.put(route_path, response_class=PlainTextResponse)
        @app.delete(route_path, response_class=PlainTextResponse)
        @app.patch(route_path, response_class=PlainTextResponse)
        async def decoy_text(request: Request, path=route_path, content=route_config["content"], status=route_config["status"]):
            return PlainTextResponse(content=content, status_code=status)


# ==========================================
# CATCH-ALL HANDLER
# ==========================================

@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"])
async def catch_all(request: Request, full_path: str):
    """Catch-all handler for any path not explicitly defined."""
    path = "/" + full_path

    # Check if it's a known suspicious path
    if path.lower() in ALL_SUSPICIOUS:
        return PlainTextResponse("Not Found", status_code=404)

    # Default: return generic 404
    return PlainTextResponse("Not Found", status_code=404)


# ==========================================
# SERVER ENTRY POINT
# ==========================================

def start_honeypot():
    """Start the HTTP honeypot server."""
    import uvicorn

    print("=" * 50)
    print("       SENTINELTRAP HTTP HONEYPOT")
    print("=" * 50)
    print(f"Listening on {HOST}:{PORT}")
    print("All requests logged, harmless responses returned")
    print("Decoy routes:", len(DECOY_ROUTES))
    print("Suspicious patterns monitored:", len(ALL_SUSPICIOUS))
    print("=" * 50)

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        log_level="error",
        access_log=False,
    )


if __name__ == "__main__":
    start_honeypot()