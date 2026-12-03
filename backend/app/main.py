"""FastAPI application factory for AEGIS-X (AX-901)."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.v1.router import router as v1_router
from backend.app.core.config import BackendSettings, get_settings
from backend.app.security.redaction import redact_sensitive_text
from backend.app.services.container import ServiceContainer


class _RedactingLogFilter(logging.Filter):
    """Ensure bearer tokens, secret parameters, and private keys are redacted in logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(
                redact_sensitive_text(arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        elif isinstance(record.args, dict) and record.args:
            record.args = {
                k: redact_sensitive_text(v) if isinstance(v, str) else v
                for k, v in record.args.items()
            }
        return True


class _ProductionTlsMiddleware:
    """Pure ASGI middleware enforcing HTTPS/TLS in production mode."""

    def __init__(self, app) -> None:  # type: ignore[no-untyped-def]
        self.app = app

    async def __call__(self, scope, receive, send) -> None:  # type: ignore[no-untyped-def]
        if scope["type"] == "http":
            scheme = str(scope.get("scheme", "http")).lower()
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1").lower()
                for k, v in scope.get("headers", ())
            }
            if scheme != "https" and headers.get("x-forwarded-proto", "") != "https":
                resp = JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "error_code": "TLS_REQUIRED",
                        "message": "HTTPS/TLS is required in production mode.",
                    },
                )
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)


def create_app(
    *,
    settings: BackendSettings | None = None,
    container: ServiceContainer | None = None,
) -> FastAPI:
    """Create a configured FastAPI application instance."""
    resolved_settings = settings or get_settings()
    resolved_container = container or ServiceContainer(resolved_settings)

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.schema_version,
        description="Optional, consent-based backend APIs for AEGIS-X.",
    )
    app.state.container = resolved_container
    for logger_name in ("uvicorn.access", "uvicorn.error", "aegis_x"):
        logging.getLogger(logger_name).addFilter(_RedactingLogFilter())

    if resolved_settings.environment == "production" and resolved_settings.require_tls_in_production:
        app.add_middleware(_ProductionTlsMiddleware)

    if resolved_settings.environment != "production":
        app.add_middleware(
            CORSMiddleware,
            allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["*"],
        )
    app.include_router(v1_router)

    @app.exception_handler(Exception)
    async def _safe_unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        del request, exc
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error_code": "INTERNAL_ERROR",
                "message": "An internal processing error occurred.",
            },
        )

    return app


app = create_app()
