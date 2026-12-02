"""Device and user JWT authentication & scope authorization (AX-902)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

_BEARER = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified caller identity extracted from signed bearer JWT."""

    subject_id: str
    device_id: str
    scopes: frozenset[str]


class TokenManager:
    """Issues and verifies HMAC-SHA256 JWTs for device/user API authorization."""

    def __init__(self, *, signing_secret: str, issuer: str = "aegis-x") -> None:
        if len(signing_secret) < 16:
            raise ValueError("signing_secret must be at least 16 characters.")
        self._secret = signing_secret
        self._issuer = issuer

    def issue_token(
        self,
        *,
        subject_id: str,
        device_id: str,
        scopes: tuple[str, ...] = ("events:write", "fusion:read", "url:inspect", "voice:verify", "profile:manage"),
        ttl_minutes: int = 30,
        now_utc: datetime | None = None,
    ) -> str:
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        payload = {
            "sub": subject_id,
            "device_id": device_id,
            "scopes": list(scopes),
            "iss": self._issuer,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
        }
        return jwt.encode(payload, self._secret, algorithm="HS256")

    def verify_token(self, token: str) -> AuthenticatedPrincipal:
        try:
            decoded = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                issuer=self._issuer,
                options={"require": ["sub", "device_id", "scopes", "exp", "iss"]},
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication token.",
            ) from exc

        scopes_raw = decoded.get("scopes")
        if not isinstance(scopes_raw, list):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed token scopes.",
            )

        return AuthenticatedPrincipal(
            subject_id=str(decoded["sub"]),
            device_id=str(decoded["device_id"]),
            scopes=frozenset(str(s) for s in scopes_raw),
        )


def require_scope(required_scope: str):
    """FastAPI dependency enforcing bearer auth + required scope."""

    async def _dependency(
        request: Request,
        creds: HTTPAuthorizationCredentials | None = Depends(_BEARER),
    ) -> AuthenticatedPrincipal:
        if creds is None or creds.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required.",
            )
        token_mgr: TokenManager = request.app.state.container.token_manager
        principal = token_mgr.verify_token(creds.credentials)
        if required_scope not in principal.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required authorization scope '{required_scope}'.",
            )
        return principal

    return _dependency
