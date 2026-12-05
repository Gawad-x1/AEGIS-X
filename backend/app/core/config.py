"""Environment-driven FastAPI configuration for AEGIS-X (AX-901)."""

from __future__ import annotations

from functools import lru_cache
import os
from pathlib import Path
import secrets

from pydantic import BaseModel, ConfigDict, Field

REPO_ROOT = Path(__file__).resolve().parents[3]
VERIFIED_ECAPA_SHA256 = "0575cb64845e6b9a10db9bcb74d5ac32b326b8dc90352671d345e2ee3d0126a2"
VERIFIED_AASIST_SHA256 = "51d2d9cf0738172f61e2a384ec50a54a55363240f67c971ed55a92435bc1a1c0"


class BackendSettings(BaseModel):
    """Runtime settings with safe defaults and zero hardcoded production secrets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_name: str = "AEGIS-X Backend API"
    schema_version: str = "1.0.0"
    environment: str = "development"
    database_url: str = "sqlite:///:memory:"
    retention_days: int = Field(default=30, ge=1, le=365)
    rate_limit_max_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: float = Field(default=60.0, gt=0.0)
    max_audio_payload_bytes: int = Field(default=10 * 1024 * 1024, gt=0)
    ecapa_checkpoint_path: str | None = None
    ecapa_expected_sha256: str | None = None
    aasist_checkpoint_path: str | None = None
    aasist_expected_sha256: str | None = None
    whisper_model_dir: str | None = None
    auth_signing_secret: str = Field(min_length=16)
    require_tls_in_production: bool = True
    allow_dev_session_token: bool = False
    enable_live_threat_intel: bool = False
    enable_bounded_url_sandbox: bool = False
    urlhaus_auth_key: str | None = Field(default=None, repr=False)


def _resolve_model_settings() -> dict[str, str | None]:
    ecapa_env = os.environ.get("AEGIS_X_ECAPA_CHECKPOINT")
    ecapa_sha_env = os.environ.get("AEGIS_X_ECAPA_SHA256")
    default_ecapa = REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt"
    if ecapa_env is None and default_ecapa.is_file():
        ecapa_path: str | None = str(default_ecapa)
        ecapa_sha: str | None = ecapa_sha_env or VERIFIED_ECAPA_SHA256
    else:
        ecapa_path = ecapa_env or None
        ecapa_sha = ecapa_sha_env or None

    aasist_env = os.environ.get("AEGIS_X_AASIST_CHECKPOINT")
    aasist_sha_env = os.environ.get("AEGIS_X_AASIST_SHA256")
    default_aasist = REPO_ROOT / "models" / "aasist" / "AASIST.pth"
    if aasist_env is None and default_aasist.is_file():
        aasist_path: str | None = str(default_aasist)
        aasist_sha: str | None = aasist_sha_env or VERIFIED_AASIST_SHA256
    else:
        aasist_path = aasist_env or None
        aasist_sha = aasist_sha_env or None

    whisper_env = os.environ.get("AEGIS_X_WHISPER_DIR")
    default_whisper = REPO_ROOT / "models" / "whisper_tiny"
    if whisper_env is None and (default_whisper / "config.json").is_file():
        whisper_dir: str | None = str(default_whisper)
    else:
        whisper_dir = whisper_env or None

    return {
        "ecapa_checkpoint_path": ecapa_path,
        "ecapa_expected_sha256": ecapa_sha,
        "aasist_checkpoint_path": aasist_path,
        "aasist_expected_sha256": aasist_sha,
        "whisper_model_dir": whisper_dir,
    }


@lru_cache(maxsize=1)
def get_settings() -> BackendSettings:
    """Build settings from environment variables, resolving verified local models when present."""
    environment = os.environ.get("AEGIS_X_ENV", "development").strip().lower()
    env_secret = os.environ.get("AEGIS_X_AUTH_SECRET")
    if environment == "production":
        if not env_secret or len(env_secret) < 32:
            raise RuntimeError(
                "AEGIS_X_AUTH_SECRET (>=32 chars) must be explicitly set when AEGIS_X_ENV=production."
            )
        signing_secret = env_secret
    else:
        signing_secret = (
            env_secret if env_secret and len(env_secret) >= 16 else secrets.token_hex(32)
        )

    dev_tok_env = os.environ.get("AEGIS_X_ALLOW_DEV_SESSION_TOKEN")
    allow_dev_session_token = (
        False
        if environment == "production"
        else (dev_tok_env.lower() == "true" if dev_tok_env is not None else True)
    )
    model_cfg = _resolve_model_settings()
    return BackendSettings(
        environment=environment,
        database_url=os.environ.get("AEGIS_X_DATABASE_URL", "sqlite:///:memory:"),
        ecapa_checkpoint_path=model_cfg["ecapa_checkpoint_path"],
        ecapa_expected_sha256=model_cfg["ecapa_expected_sha256"],
        aasist_checkpoint_path=model_cfg["aasist_checkpoint_path"],
        aasist_expected_sha256=model_cfg["aasist_expected_sha256"],
        whisper_model_dir=model_cfg["whisper_model_dir"],
        auth_signing_secret=signing_secret,
        require_tls_in_production=os.environ.get("AEGIS_X_REQUIRE_TLS", "true").lower() != "false",
        allow_dev_session_token=allow_dev_session_token,
        enable_live_threat_intel=os.environ.get("AEGIS_X_LIVE_THREAT_INTEL", "false").lower() == "true",
        enable_bounded_url_sandbox=os.environ.get("AEGIS_X_URL_SANDBOX", "false").lower() == "true",
        urlhaus_auth_key=(os.environ.get("AEGIS_X_URLHAUS_AUTH_KEY") or "").strip() or None,
    )
