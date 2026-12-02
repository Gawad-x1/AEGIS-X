"""Typed event ingestion and validation (AX-101)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
import json
from typing import Any

from pydantic import ValidationError

from ai_engine.fusion.schemas import PROHIBITED_ATTRIBUTE_KEYS, SCHEMA_VERSION, SecurityEvent


class IngestionErrorCode(StrEnum):
    MALFORMED_PAYLOAD = "MALFORMED_PAYLOAD"
    SCHEMA_VERSION_UNSUPPORTED = "SCHEMA_VERSION_UNSUPPORTED"
    PRIVACY_POLICY_VIOLATION = "PRIVACY_POLICY_VIOLATION"
    VALIDATION_ERROR = "VALIDATION_ERROR"


class EventIngestionError(ValueError):
    """Typed ingestion failure raised for malformed, invalid, or unsafe events."""

    def __init__(
        self,
        error_code: IngestionErrorCode,
        message: str,
        *,
        details: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.details = details


class EventIngestor:
    """Accepts raw JSON, dicts, or SecurityEvent instances and enforces AX-004 contracts."""

    def ingest(
        self,
        payload: SecurityEvent | dict[str, Any] | str,
        *,
        default_ingest_time_utc: datetime | None = None,
    ) -> SecurityEvent:
        """Validate and parse an incoming event payload into a canonical SecurityEvent."""
        if isinstance(payload, SecurityEvent):
            return payload

        raw_dict: dict[str, Any]
        if isinstance(payload, str):
            try:
                decoded = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise EventIngestionError(
                    IngestionErrorCode.MALFORMED_PAYLOAD,
                    f"Malformed JSON payload: {exc.msg}",
                ) from exc
            if not isinstance(decoded, dict):
                raise EventIngestionError(
                    IngestionErrorCode.MALFORMED_PAYLOAD,
                    "JSON event payload must decode to an object.",
                )
            raw_dict = decoded
        elif isinstance(payload, dict):
            raw_dict = dict(payload)
        else:
            raise EventIngestionError(
                IngestionErrorCode.MALFORMED_PAYLOAD,
                f"Unsupported payload type: {type(payload).__name__}",
            )

        schema_ver = raw_dict.get("schema_version")
        if schema_ver is not None and schema_ver != SCHEMA_VERSION:
            raise EventIngestionError(
                IngestionErrorCode.SCHEMA_VERSION_UNSUPPORTED,
                f"Unsupported schema_version '{schema_ver}'; expected '{SCHEMA_VERSION}'.",
            )

        if "ingest_time_utc" not in raw_dict or raw_dict["ingest_time_utc"] is None:
            fallback_ingest = default_ingest_time_utc or datetime.now(timezone.utc)
            raw_dict["ingest_time_utc"] = fallback_ingest

        attrs = raw_dict.get("attributes")
        if isinstance(attrs, dict):
            for raw_key in attrs:
                if str(raw_key).strip().lower() in PROHIBITED_ATTRIBUTE_KEYS:
                    raise EventIngestionError(
                        IngestionErrorCode.PRIVACY_POLICY_VIOLATION,
                        f"Prohibited sensitive attribute key '{raw_key}' rejected.",
                    )

        try:
            return SecurityEvent.model_validate(raw_dict)
        except ValidationError as exc:
            error_messages = tuple(err["msg"] for err in exc.errors())
            joined = "; ".join(error_messages)
            if "Privacy violation" in joined:
                raise EventIngestionError(
                    IngestionErrorCode.PRIVACY_POLICY_VIOLATION,
                    joined,
                    details=error_messages,
                ) from exc
            raise EventIngestionError(
                IngestionErrorCode.VALIDATION_ERROR,
                f"Event validation failed: {joined}",
                details=error_messages,
            ) from exc
