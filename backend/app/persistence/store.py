"""Minimal metadata persistence with strict retention and user deletion (AX-907).

Stores ONLY pseudonymized event metadata, user consent/settings flags, and
model versions. Raw audio, biometric embeddings, and OTPs are never stored.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

from sqlalchemy import Boolean, DateTime, Integer, String, create_engine, delete, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

from ai_engine.fusion.schemas import SecurityEvent


class _Base(DeclarativeBase):
    pass


class StoredUserPreferences(_Base):
    """Minimal user privacy & consent metadata (no raw biometrics or PII)."""

    __tablename__ = "user_preferences"

    subject_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    voice_consent_granted: Mapped[bool] = mapped_column(Boolean, default=False)
    cloud_analysis_consent: Mapped[bool] = mapped_column(Boolean, default=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=30)
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class StoredEventMetadata(_Base):
    """Pseudonymized SecurityEvent metadata table (no audio/embeddings/OTPs)."""

    __tablename__ = "security_event_metadata"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(128), index=True)
    correlation_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    event_type: Mapped[str] = mapped_column(String(64))
    source_module: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(64))
    model_version: Mapped[str] = mapped_column(String(128))
    event_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    payload_json: Mapped[str] = mapped_column(String)


class StoredAuditLog(_Base):
    """Security audit trail recording API actions with zero sensitive content."""

    __tablename__ = "audit_trail"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    subject_id: Mapped[str] = mapped_column(String(128), index=True)
    action: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(64))
    recorded_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    detail_json: Mapped[str] = mapped_column(String)


class MinimalMetadataStore:
    """SQLAlchemy store enforcing retention pruning and user-triggered deletion."""

    def __init__(self, database_url: str = "sqlite:///:memory:") -> None:
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        kwargs: dict[str, object] = {"connect_args": connect_args}
        if database_url == "sqlite:///:memory:":
            kwargs["poolclass"] = StaticPool
        self._engine = create_engine(database_url, **kwargs)  # type: ignore[arg-type]
        _Base.metadata.create_all(self._engine)
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False)

    def save_event_metadata(self, *, subject_id: str, event: SecurityEvent) -> None:
        canonical = json.dumps(event.to_canonical_dict(), sort_keys=True)
        with Session(self._engine) as session:
            existing = session.get(StoredEventMetadata, event.event_id)
            if existing is not None:
                return
            row = StoredEventMetadata(
                event_id=event.event_id,
                subject_id=subject_id,
                correlation_id=event.correlation_id,
                event_type=event.event_type.value,
                source_module=event.source_module,
                status=event.status.value,
                model_version=event.model_version,
                event_time_utc=event.event_time_utc.astimezone(timezone.utc),
                payload_json=canonical,
            )
            session.add(row)
            session.commit()

    def list_events(self, *, subject_id: str, limit: int = 50) -> list[SecurityEvent]:
        with Session(self._engine) as session:
            stmt = (
                select(StoredEventMetadata)
                .where(StoredEventMetadata.subject_id == subject_id)
                .order_by(StoredEventMetadata.event_time_utc.desc())
                .limit(limit)
            )
            rows = session.scalars(stmt).all()
            return [SecurityEvent.model_validate_json(r.payload_json) for r in rows]

    def set_preferences(
        self,
        *,
        subject_id: str,
        voice_consent_granted: bool,
        cloud_analysis_consent: bool,
        retention_days: int = 30,
    ) -> None:
        now = datetime.now(timezone.utc)
        with Session(self._engine) as session:
            row = session.get(StoredUserPreferences, subject_id)
            if row is None:
                row = StoredUserPreferences(
                    subject_id=subject_id,
                    voice_consent_granted=voice_consent_granted,
                    cloud_analysis_consent=cloud_analysis_consent,
                    retention_days=retention_days,
                    updated_at_utc=now,
                )
                session.add(row)
            else:
                row.voice_consent_granted = voice_consent_granted
                row.cloud_analysis_consent = cloud_analysis_consent
                row.retention_days = retention_days
                row.updated_at_utc = now
            session.commit()

    def record_audit(
        self,
        *,
        subject_id: str,
        action: str,
        outcome: str,
        detail: dict[str, object] | None = None,
    ) -> None:
        with Session(self._engine) as session:
            session.add(
                StoredAuditLog(
                    subject_id=subject_id,
                    action=action,
                    outcome=outcome,
                    recorded_at_utc=datetime.now(timezone.utc),
                    detail_json=json.dumps(detail or {}, sort_keys=True),
                )
            )
            session.commit()

    def count_audit_logs(self, *, subject_id: str) -> int:
        with Session(self._engine) as session:
            rows = session.scalars(
                select(StoredAuditLog).where(StoredAuditLog.subject_id == subject_id)
            ).all()
            return len(rows)

    def prune_expired_events(
        self, *, retention_days: int, now_utc: datetime | None = None
    ) -> int:
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        cutoff = now - timedelta(days=retention_days)
        with Session(self._engine) as session:
            result = session.execute(
                delete(StoredEventMetadata).where(
                    StoredEventMetadata.event_time_utc < cutoff
                )
            )
            session.commit()
            return int(result.rowcount or 0)

    def delete_user_data(self, *, subject_id: str) -> dict[str, int]:
        """Delete user preferences and event metadata upon user deletion request."""
        with Session(self._engine) as session:
            ev_res = session.execute(
                delete(StoredEventMetadata).where(
                    StoredEventMetadata.subject_id == subject_id
                )
            )
            pref_res = session.execute(
                delete(StoredUserPreferences).where(
                    StoredUserPreferences.subject_id == subject_id
                )
            )
            session.commit()
            return {
                "deleted_events": int(ev_res.rowcount or 0),
                "deleted_preferences": int(pref_res.rowcount or 0),
            }

    def close(self) -> None:
        """Dispose underlying SQLAlchemy connection pool."""
        self._engine.dispose()
