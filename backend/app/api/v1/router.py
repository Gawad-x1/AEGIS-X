"""Versioned FastAPI v1 routes for AEGIS-X (AX-901 to AX-907)."""

from __future__ import annotations

import base64
import binascii
from datetime import datetime, timezone
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ai_engine.audio.preprocessing import AudioContractError, AudioFormat
from ai_engine.audio.speaker_verification import (
    EnrollmentPolicy,
    EnrollmentSampleInput,
    EnrollmentStatus,
    VoiceEnrollmentWorkflow,
)
from ai_engine.contracts import UrlDecisionState
from ai_engine.fusion import (
    EventIngestionError,
    FusionDecision,
    SecurityEvent,
)
from ai_engine.url import LocalUrlEvidence, evaluate_link_open_policy
from backend.app.security.auth import AuthenticatedPrincipal, require_scope
from backend.app.security.redaction import redact_sensitive_dict
from backend.app.services.container import ServiceContainer

router = APIRouter()


class HealthResponse(BaseModel):
    status: str
    schema_version: str
    models: dict[str, str]


class IngestionAck(BaseModel):
    accepted: bool
    event_id: str
    duplicate_status: str
    is_late: bool


class FusionEvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    correlation_id: str = Field(min_length=1, max_length=128)
    reference_time_utc: datetime | None = None


class FusionEvaluateResponse(BaseModel):
    decision: FusionDecision
    alert_state: str
    should_notify_user: bool
    alert_reason: str


class DevSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject_id: str = Field(min_length=1, max_length=128)
    device_id: str = Field(min_length=1, max_length=128)


class DevSessionResponse(BaseModel):
    access_token: str
    token_type: str
    expires_in_minutes: int


class VoiceChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1, max_length=128)
    language: Literal["en", "ar"] = "en"


class VoiceChallengeResponse(BaseModel):
    challenge_id: str
    phrase: str
    language: str
    expires_at_utc: datetime


class VoiceEnrollSampleItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    audio_base64: str = Field(min_length=1)
    audio_format: AudioFormat = AudioFormat.WAV
    sample_rate_hz: int | None = None
    channel_count: int | None = None
    session_id: str = Field(default="sess-default", min_length=1, max_length=128)
    phrase_id: str = Field(default="phrase-default", min_length=1, max_length=128)


class VoiceEnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consent_granted: bool
    template_id: str | None = Field(default=None, min_length=1, max_length=128)
    samples: list[VoiceEnrollSampleItem] = Field(min_length=1, max_length=6)


class VoiceEnrollResponse(BaseModel):
    status: str
    enrolled_template_id: str | None
    utterance_count: int
    model_version: str
    encrypted_at_rest: bool
    rejected_reasons: list[str]
    explanation: str


class VoiceVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consent_granted: bool
    audio_base64: str = Field(min_length=1)
    audio_format: AudioFormat = AudioFormat.WAV
    sample_rate_hz: int | None = None
    channel_count: int | None = None
    enrolled_template_id: str = Field(min_length=1, max_length=128)
    challenge_id: str | None = None
    correlation_id: str | None = None
    financial_action: bool = False


class VoiceVerifyResponse(BaseModel):
    speaker_status: str
    speaker_similarity: float | None
    spoof_status: str
    spoof_score: float | None
    liveness_status: str
    liveness_confidence: float | None = None
    quality_status: str
    combined_decision: str
    step_up_required: bool
    recommended_next_step: str = ""
    model_versions: dict[str, str]
    explanation: str


class UrlInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    allow_sandbox_fetch: bool = False
    correlation_id: str | None = None
    local_decision: Literal["SAFE", "SUSPICIOUS", "MALICIOUS", "UNKNOWN"] | None = None
    local_risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    local_indicators: list[str] = Field(default_factory=list, max_length=32)


class UrlInspectResponse(BaseModel):
    canonical_url: str
    status: str
    decision: Literal["SAFE", "SUSPICIOUS", "MALICIOUS", "UNKNOWN"]
    risk_score: float | None
    confidence: float | None = None
    reason_code: str
    online_status: Literal["not_checked", "inconclusive", "unavailable", "checked"]
    inspection_source: str
    inspected_at_utc: datetime
    indicators: list[str]
    redirect_chain: list[str]
    provider_statuses: list[dict[str, Any]] = Field(default_factory=list)
    redirect_loop_detected: bool = False
    cache_hit: bool = False
    explanation: str
    auto_open_permitted: bool
    recommended_ui_action: str

    @model_validator(mode="after")
    def _enforce_unknown_not_safe_invariant(self) -> "UrlInspectResponse":
        has_provider_failure = any(
            str(p.get("status", "")).strip().lower() == "unavailable"
            or str(p.get("verdict", "")).strip().upper() == "LOOKUP_FAILED"
            for p in self.provider_statuses
        )
        if self.status in {"MALICIOUS", "BLOCKED"}:
            self.decision = "MALICIOUS"
            self.auto_open_permitted = False
            self.recommended_ui_action = "BLOCKED_DO_NOT_OPEN"
            return self
        if self.status == "SUSPICIOUS":
            if self.decision != "MALICIOUS":
                self.decision = "SUSPICIOUS"
            self.auto_open_permitted = False
            self.recommended_ui_action = "CONFIRM"
            return self
        if self.decision == "SAFE":
            contradictory = (
                self.online_status in {"unavailable", "inconclusive"}
                or has_provider_failure
                or self.status != "BENIGN"
            )
            if contradictory:
                self.decision = "UNKNOWN"
                self.status = "UNKNOWN"
                self.confidence = None
                self.reason_code = "URL_INSUFFICIENT_EVIDENCE_UNKNOWN"
                self.auto_open_permitted = False
                self.recommended_ui_action = "CONFIRM"
        elif self.decision == "UNKNOWN" and self.status in {"BENIGN", "SAFE"}:
            self.status = "UNKNOWN"
            self.auto_open_permitted = False
            self.recommended_ui_action = "CONFIRM"
        return self


class ProfileDeleteResponse(BaseModel):
    deleted: bool
    deleted_at_utc: datetime
    deleted_events: int
    deleted_preferences: int


def _get_container(request: Request) -> ServiceContainer:
    return request.app.state.container


def _enforce_rate_limit(container: ServiceContainer, principal: AuthenticatedPrincipal) -> None:
    rate_key = f"{principal.subject_id}:{principal.device_id}"
    if not container.rate_limiter.allow(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded; retry shortly.",
        )


@router.get("/health", response_model=HealthResponse, tags=["system"])
async def get_health(request: Request) -> HealthResponse:
    container = _get_container(request)
    models = container.model_availability_map()
    overall = (
        "ok"
        if all(state == "AVAILABLE" for state in models.values())
        else "degraded"
    )
    return HealthResponse(
        status=overall,
        schema_version=container.settings.schema_version,
        models=models,
    )


@router.post(
    "/v1/events",
    response_model=IngestionAck,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["events"],
)
async def ingest_event(
    payload: dict[str, Any],
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_scope("events:write")),
) -> IngestionAck:
    container = _get_container(request)
    _enforce_rate_limit(container, principal)

    try:
        res = container.ingest_via_event_bus(payload)
    except EventIngestionError as exc:
        container.store.record_audit(
            subject_id=principal.subject_id,
            action="ingest_event",
            outcome=exc.error_code.value,
            detail=redact_sensitive_dict({"error": exc.message}),
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error_code": exc.error_code.value, "message": exc.message},
        ) from exc

    ev: SecurityEvent = res.normalized.event
    if res.accepted:
        container.store.save_event_metadata(subject_id=principal.subject_id, event=ev)

    container.store.record_audit(
        subject_id=principal.subject_id,
        action="ingest_event",
        outcome=res.window_result.status.value,
        detail={"event_id": ev.event_id, "event_type": ev.event_type.value},
    )
    return IngestionAck(
        accepted=res.accepted,
        event_id=ev.event_id,
        duplicate_status=res.window_result.duplicate_status.value,
        is_late=res.window_result.is_late,
    )


@router.post("/v1/fusion/evaluate", response_model=FusionEvaluateResponse, tags=["fusion"])
async def evaluate_fusion(
    body: FusionEvaluateRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_scope("fusion:read")),
) -> FusionEvaluateResponse:
    container = _get_container(request)
    _enforce_rate_limit(container, principal)

    decision = container.fusion_engine.evaluate(
        correlation_id=body.correlation_id,
        reference_time_utc=body.reference_time_utc,
    )
    transition = container.alert_manager.process_decision(decision)
    container.store.record_audit(
        subject_id=principal.subject_id,
        action="evaluate_fusion",
        outcome=decision.risk_level.value,
        detail={"decision_id": decision.decision_id, "alert_state": transition.record.state.value},
    )
    return FusionEvaluateResponse(
        decision=decision,
        alert_state=transition.record.state.value,
        should_notify_user=transition.should_notify_user,
        alert_reason=transition.reason,
    )


@router.post("/v1/auth/session", response_model=DevSessionResponse, tags=["auth"])
async def issue_dev_session(
    body: DevSessionRequest,
    request: Request,
) -> DevSessionResponse:
    """Development-only session JWT issuer; disabled strictly in production."""
    container = _get_container(request)
    if (
        container.settings.environment == "production"
        or not container.settings.allow_dev_session_token
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "DEV_AUTH_DISABLED",
                "message": "Development session token endpoint is disabled in production.",
            },
        )
    token = container.token_manager.issue_token(
        subject_id=body.subject_id,
        device_id=body.device_id,
        ttl_minutes=30,
    )
    container.store.record_audit(
        subject_id=body.subject_id,
        action="issue_dev_session",
        outcome="ISSUED",
        detail={"device_id": body.device_id},
    )
    return DevSessionResponse(
        access_token=token,
        token_type="bearer",
        expires_in_minutes=30,
    )


@router.post("/v1/voice/challenge", response_model=VoiceChallengeResponse, tags=["voice"])
async def create_voice_challenge(
    body: VoiceChallengeRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_scope("voice:verify")),
) -> VoiceChallengeResponse:
    container = _get_container(request)
    _enforce_rate_limit(container, principal)
    record = container.liveness_service.challenges.issue(
        body.session_id,
        language=body.language,
    )
    container.store.record_audit(
        subject_id=principal.subject_id,
        action="create_voice_challenge",
        outcome="ISSUED",
        detail={"language": body.language},
    )
    return VoiceChallengeResponse(
        challenge_id=record.challenge_id,
        phrase=record.phrase,
        language=record.language,
        expires_at_utc=record.expires_at_utc,
    )


@router.post("/v1/voice/enroll", response_model=VoiceEnrollResponse, tags=["voice"])
async def enroll_voice(
    body: VoiceEnrollRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_scope("voice:verify")),
) -> VoiceEnrollResponse:
    container = _get_container(request)
    _enforce_rate_limit(container, principal)

    if not body.consent_granted:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "CONSENT_REQUIRED",
                "message": "Explicit user consent is required for voice enrollment.",
            },
        )

    samples: list[EnrollmentSampleInput] = []
    for idx, item in enumerate(body.samples):
        try:
            raw_bytes = base64.b64decode(item.audio_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={"error_code": "UNSUPPORTED_MEDIA", "message": "Invalid base64 audio payload."},
            ) from exc
        if len(raw_bytes) > container.settings.max_audio_payload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail={"error_code": "PAYLOAD_TOO_LARGE", "message": "Audio payload exceeds size limit."},
            )
        samples.append(
            EnrollmentSampleInput(
                sample_id=f"enroll-{idx}-{uuid.uuid4().hex[:8]}",
                audio_bytes=raw_bytes,
                session_id=item.session_id,
                phrase_id=item.phrase_id,
                audio_format=item.audio_format,
                pcm_sample_rate_hz=item.sample_rate_hz,
                pcm_channels=item.channel_count,
            )
        )

    target_template_id = body.template_id or f"vp-{principal.subject_id}-{uuid.uuid4().hex[:8]}"
    workflow = VoiceEnrollmentWorkflow(
        embedder=container.ecapa_embedder,
        decoder=container.audio_decoder,
        preprocessor=container.audio_preprocessor,
        quality_analyzer=container.audio_quality,
        policy=EnrollmentPolicy(
            min_utterances=1,
            min_sessions=1,
            min_distinct_phrases=1,
            require_explicit_consent=True,
        ),
    )
    outcome = workflow.enroll(
        template_id=target_template_id,
        consent_granted=body.consent_granted,
        consent_granted_at_utc=datetime.now(timezone.utc),
        samples=samples,
    )
    # Never retain raw uploaded audio bytes after embedding extraction
    samples.clear()

    if outcome.status == EnrollmentStatus.ENROLLED and outcome.template is not None:
        meta = container.profile_manager.save_or_replace(outcome.template)
        container.store.set_preferences(
            subject_id=principal.subject_id,
            voice_consent_granted=True,
            cloud_analysis_consent=True,
            retention_days=container.settings.retention_days,
        )
        container.store.record_audit(
            subject_id=principal.subject_id,
            action="enroll_voice",
            outcome="ENROLLED",
            detail={"utterance_count": meta.utterance_count},
        )
        return VoiceEnrollResponse(
            status=outcome.status.value,
            enrolled_template_id=meta.template_id,
            utterance_count=meta.utterance_count,
            model_version=meta.model_version,
            encrypted_at_rest=meta.encrypted_at_rest,
            rejected_reasons=[f"{r.sample_id}:{r.reason}" for r in outcome.rejected_samples],
            explanation=outcome.explanation,
        )

    container.store.record_audit(
        subject_id=principal.subject_id,
        action="enroll_voice",
        outcome=outcome.status.value,
        detail={"rejected_count": len(outcome.rejected_samples)},
    )
    return VoiceEnrollResponse(
        status=outcome.status.value,
        enrolled_template_id=None,
        utterance_count=0,
        model_version=container.ecapa_embedder.provenance.model_version,
        encrypted_at_rest=False,
        rejected_reasons=[f"{r.sample_id}:{r.reason}" for r in outcome.rejected_samples],
        explanation=outcome.explanation,
    )


@router.post("/v1/voice/verify", response_model=VoiceVerifyResponse, tags=["voice"])
async def verify_voice(
    body: VoiceVerifyRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_scope("voice:verify")),
) -> VoiceVerifyResponse:
    container = _get_container(request)
    _enforce_rate_limit(container, principal)

    if not body.consent_granted:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "CONSENT_REQUIRED",
                "message": "Explicit user consent is required for remote voice analysis.",
            },
        )

    try:
        audio_bytes = base64.b64decode(body.audio_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"error_code": "UNSUPPORTED_MEDIA", "message": "Invalid base64 audio payload."},
        ) from exc

    if len(audio_bytes) > container.settings.max_audio_payload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail={"error_code": "PAYLOAD_TOO_LARGE", "message": "Audio payload exceeds size limit."},
        )

    try:
        decoded = container.audio_decoder.decode_bytes(
            audio_bytes,
            audio_format=body.audio_format,
            pcm_sample_rate_hz=body.sample_rate_hz,
            pcm_channels=body.channel_count,
            enforce_duration_bounds=False,
        )
        canonical = container.audio_preprocessor.preprocess(decoded)
    except AudioContractError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"error_code": exc.error_code.value, "message": exc.message},
        ) from exc
    finally:
        # Never retain raw audio bytes or decoded buffers beyond inference scope
        del audio_bytes

    quality_report = container.audio_quality.analyze(canonical)
    waveform_arr = canonical.waveform.squeeze(0).detach().cpu().numpy()

    spk_res = container.speaker_verifier.verify(waveform_arr, body.enrolled_template_id)
    spoof_res = container.aasist_detector.predict(waveform_arr)
    if body.challenge_id:
        live_res = container.liveness_service.evaluate(
            challenge_id=body.challenge_id,
            waveform_mono_16khz=waveform_arr,
        )
    else:
        from ai_engine.audio.liveness import LIVENESS_LIMITATIONS_NOTE
        from ai_engine.contracts import LivenessChallengeResult
        from ai_engine.fusion.schemas import EventStatus

        live_res = LivenessChallengeResult(
            challenge_id="none",
            status=EventStatus.UNAVAILABLE,
            confidence=None,
            expires_at_utc=datetime.now(timezone.utc),
            limitations_note=LIVENESS_LIMITATIONS_NOTE,
            explanation="No challenge_id supplied; liveness unverified.",
        )

    voice_decision = container.voice_decision_fusion.decide(
        speaker_result=spk_res,
        spoof_result=spoof_res,
        liveness_result=live_res,
        quality_report=quality_report,
        financial_action=body.financial_action,
    )

    if body.correlation_id:
        for sec_ev in (
            container.speaker_verifier.to_security_event(spk_res, correlation_id=body.correlation_id),
            container.aasist_detector.to_security_event(spoof_res, correlation_id=body.correlation_id),
            container.liveness_service.to_security_event(live_res, correlation_id=body.correlation_id),
        ):
            container.ingest_via_event_bus(sec_ev)
            container.store.save_event_metadata(subject_id=principal.subject_id, event=sec_ev)

    container.store.record_audit(
        subject_id=principal.subject_id,
        action="verify_voice",
        outcome=voice_decision.combined_decision.value,
        detail={"step_up_required": voice_decision.step_up_required},
    )

    return VoiceVerifyResponse(
        speaker_status=spk_res.status.value,
        speaker_similarity=spk_res.similarity_score,
        spoof_status=spoof_res.status.value,
        spoof_score=spoof_res.spoof_score,
        liveness_status=live_res.status.value,
        liveness_confidence=live_res.confidence,
        quality_status=quality_report.quality_status.value,
        combined_decision=voice_decision.combined_decision.value,
        step_up_required=voice_decision.step_up_required,
        recommended_next_step=voice_decision.recommended_next_step,
        model_versions={
            "ecapa_tdnn": spk_res.model_version,
            "aasist": spoof_res.model_version,
        },
        explanation=" ".join(voice_decision.evidence_notes),
    )


@router.post("/v1/url/inspect", response_model=UrlInspectResponse, tags=["url"])
async def inspect_url(
    body: UrlInspectRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_scope("url:inspect")),
) -> UrlInspectResponse:
    container = _get_container(request)
    _enforce_rate_limit(container, principal)

    local_ev: LocalUrlEvidence | None = None
    if body.local_decision is not None:
        raw_client_decision = UrlDecisionState(body.local_decision)
        # Never treat client-supplied SAFE claims as authoritative security proof.
        sanitized_client_decision = (
            UrlDecisionState.UNKNOWN
            if raw_client_decision == UrlDecisionState.SAFE
            else raw_client_decision
        )
        local_ev = LocalUrlEvidence(
            decision=sanitized_client_decision,
            risk_score=body.local_risk_score,
            confidence=None,
            indicators=tuple(body.local_indicators),
            allowlist_verified=False,
        )

    result = container.url_inspector.inspect(
        body.url,
        allow_sandbox_fetch=body.allow_sandbox_fetch,
        local_evidence=local_ev,
    )
    gate = evaluate_link_open_policy(result)

    if body.correlation_id:
        ev = container.url_inspector.to_security_event(result, correlation_id=body.correlation_id)
        container.ingest_via_event_bus(ev)
        container.store.save_event_metadata(subject_id=principal.subject_id, event=ev)

    container.store.record_audit(
        subject_id=principal.subject_id,
        action="inspect_url",
        outcome=result.decision.value,
        detail={
            "indicator_count": len(result.indicators),
            "online_status": result.online_status.value,
            "cache_hit": result.cache_hit,
        },
    )
    return UrlInspectResponse(
        canonical_url=result.canonical_url,
        status=result.status.value,
        decision=result.decision.value,
        risk_score=result.risk_score,
        confidence=result.confidence,
        reason_code=result.reason_code,
        online_status=result.online_status.value,
        inspection_source=result.inspection_source,
        inspected_at_utc=result.timestamp_utc,
        indicators=list(result.indicators),
        redirect_chain=list(result.redirect_chain),
        provider_statuses=list(result.provider_statuses),
        redirect_loop_detected=result.redirect_loop_detected,
        cache_hit=result.cache_hit,
        explanation=result.explanation,
        auto_open_permitted=gate.auto_open_permitted,
        recommended_ui_action=gate.user_action.value,
    )


@router.delete("/v1/profile", response_model=ProfileDeleteResponse, tags=["profile"])
async def delete_profile(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_scope("profile:manage")),
) -> ProfileDeleteResponse:
    container = _get_container(request)
    _enforce_rate_limit(container, principal)

    container.profile_manager.delete_profile(principal.subject_id)
    deleted_counts = container.store.delete_user_data(subject_id=principal.subject_id)
    container.store.record_audit(
        subject_id=principal.subject_id,
        action="delete_profile",
        outcome="DELETED",
        detail=deleted_counts,
    )
    return ProfileDeleteResponse(
        deleted=True,
        deleted_at_utc=datetime.now(timezone.utc),
        deleted_events=deleted_counts["deleted_events"],
        deleted_preferences=deleted_counts["deleted_preferences"],
    )
