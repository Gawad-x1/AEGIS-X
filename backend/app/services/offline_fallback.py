"""Local-first / offline graceful degradation coordinator (AX-908)."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from ai_engine.audio.anti_spoofing import AasistSpoofDetector
from ai_engine.audio.liveness import (
    ChallengeLivenessService,
    VoiceDecision,
    VoiceDecisionFusion,
)
from ai_engine.audio.preprocessing import AudioQualityAnalyzer, CanonicalAudio
from ai_engine.audio.speaker_verification import EcapaSpeakerVerifier
from ai_engine.contracts import UrlInspectionResult
from ai_engine.fusion import BaselineFusionEngine, FusionDecision
from ai_engine.url import SmartURLInspector


@dataclass(frozen=True)
class OfflineUrlAssessment:
    """Offline static URL assessment noting remote redirect/feed limitations."""

    result: UrlInspectionResult
    offline_mode: bool
    limitation_note: str


class OfflineFirstCoordinator:
    """Executes voice, static URL, and cross-modal fusion completely offline."""

    def __init__(
        self,
        *,
        speaker_verifier: EcapaSpeakerVerifier,
        spoof_detector: AasistSpoofDetector,
        liveness_service: ChallengeLivenessService,
        fusion_engine: BaselineFusionEngine | None = None,
        url_inspector: SmartURLInspector | None = None,
    ) -> None:
        self._speaker = speaker_verifier
        self._spoof = spoof_detector
        self._liveness = liveness_service
        self._quality = AudioQualityAnalyzer()
        self._voice_fusion = VoiceDecisionFusion()
        self._fusion = fusion_engine or BaselineFusionEngine()
        self._url = url_inspector or SmartURLInspector()

    def evaluate_voice_locally(
        self,
        *,
        canonical_audio: CanonicalAudio,
        enrolled_template_id: str,
        challenge_id: str,
        correlation_id: str,
        financial_action: bool = False,
    ) -> tuple[VoiceDecision, FusionDecision]:
        """Run on-device voice verification, anti-spoofing, and local risk fusion without network."""
        arr: np.ndarray = canonical_audio.waveform.squeeze(0).detach().cpu().numpy()
        quality_report = self._quality.analyze(canonical_audio)
        spk_res = self._speaker.verify(arr, enrolled_template_id)
        spoof_res = self._spoof.predict(arr)
        live_res = self._liveness.evaluate(challenge_id=challenge_id, waveform_mono_16khz=arr)

        voice_dec = self._voice_fusion.decide(
            speaker_result=spk_res,
            spoof_result=spoof_res,
            liveness_result=live_res,
            quality_report=quality_report,
            financial_action=financial_action,
        )

        self._fusion.ingest(self._speaker.to_security_event(spk_res, correlation_id=correlation_id))
        self._fusion.ingest(self._spoof.to_security_event(spoof_res, correlation_id=correlation_id))
        self._fusion.ingest(self._liveness.to_security_event(live_res, correlation_id=correlation_id))
        risk_dec = self._fusion.evaluate(correlation_id=correlation_id)
        return voice_dec, risk_dec

    def inspect_url_offline(
        self,
        raw_url: str,
        *,
        correlation_id: str | None = None,
    ) -> OfflineUrlAssessment:
        """Perform local canonicalization, SSRF pre-checks, and lexical scoring offline."""
        res = self._url.inspect(raw_url, allow_sandbox_fetch=False)
        if correlation_id is not None:
            self._fusion.ingest(self._url.to_security_event(res, correlation_id=correlation_id))
        return OfflineUrlAssessment(
            result=res,
            offline_mode=True,
            limitation_note=(
                "Evaluated offline without remote DNS resolution, redirect expansion, "
                "or live threat-intelligence feeds."
            ),
        )
