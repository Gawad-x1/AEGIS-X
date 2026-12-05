"""Service dependency container wiring AI modules, fusion, and persistence (AX-906)."""

from __future__ import annotations

from pathlib import Path
import tempfile

from ai_engine.audio.anti_spoofing import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.liveness import (
    ChallengeLivenessService,
    UnavailableAsrEngine,
    VoiceDecisionFusion,
    WhisperTransformersAsrEngine,
)
from ai_engine.audio.preprocessing import AudioDecoderAdapter, AudioQualityAnalyzer, CanonicalAudioPreprocessor
from ai_engine.audio.speaker_verification import (
    EcapaSpeakerVerifier,
    EcapaTdnnEmbedder,
    EncryptedTemplateStore,
    InMemoryKeyProvider,
    ModelProvenanceRecord,
    VoiceProfileManager,
)
from ai_engine.fusion import (
    AegisEventBus,
    AlertManager,
    BaselineFusionEngine,
    EngineIngestResult,
)
from ai_engine.url import (
    BoundedHttpSandbox,
    CompositeThreatIntel,
    OpenPhishFeedAdapter,
    SmartURLInspector,
    StubUnavailableSandbox,
    UrlHausFeedAdapter,
    UrlInspectionCache,
)
from backend.app.core.config import BackendSettings
from backend.app.persistence.store import MinimalMetadataStore
from backend.app.security.auth import TokenManager
from backend.app.security.rate_limit import SlidingWindowRateLimiter


class ServiceContainer:
    """Holds backend service instances with clean lifecycle and zero fake defaults."""

    def __init__(
        self,
        settings: BackendSettings,
        *,
        url_inspector: SmartURLInspector | None = None,
        ecapa_embedder: EcapaTdnnEmbedder | None = None,
        aasist_detector: AasistSpoofDetector | None = None,
        liveness_service: ChallengeLivenessService | None = None,
        template_vault_dir: str | Path | None = None,
    ) -> None:
        self.settings = settings
        self.token_manager = TokenManager(signing_secret=settings.auth_signing_secret)
        self.rate_limiter = SlidingWindowRateLimiter(
            max_requests=settings.rate_limit_max_requests,
            window_seconds=settings.rate_limit_window_seconds,
        )
        self.store = MinimalMetadataStore(settings.database_url)
        self.fusion_engine = BaselineFusionEngine()
        self.alert_manager = AlertManager()
        self.event_bus = AegisEventBus(
            ingestor=self.fusion_engine._ingestor,
            normalizer=self.fusion_engine._normalizer,
        )
        self.event_bus.subscribe(
            "alert_manager",
            lambda normalized: self.alert_manager.process_event(normalized.event),
        )

        self.audio_decoder = AudioDecoderAdapter()
        self.audio_preprocessor = CanonicalAudioPreprocessor()
        self.audio_quality = AudioQualityAnalyzer()

        vault_path = Path(template_vault_dir) if template_vault_dir else Path(tempfile.mkdtemp(prefix="aegis_vault_"))
        self.key_provider = InMemoryKeyProvider()
        self.template_store = EncryptedTemplateStore(vault_path, self.key_provider)
        self.profile_manager = VoiceProfileManager(self.template_store)

        if ecapa_embedder is not None:
            self.ecapa_embedder = ecapa_embedder
        else:
            ecapa_prov = ModelProvenanceRecord(
                model_id="speechbrain-spkrec-ecapa-voxceleb",
                model_version="speechbrain/spkrec-ecapa-voxceleb"
                if settings.ecapa_checkpoint_path
                else "unavailable",
                architecture="SpeechBrain ECAPA-TDNN (C=1024, D=192)"
                if settings.ecapa_checkpoint_path
                and Path(settings.ecapa_checkpoint_path).name == "embedding_model.ckpt"
                else "ECAPA-TDNN (C=512, D=192)",
                expected_sha256=settings.ecapa_expected_sha256,
                is_production_pretrained=bool(settings.ecapa_checkpoint_path),
            )
            self.ecapa_embedder = EcapaTdnnEmbedder(
                checkpoint_path=settings.ecapa_checkpoint_path,
                provenance=ecapa_prov,
            )

        self.speaker_verifier = EcapaSpeakerVerifier(
            embedder=self.ecapa_embedder,
            template_store=self.template_store,
        )

        if aasist_detector is not None:
            self.aasist_detector = aasist_detector
        else:
            is_upstream_aasist = bool(
                settings.aasist_checkpoint_path
                and Path(settings.aasist_checkpoint_path).name == "AASIST.pth"
            )
            aasist_prov = AntiSpoofProvenance(
                model_id="clovaai-aasist-asvspoof2019"
                if is_upstream_aasist
                else "aegis-aasist-v1",
                model_version="clovaai/aasist"
                if settings.aasist_checkpoint_path
                else "unavailable",
                architecture="aasist_upstream" if is_upstream_aasist else "aasist",
                expected_sha256=settings.aasist_expected_sha256,
            )
            self.aasist_detector = AasistSpoofDetector(
                checkpoint_path=settings.aasist_checkpoint_path,
                provenance=aasist_prov,
            )

        if liveness_service is not None:
            self.liveness_service = liveness_service
        elif settings.whisper_model_dir:
            asr_engine = WhisperTransformersAsrEngine(
                model_dir=settings.whisper_model_dir,
                model_version="openai/whisper-tiny",
            )
            self.liveness_service = ChallengeLivenessService(asr_engine=asr_engine)
        else:
            self.liveness_service = ChallengeLivenessService()

        self.voice_decision_fusion = VoiceDecisionFusion()
        if url_inspector is not None:
            self.url_inspector = url_inspector
        else:
            intel_adapters = (
                [
                    UrlHausFeedAdapter(auth_key=settings.urlhaus_auth_key),
                    OpenPhishFeedAdapter(),
                ]
                if settings.enable_live_threat_intel
                else []
            )
            sandbox = (
                BoundedHttpSandbox()
                if settings.enable_bounded_url_sandbox
                else StubUnavailableSandbox()
            )
            self.url_inspector = SmartURLInspector(
                threat_intel=CompositeThreatIntel(intel_adapters),
                sandbox=sandbox,
                cache=UrlInspectionCache(),
            )

    def ingest_via_event_bus(self, payload: object) -> EngineIngestResult:
        """Validate, fuse, and dispatch accepted events through the backend EventBus."""
        res = self.fusion_engine.ingest(payload)  # type: ignore[arg-type]
        if res.accepted:
            self.event_bus.publish(res.normalized.event)
        return res

    def model_availability_map(self) -> dict[str, str]:
        asr = self.liveness_service._asr
        asr_available = not isinstance(asr, UnavailableAsrEngine) and getattr(
            asr, "is_available", True
        )
        return {
            "ecapa_tdnn": "AVAILABLE" if self.ecapa_embedder.is_available else "MODEL_UNAVAILABLE",
            "aasist": "AVAILABLE" if self.aasist_detector.is_available else "MODEL_UNAVAILABLE",
            "asr": "AVAILABLE" if asr_available else "MODEL_UNAVAILABLE",
        }
