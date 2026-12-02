"""AEGIS-X Speaker Identity Verification package (Phase 3: AX-301 to AX-310)."""

from ai_engine.audio.speaker_verification.calibration import (
    SpeakerCalibrationProfile,
    SpeakerThresholdCalibrator,
)
from ai_engine.audio.speaker_verification.ecapa_tdnn import (
    ECAPATDNN,
    EcapaTdnnEmbedder,
    EmbeddingExtractionOutput,
)
from ai_engine.audio.speaker_verification.enrollment import (
    EnrollmentOutcome,
    EnrollmentPolicy,
    EnrollmentSampleInput,
    EnrollmentStatus,
    SampleRejection,
    VoiceEnrollmentWorkflow,
)
from ai_engine.audio.speaker_verification.evaluation import (
    SpeakerEvalReport,
    SpeakerLeakageError,
    SpeakerTrial,
    assert_speaker_disjoint,
    compute_speaker_metrics,
)
from ai_engine.audio.speaker_verification.provenance import (
    CheckpointVerificationResult,
    ModelProvenanceRecord,
    compute_file_sha256,
    verify_checkpoint_integrity,
)
from ai_engine.audio.speaker_verification.scoring import SpeakerScorer, cosine_similarity
from ai_engine.audio.speaker_verification.speechbrain_ecapa import (
    SpeechBrainECAPATDNN,
    extract_speechbrain_fbank,
)
from ai_engine.audio.speaker_verification.storage import (
    EncryptedTemplateStore,
    InMemoryKeyProvider,
    KeyProvider,
    VoiceProfileManager,
    VoiceProfileMetadata,
)
from ai_engine.audio.speaker_verification.template import (
    TEMPLATE_SCHEMA_VERSION,
    VoiceTemplate,
    build_voice_template,
    generate_pseudonymous_template_id,
)
from ai_engine.audio.speaker_verification.verifier import EcapaSpeakerVerifier

__all__ = [
    "CheckpointVerificationResult",
    "ECAPATDNN",
    "EcapaSpeakerVerifier",
    "EcapaTdnnEmbedder",
    "EmbeddingExtractionOutput",
    "EncryptedTemplateStore",
    "EnrollmentOutcome",
    "EnrollmentPolicy",
    "EnrollmentSampleInput",
    "EnrollmentStatus",
    "InMemoryKeyProvider",
    "KeyProvider",
    "ModelProvenanceRecord",
    "SampleRejection",
    "SpeakerCalibrationProfile",
    "SpeakerEvalReport",
    "SpeakerLeakageError",
    "SpeakerScorer",
    "SpeakerThresholdCalibrator",
    "SpeakerTrial",
    "SpeechBrainECAPATDNN",
    "TEMPLATE_SCHEMA_VERSION",
    "VoiceEnrollmentWorkflow",
    "VoiceProfileManager",
    "VoiceProfileMetadata",
    "VoiceTemplate",
    "assert_speaker_disjoint",
    "build_voice_template",
    "compute_file_sha256",
    "compute_speaker_metrics",
    "cosine_similarity",
    "extract_speechbrain_fbank",
    "generate_pseudonymous_template_id",
    "verify_checkpoint_integrity",
]
