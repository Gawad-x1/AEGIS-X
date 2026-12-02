"""AEGIS-X Audio Anti-Spoofing package (Phase 4: AX-401 to AX-410)."""

from ai_engine.audio.anti_spoofing.aasist import AASISTModel
from ai_engine.audio.anti_spoofing.aasist_upstream import UpstreamAASISTModel
from ai_engine.audio.anti_spoofing.detector import (
    AasistSpoofDetector,
    AntiSpoofProvenance,
    BaseAntiSpoofDetector,
    RawNet2SpoofDetector,
)
from ai_engine.audio.anti_spoofing.evaluation import (
    AntiSpoofEvalReport,
    AntiSpoofTrial,
    CrossDomainReport,
    compute_antispoof_metrics,
    evaluate_cross_domain,
)
from ai_engine.audio.anti_spoofing.preprocessing import (
    AntiSpoofFrameTensor,
    AntiSpoofPreprocessConfig,
    AntiSpoofPreprocessor,
    apply_training_augmentation,
)
from ai_engine.audio.anti_spoofing.rawnet2 import RawNet2Model
from ai_engine.audio.anti_spoofing.replay_adapter import (
    ExperimentalReplayAnalyzer,
    ReplayAnalysisResult,
)
from ai_engine.audio.anti_spoofing.sinc_conv import SincConv1d

__all__ = [
    "AASISTModel",
    "AasistSpoofDetector",
    "AntiSpoofEvalReport",
    "AntiSpoofFrameTensor",
    "AntiSpoofPreprocessConfig",
    "AntiSpoofPreprocessor",
    "AntiSpoofProvenance",
    "AntiSpoofTrial",
    "BaseAntiSpoofDetector",
    "CrossDomainReport",
    "ExperimentalReplayAnalyzer",
    "RawNet2Model",
    "RawNet2SpoofDetector",
    "ReplayAnalysisResult",
    "SincConv1d",
    "UpstreamAASISTModel",
    "apply_training_augmentation",
    "compute_antispoof_metrics",
    "evaluate_cross_domain",
]
