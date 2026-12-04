import '../models/fusion_decision.dart';
import '../models/security_event.dart';

/// Typed internal repository interfaces for AEGIS-X Flutter layers (AX-005).
///
/// Concrete implementations are wired in Phase 7-9 without putting business
/// logic or fake scores into widgets.

class VoiceProfileSummary {
  const VoiceProfileSummary({
    required this.profileId,
    required this.enrolledAtUtc,
    required this.sampleCount,
    required this.modelVersion,
    required this.encryptedAtRest,
  });

  final String profileId;
  final DateTime enrolledAtUtc;
  final int sampleCount;
  final String modelVersion;
  final bool encryptedAtRest;
}

class AudioQualitySummary {
  const AudioQualitySummary({
    required this.qualityStatus,
    required this.durationSeconds,
    required this.sampleRateHz,
    required this.channelCount,
    this.snrDb,
    this.clippingRatio = 0.0,
    this.silenceRatio = 0.0,
    this.reasons = const <String>[],
  });

  final QualityStatus qualityStatus;
  final double durationSeconds;
  final int sampleRateHz;
  final int channelCount;
  final double? snrDb;
  final double clippingRatio;
  final double silenceRatio;
  final List<String> reasons;
}

class ScamLanguageSummary {
  const ScamLanguageSummary({
    required this.severity,
    required this.status,
    required this.riskScore,
    required this.categories,
    required this.summary,
    required this.disclaimer,
  });

  final String severity;
  final EventStatus status;
  final double riskScore;
  final List<String> categories;
  final String summary;
  final String disclaimer;
}

class VoiceAnalysisReport {
  const VoiceAnalysisReport({
    required this.speakerStatus,
    required this.speakerSimilarity,
    required this.spoofStatus,
    required this.spoofScore,
    required this.livenessStatus,
    required this.qualityStatus,
    required this.stepUpRequired,
    required this.modelVersions,
    required this.explanation,
    this.reasonCode = 'VOICE_BACKEND_VERIFIED',
    this.reasonParams = const <String, Object?>{},
    this.speakerState,
    this.qualityDetails,
    this.scamIndicators,
    this.impersonationAssessment,
  });

  final EventStatus speakerStatus;
  final double? speakerSimilarity;
  final EventStatus spoofStatus;
  final double? spoofScore;
  final EventStatus livenessStatus;
  final QualityStatus qualityStatus;
  final bool stepUpRequired;
  final Map<String, String> modelVersions;
  final String explanation;
  final String reasonCode;
  final Map<String, Object?> reasonParams;
  final String? speakerState;
  final AudioQualitySummary? qualityDetails;
  final ScamLanguageSummary? scamIndicators;
  final String? impersonationAssessment;
}

enum UrlDecisionState {
  safe('SAFE'),
  suspicious('SUSPICIOUS'),
  malicious('MALICIOUS'),
  unknown('UNKNOWN');

  const UrlDecisionState(this.wireValue);
  final String wireValue;

  static UrlDecisionState fromWire(String value) {
    final String upper = value.trim().toUpperCase();
    switch (upper) {
      case 'SAFE':
      case 'BENIGN':
        return UrlDecisionState.safe;
      case 'SUSPICIOUS':
        return UrlDecisionState.suspicious;
      case 'MALICIOUS':
      case 'BLOCKED':
      case 'HIGH_RISK':
        return UrlDecisionState.malicious;
      default:
        return UrlDecisionState.unknown;
    }
  }
}

enum OnlineInspectionStatus {
  notChecked('not_checked'),
  inconclusive('inconclusive'),
  unavailable('unavailable'),
  checked('checked');

  const OnlineInspectionStatus(this.wireValue);
  final String wireValue;

  static OnlineInspectionStatus fromWire(String value) {
    final String lower = value.trim().toLowerCase();
    for (final OnlineInspectionStatus s in OnlineInspectionStatus.values) {
      if (s.wireValue == lower) return s;
    }
    return OnlineInspectionStatus.unavailable;
  }
}

enum UrlRiskTier {
  safe('SAFE'),
  suspicious('SUSPICIOUS'),
  highRisk('HIGH_RISK'),
  unknown('UNKNOWN'),
  error('ERROR');

  const UrlRiskTier(this.wireValue);
  final String wireValue;
}

enum UrlAnalysisScope {
  fullUrl('FULL_URL'),
  domainOnly('DOMAIN_ONLY');

  const UrlAnalysisScope(this.wireValue);
  final String wireValue;
}

enum UrlDetectionSource {
  manualInput('MANUAL_INPUT'),
  androidActionSend('ANDROID_ACTION_SEND'),
  androidActionView('ANDROID_ACTION_VIEW'),
  localVpnDns('LOCAL_VPN_DNS'),
  localVpnSni('LOCAL_VPN_SNI'),
  localVpnIp('LOCAL_VPN_IP'),
  qaIntent('QA_INTENT');

  const UrlDetectionSource(this.wireValue);
  final String wireValue;
}

enum UrlConfirmationAction {
  pending('PENDING'),
  goBackBlocked('GO_BACK_BLOCKED'),
  continueAnyway('CONTINUE_ANYWAY');

  const UrlConfirmationAction(this.wireValue);
  final String wireValue;
}

enum VpnProtectionStatus {
  disconnected('DISCONNECTED'),
  connecting('CONNECTING'),
  active('ACTIVE'),
  revoked('REVOKED'),
  error('ERROR');

  const VpnProtectionStatus(this.wireValue);
  final String wireValue;

  static VpnProtectionStatus fromWire(String wire) =>
      VpnProtectionStatus.values.firstWhere(
        (VpnProtectionStatus s) => s.wireValue == wire.toUpperCase(),
        orElse: () => VpnProtectionStatus.disconnected,
      );
}

class UrlProtectionEvent {
  const UrlProtectionEvent({
    required this.eventId,
    required this.timestampUtc,
    required this.target,
    this.normalizedUrl,
    required this.riskTier,
    required this.status,
    this.decision = UrlDecisionState.unknown,
    this.onlineStatus = OnlineInspectionStatus.notChecked,
    required this.source,
    required this.analysisScope,
    this.blocked = false,
    this.userAction = UrlConfirmationAction.pending,
    this.reasonCode = 'URL_ML_UNVERIFIED',
    this.indicators = const <String>[],
  });

  final String eventId;
  final DateTime timestampUtc;
  final String target;
  final String? normalizedUrl;
  final UrlRiskTier riskTier;
  final EventStatus status;
  final UrlDecisionState decision;
  final OnlineInspectionStatus onlineStatus;
  final UrlDetectionSource source;
  final UrlAnalysisScope analysisScope;
  final bool blocked;
  final UrlConfirmationAction userAction;
  final String reasonCode;
  final List<String> indicators;
}

class UrlInspectionReport {
  const UrlInspectionReport({
    required this.canonicalUrl,
    required this.status,
    required this.riskScore,
    required this.indicators,
    required this.redirectChain,
    required this.explanation,
    this.decision = UrlDecisionState.unknown,
    this.localDecision = UrlDecisionState.unknown,
    this.onlineDecision,
    this.onlineStatus = OnlineInspectionStatus.notChecked,
    this.isOnlineInspectionInProgress = false,
    this.localInspectionComplete = true,
    this.inspectionSource = 'local_static',
    this.providerStatuses = const <Map<String, Object?>>[],
    this.cacheHit = false,
    this.reasonCode = 'URL_ML_UNVERIFIED',
    this.reasonParams = const <String, Object?>{},
    this.originalUrl = '',
    this.finalUrl = '',
    this.riskTier = UrlRiskTier.unknown,
    this.confidence,
    this.analysisScope = UrlAnalysisScope.fullUrl,
    this.detectionSource = UrlDetectionSource.manualInput,
    this.redirectAnalysisComplete = false,
    this.recommendedAction = RecommendedAction.blockLinkUntilConfirmed,
    this.timestampUtc,
    this.isShortenedUrl = false,
    this.userAction = UrlConfirmationAction.pending,
  });

  final String canonicalUrl;
  final EventStatus status;
  final double? riskScore;
  final List<String> indicators;
  final List<String> redirectChain;
  final String explanation;
  final UrlDecisionState decision;
  final UrlDecisionState localDecision;
  final UrlDecisionState? onlineDecision;
  final OnlineInspectionStatus onlineStatus;
  final bool isOnlineInspectionInProgress;
  final bool localInspectionComplete;
  final String inspectionSource;
  final List<Map<String, Object?>> providerStatuses;
  final bool cacheHit;
  final String reasonCode;
  final Map<String, Object?> reasonParams;
  final String originalUrl;
  final String finalUrl;
  final UrlRiskTier riskTier;
  final double? confidence;
  final UrlAnalysisScope analysisScope;
  final UrlDetectionSource detectionSource;
  final bool redirectAnalysisComplete;
  final RecommendedAction recommendedAction;
  final DateTime? timestampUtc;
  final bool isShortenedUrl;
  final UrlConfirmationAction userAction;

  bool get requiresConfirmation =>
      riskTier == UrlRiskTier.suspicious ||
      riskTier == UrlRiskTier.highRisk ||
      riskTier == UrlRiskTier.error ||
      decision == UrlDecisionState.suspicious ||
      decision == UrlDecisionState.malicious ||
      status == EventStatus.suspicious ||
      status == EventStatus.malicious ||
      status == EventStatus.blocked;

  UrlInspectionReport copyWith({
    UrlConfirmationAction? userAction,
    bool? redirectAnalysisComplete,
    String? finalUrl,
    List<String>? redirectChain,
    bool? isOnlineInspectionInProgress,
    OnlineInspectionStatus? onlineStatus,
    UrlDecisionState? decision,
    UrlDecisionState? onlineDecision,
  }) =>
      UrlInspectionReport(
        canonicalUrl: canonicalUrl,
        status: status,
        riskScore: riskScore,
        indicators: indicators,
        redirectChain: redirectChain ?? this.redirectChain,
        explanation: explanation,
        decision: decision ?? this.decision,
        localDecision: localDecision,
        onlineDecision: onlineDecision ?? this.onlineDecision,
        onlineStatus: onlineStatus ?? this.onlineStatus,
        isOnlineInspectionInProgress:
            isOnlineInspectionInProgress ?? this.isOnlineInspectionInProgress,
        localInspectionComplete: localInspectionComplete,
        inspectionSource: inspectionSource,
        providerStatuses: providerStatuses,
        cacheHit: cacheHit,
        reasonCode: reasonCode,
        reasonParams: reasonParams,
        originalUrl: originalUrl,
        finalUrl: finalUrl ?? this.finalUrl,
        riskTier: riskTier,
        confidence: confidence,
        analysisScope: analysisScope,
        detectionSource: detectionSource,
        redirectAnalysisComplete:
            redirectAnalysisComplete ?? this.redirectAnalysisComplete,
        recommendedAction: recommendedAction,
        timestampUtc: timestampUtc,
        isShortenedUrl: isShortenedUrl,
        userAction: userAction ?? this.userAction,
      );
}

enum PlatformCapabilityAvailability { available, limited, unavailable }

class PlatformCapabilityMatrix {
  const PlatformCapabilityMatrix({
    required this.platformName,
    required this.screenProtection,
    required this.tapjackingProtection,
    required this.foregroundMicrophoneCapture,
    required this.osBiometricStepUp,
    required this.globalMicControl,
    required this.crossAppOverlayRemoval,
    required this.smsOtpHarvesting,
  });

  final String platformName;
  final PlatformCapabilityAvailability screenProtection;
  final PlatformCapabilityAvailability tapjackingProtection;
  final PlatformCapabilityAvailability foregroundMicrophoneCapture;
  final PlatformCapabilityAvailability osBiometricStepUp;
  final PlatformCapabilityAvailability globalMicControl;
  final PlatformCapabilityAvailability crossAppOverlayRemoval;
  final PlatformCapabilityAvailability smsOtpHarvesting;
}

abstract interface class VoiceSecurityRepository {
  Future<VoiceProfileSummary?> getEnrolledProfile();
  Future<VoiceProfileSummary> enrollVoice({
    required bool explicitConsentGranted,
    required List<String> localClipRefs,
  });
  Future<VoiceAnalysisReport> analyzeVoice({
    required String localClipRef,
    String? challengeId,
    bool financialAction = false,
  });
  Future<void> deleteVoiceProfile();
}

abstract interface class UrlSecurityRepository {
  Future<UrlInspectionReport> inspectUrl({
    required String rawUrl,
    bool allowSandboxFetch = false,
  });
}

abstract interface class RiskFusionRepository {
  Future<void> ingestEvent(SecurityEvent event);
  Future<FusionDecision> evaluateWindow({String? correlationId});
  Future<List<SecurityEvent>> listRecentEvents({int limit = 50});
  Future<void> clearLocalEvents();
}

abstract interface class PlatformSecurityRepository {
  Future<PlatformCapabilityMatrix> getCapabilities();
  Future<bool> authenticateStepUp({required String localizedReason});
}
