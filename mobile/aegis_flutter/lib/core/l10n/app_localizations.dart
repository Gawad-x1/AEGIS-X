import '../../domain/models/fusion_decision.dart';
import '../../domain/models/security_event.dart';
import '../../domain/repositories/aegis_repositories.dart';
import '../platform/aegis_platform_bridge.dart';

/// Bilingual (English LTR / Arabic RTL) localization dictionary for AEGIS-X (AX-703).
///
/// Pure Dart implementation so domain, controllers, and widget layers share
/// canonical machine-code -> localized text mappings without external codegen.
enum AegisLocale {
  en('en', 'English', false),
  ar('ar', 'العربية', true);

  const AegisLocale(this.languageCode, this.displayName, this.isRtl);
  final String languageCode;
  final String displayName;
  final bool isRtl;
}

const Map<String, String> enStrings = <String, String>{
  'appTitle': 'AEGIS-X',
  'appSubtitle': 'Cross-Modal Zero-Trust Voice & URL Defense Framework',
  'navDashboard': 'Dashboard',
  'navVoice': 'Voice Check',
  'navUrl': 'URL Scanner',
  'navTimeline': 'Timeline',
  'navPrivacy': 'Privacy & Settings',
  'onboardingTitle': 'Explicit Consent & Local-First Privacy',
  'onboardingBody':
      'AEGIS-X runs local-first by default. Microphone capture and voice enrollment occur only after your explicit consent in a visible foreground flow. AEGIS-X never reads banking OTPs or controls other apps.',
  'consentMicrophoneLabel':
      'I consent to foreground microphone capture to create an encrypted local voice template.',
  'consentCloudLabel':
      'Enable optional cloud analysis for URLs/audio (optional; requires explicit consent).',
  'continueAction': 'Continue',
  'modelAvailabilityTitle': 'Model Availability & Diagnostics',
  'modelUnavailableNotice':
      'MODEL_UNAVAILABLE — no score is fabricated when weights are missing.',
  'noEvidenceYet':
      'Insufficient evidence in active sliding window (INSUFFICIENT_EVIDENCE).',
  'refreshBackendHealth': 'Refresh Backend Health',
  'backendLabel': 'Backend',
  'enrollmentTitle': 'Voice Profile Enrollment',
  'verificationTitle': 'Voice Verification & Anti-Spoof',
  'profileManageTitle': 'Voice Profile Management',
  'deleteProfileAction': 'Delete Voice Profile & Local Data',
  'recordSampleAction': 'Start Visible Recording',
  'grantMicPermissionAction': 'Grant Foreground Microphone Permission',
  'issueChallengeAction': 'Issue Challenge',
  'stopAndEnrollAction': 'Stop & Enroll',
  'verifyOnDeviceAction': 'Verify On-Device (ONNX)',
  'financialActionSwitch': 'Financial / Sensitive Action (Requires Step-Up)',
  'enrolledPrefix': 'Enrolled',
  'encryptedLabel': 'Encrypted',
  'modelLabel': 'Model',
  'yesLabel': 'Yes',
  'noLabel': 'No',
  'spokenChallengePrefix': 'Spoken Liveness Challenge',
  'recordingActiveBanner': 'VISIBLE FOREGROUND RECORDING ACTIVE',
  'speakerIdentityLabel': 'Speaker Identity',
  'similarityLabel': 'Similarity',
  'antiSpoofLabel': 'Anti-Spoofing (AASIST)',
  'spoofScoreLabel': 'Spoof Score',
  'livenessChallengeLabel': 'Liveness Challenge',
  'audioQualityLabel': 'Audio Quality',
  'speakerStateLabel': 'Speaker State',
  'impersonationAssessmentLabel': 'Voice Assessment',
  'scamTranscriptTitle': 'Call Script / Transcript Indicators (EN / AR)',
  'scamTranscriptHint': 'Optional: paste spoken call text (never stored)...',
  'analyzeTranscriptAction': 'Analyze Speech Indicators',
  'stepUpRequiredBanner':
      'Independent OS biometric or bank step-up required — voice alone cannot approve financial actions.',
  'completeStepUpAction': 'Complete OS Biometric Step-Up',
  'stepUpResultLabel': 'Step-Up Result',
  'urlScannerTitle': 'SSRF-Safe URL Scanner',
  'urlInputHint': 'Paste a URL to inspect before opening...',
  'inspectUrlAction': 'Inspect URL',
  'openLinkWarning':
      'Warning: links never auto-open before inspection and explicit confirmation.',
  'statusLabel': 'Status',
  'riskScoreLabel': 'Risk Score',
  'explanationLabel': 'Explanation',
  'indicatorsLabel': 'Indicators',
  'fusionDecisionLabel': 'Fusion Decision',
  'recommendedActionLabel': 'Recommended Action',
  'timelineTitle': 'Threat Timeline',
  'explanationTitle': 'Risk Explanation & Recommended Action',
  'refLabel': 'ref',
  'privacySettingsTitle': 'Privacy, Permissions & OS Limits',
  'platformLimitationsNote':
      'OS Limitations: An ordinary Android or iOS app cannot globally mute other apps\' microphones, remove system-wide overlays, or read SMS/OTP messages.',
  'languageLabel': 'Language',
  'arabicIndicDigitsLabel': 'Use Arabic-Indic Digits (٠-٩)',
  'osLabel': 'OS',
  'screenProtectionLabel': 'Screen protection',
  'tapjackingProtectionLabel': 'Tapjacking protection',
  'osBiometricStepUpLabel': 'OS biometric step-up',
  'globalMicControlLabel': 'Global mic control',
  'crossAppOverlayLabel': 'Cross-app overlay removal',
  'smsOtpHarvestingLabel': 'SMS/OTP harvesting',
  // Enum statuses
  'status_MATCH': 'MATCH',
  'status_NON_MATCH': 'NON_MATCH',
  'status_UNCERTAIN': 'UNCERTAIN',
  'status_INSUFFICIENT_AUDIO': 'INSUFFICIENT_AUDIO',
  'status_MODEL_UNAVAILABLE': 'MODEL_UNAVAILABLE',
  'status_GENUINE': 'GENUINE',
  'status_SPOOF_SUSPECTED': 'SPOOF_SUSPECTED',
  'status_PASSED': 'PASSED',
  'status_FAILED': 'FAILED',
  'status_EXPIRED': 'EXPIRED',
  'status_BENIGN': 'BENIGN',
  'status_SUSPICIOUS': 'SUSPICIOUS',
  'status_MALICIOUS': 'MALICIOUS',
  'status_BLOCKED': 'BLOCKED',
  'status_UNKNOWN': 'UNKNOWN',
  'status_AVAILABLE': 'AVAILABLE',
  'status_LIMITED': 'LIMITED',
  'status_UNAVAILABLE': 'UNAVAILABLE',
  // Risk levels
  'risk_LOW': 'LOW',
  'risk_MEDIUM': 'MEDIUM',
  'risk_HIGH': 'HIGH',
  'risk_CRITICAL': 'CRITICAL',
  'risk_INSUFFICIENT_EVIDENCE': 'INSUFFICIENT_EVIDENCE',
  // Recommended actions
  'action_NONE': 'NONE',
  'action_WARN_USER': 'WARN_USER',
  'action_REQUIRE_CHALLENGE': 'REQUIRE_CHALLENGE',
  'action_REQUIRE_STEP_UP_AUTH': 'REQUIRE_STEP_UP_AUTH',
  'action_BLOCK_LINK_UNTIL_CONFIRMED': 'BLOCK_LINK_UNTIL_CONFIRMED',
  'action_COLLECT_MORE_EVIDENCE': 'COLLECT_MORE_EVIDENCE',
  // Event types
  'event_SPEAKER_VERIFICATION': 'Speaker Verification',
  'event_AUDIO_ANTI_SPOOF': 'Audio Anti-Spoofing',
  'event_CHALLENGE_LIVENESS': 'Challenge Liveness',
  'event_AUDIO_QUALITY': 'Audio Quality',
  'event_URL_INSPECTION': 'URL Inspection',
  'event_PLATFORM_SECURITY': 'Platform Security',
  'event_USER_STEP_UP': 'OS Biometric Step-Up',
  'event_SYSTEM_DIAGNOSTIC': 'System Diagnostic',
  // Quality statuses
  'quality_OK': 'OK',
  'quality_LOW_SNR': 'LOW_SNR',
  'quality_CLIPPING': 'CLIPPING',
  'quality_TOO_SHORT': 'TOO_SHORT',
  'quality_SILENCE': 'SILENCE',
  'quality_UNSUPPORTED_FORMAT': 'UNSUPPORTED_FORMAT',
  'quality_DEGRADED': 'DEGRADED',
  'quality_NOT_APPLICABLE': 'NOT_APPLICABLE',
  'quality_UNKNOWN': 'UNKNOWN',
  // Capability & Step-up statuses
  'cap_available': 'available',
  'cap_limited': 'limited',
  'cap_unavailable': 'unavailable',
  'stepup_APPROVED': 'APPROVED',
  'stepup_CANCELLED': 'CANCELLED',
  'stepup_LOCKED_OUT': 'LOCKED_OUT',
  'stepup_HARDWARE_UNAVAILABLE': 'HARDWARE_UNAVAILABLE',
  'stepup_FAILED': 'FAILED',
  // Reason codes & indicators
  'reason_URL_UNSAFE_OR_MALFORMED':
      'Blocked unsafe or malformed URL scheme/syntax.',
  'reason_URL_SSRF_PRIVATE_TARGET':
      'Blocked internal, loopback, or metadata destination locally.',
  'reason_URL_ML_FLAGGED':
      'On-device model detected suspicious/malicious URL indicators.',
  'reason_URL_ML_UNVERIFIED':
      'Lexical check stayed below malicious threshold; unverified URL stays UNKNOWN and is not labelled safe.',
  'reason_URL_BACKEND_VERDICT':
      'URL verdict returned by verification backend service.',
  'reason_VOICE_CHECK_MODELS_UNAVAILABLE':
      'One or more local AI checkpoints are unavailable (MODEL_UNAVAILABLE); no scores fabricated.',
  'reason_VOICE_CHECK_OFFLINE_UNAVAILABLE_LIVENESS':
      'On-device ECAPA-TDNN and AASIST completed; spoken liveness challenge is UNAVAILABLE offline — step-up verification required.',
  'reason_VOICE_BACKEND_VERIFIED':
      'Voice verification completed via AEGIS-X backend.',
  'reason_FUSION_NO_EVENTS':
      'Insufficient valid scored evidence in the active window.',
  'reason_FUSION_UNSCORED_ONLY':
      'Only unscored or unavailable model signals present in active window.',
  'reason_FUSION_SCORED_SUMMARY':
      'Local baseline risk evaluated from scored cross-modal signals.',
  'reason_FUSION_MISSING_LIVENESS_NOTE':
      'Spoken liveness challenge unavailable offline; biometric/bank step-up required.',
  'reason_BACKEND_UNKNOWN_FALLBACK':
      'Operation completed via backend service.',
  'status_CONSENT_REQUIRED': 'Explicit voice consent is required first.',
  'status_MIC_DENIED': 'Microphone permission was denied.',
  'status_MIC_ACTIVE': 'Foreground microphone session active.',
  'status_MIC_UNAVAILABLE':
      'Unable to start native AudioRecord capture on this platform.',
  'status_CHALLENGE_UNAVAILABLE':
      'Backend session unavailable for challenge issuance.',
  'status_CHALLENGE_FAILED': 'Challenge request failed.',
  'status_NO_AUDIO': 'No audio captured.',
  'status_ENROLL_BACKEND_LOCAL_OK':
      'Voice profile enrolled on backend and wrapped locally in Keystore.',
  'status_ENROLL_BACKEND_OK': 'Voice profile enrolled on backend.',
  'status_ENROLL_LOCAL_OK':
      'Local on-device ECAPA template wrapped in AndroidKeyStore.',
  'status_ENROLL_UNAVAILABLE':
      'Backend and on-device ECAPA enrollment unavailable.',
  'status_ENROLL_ERROR': 'Voice enrollment failed unexpectedly.',
  'status_VERIFY_ERROR': 'Voice verification failed unexpectedly.',
  'ind_UNSAFE_OR_MALFORMED_URL': 'Unsafe or malformed scheme/URL',
  'ind_SSRF_PRIVATE_OR_METADATA_TARGET': 'SSRF private/loopback/metadata target',
  'ind_IDN_PUNYCODE_DOMAIN': 'IDN Punycode domain (xn--)',
  'ind_IP_LITERAL_HOST': 'Raw IP literal host',
  'ind_CLEARTEXT_HTTP_SCHEME': 'Unencrypted HTTP scheme',
  'ind_EMBEDDED_USERINFO': 'Embedded @ credentials in URL',
  'ind_NON_STANDARD_PORT': 'Non-standard network port',
  'ind_SUSPICIOUS_LEXICAL_TOKENS': 'Suspicious credential/phishing tokens',
  'ind_HIGH_RISK_TLD': 'High-risk top-level domain',
  'ind_FREE_HOSTING_OR_SHORTENER': 'Free PaaS hosting or URL shortener',
  'ind_EXECUTABLE_PAYLOAD_LINK': 'Executable payload link (.apk/.exe)',
  'ind_ML_URL_LEXICAL_THRESHOLD_EXCEEDED': 'ML URL lexical threshold exceeded',
  'ind_MIXED_SCRIPT_IDN_HOMOGRAPH': 'Mixed-script IDN homograph lookalike',
  'ind_OBFUSCATED_IP_HOST': 'Obfuscated IPv4 host encoding',
  'ind_UNEXPANDED_SHORT_URL': 'Unexpanded shortened URL destination',
  'ind_DOMAIN_ONLY_INSPECTION': 'Domain-only inspection (full path encrypted)',
  'ind_THREAT_INTEL_DOMAIN_MATCH': 'Matched local phishing domain intelligence',
  'ind_EXECUTABLE_MIME_PAYLOAD': 'Executable MIME payload detected',
  'ind_REDIRECT_RESOLUTION_INCOMPLETE': 'Redirect resolution incomplete/offline',
  'ind_REDIRECT_SSRF_BLOCKED': 'Redirect hop targeted private/internal IP',
  'ind_REDIRECT_LOOP_DETECTED': 'Redirect loop detected during inspection',
  'ind_EXCESSIVE_REDIRECT_CHAIN': 'Excessive redirect chain truncated at safety limit',
  'ind_REDIRECT_FETCH_INCOMPLETE': 'Remote redirect fetch timed out or failed',
  'ind_ONLINE_INSPECTION_UNAVAILABLE': 'Online deep inspection unavailable',
  'ind_SANDBOX_CREDENTIAL_FORM_DETECTED': 'Remote page contains password/credential form',
  'ind_SANDBOX_EXECUTABLE_ARTIFACT_DETECTED': 'Remote response serves an executable artifact',
  'ind_TYPOSQUAT_SUBSTITUTION': 'Character/leetspeak substitution typosquatting',
  'ind_TYPOSQUAT_INSERTION_DELETION': 'Character insertion/omission typosquatting',
  'ind_TYPOSQUAT_TRANSPOSITION': 'Adjacent-character transposition typosquatting',
  'ind_HOMOGLYPH_BRAND_IMPERSONATION':
      'Homoglyph Unicode/Punycode brand impersonation',
  'ind_MISLEADING_SUBDOMAIN_IMPERSONATION':
      'Misleading brand name in subdomain of unrelated domain',
  'ind_BRAND_IMPERSONATION_LOOKALIKE':
      'Brand impersonation lookalike on unofficial domain',
  'ind_RAW_IP_LITERAL_HOST': 'Raw IP literal host',
  // Risk tiers, scope, sources, VPN & warning confirmation
  'tier_SAFE': 'SAFE',
  'tier_SUSPICIOUS': 'SUSPICIOUS',
  'tier_HIGH_RISK': 'HIGH_RISK',
  'tier_UNKNOWN': 'UNKNOWN',
  'tier_ERROR': 'ERROR',
  'scope_FULL_URL': 'Complete URL',
  'scope_DOMAIN_ONLY': 'Domain-only evidence',
  'src_MANUAL_INPUT': 'Manual scan',
  'src_ANDROID_ACTION_SEND': 'Shared link (ACTION_SEND)',
  'src_ANDROID_ACTION_VIEW': 'Link open request (ACTION_VIEW)',
  'src_LOCAL_VPN_DNS': 'Local VPN DNS observation',
  'src_LOCAL_VPN_SNI': 'Local VPN TLS SNI observation',
  'src_LOCAL_VPN_IP': 'Local VPN destination IP',
  'src_QA_INTENT': 'QA intent',
  'vpn_DISCONNECTED': 'Stopped',
  'vpn_CONNECTING': 'Starting...',
  'vpn_ACTIVE': 'Active (Local DNS Guard)',
  'vpn_REVOKED': 'Permission revoked',
  'vpn_ERROR': 'Error',
  'reason_URL_DOMAIN_INTEL_MATCH':
      'Matched malicious phishing domain in local threat-intelligence blocklist.',
  'reason_URL_SHORTENER_UNEXPANDED':
      'Shortened URL destination could not be fully verified offline; review before opening.',
  'reason_URL_ALLOWLIST_VERIFIED':
      'Verified allowlisted domain with low lexical risk.',
  'reason_URL_USER_BLOCKED_BACK':
      'User chose Go Back / Block — destination was not opened.',
  'reason_URL_USER_CONFIRMED_CONTINUE':
      'User explicitly confirmed Continue Anyway after warning review.',
  'reason_URL_BRAND_TYPOSQUAT':
      'Potential brand impersonation or typosquatting detected on an unofficial domain.',
  'reason_URL_HOMOGLYPH_BRAND_SPOOF':
      'Deceptive Unicode/Punycode homoglyph domain impersonating a trusted brand.',
  'reason_URL_UNSUPPORTED_SCHEME':
      'Unsupported or dangerous URL scheme blocked from execution.',
  'reason_URL_ONLINE_MALICIOUS_CONFIRMED':
      'Confirmed malicious by remote threat intelligence or isolated inspection.',
  'reason_URL_MALICIOUS_CONFIRMED':
      'Confirmed high-risk malicious indicators detected.',
  'reason_URL_REDIRECT_LOOP_OR_TRUNCATED':
      'Suspicious redirect loop or excessive redirect chain detected.',
  'reason_URL_SUSPICIOUS_PRESERVED':
      'Suspicious local indicators preserved despite unavailable/inconclusive online check.',
  'reason_URL_SUSPICIOUS_SIGNALS':
      'Suspicious structural or reputation signals detected; review before opening.',
  'reason_URL_HYBRID_ALLOWLIST_SAFE':
      'Verified SAFE by allowlist policy and clean remote inspection.',
  'reason_URL_ONLINE_UNAVAILABLE_LOCAL_SAFE':
      'Local allowlist matched, but online deep inspection was unavailable.',
  'reason_URL_ONLINE_UNAVAILABLE_UNKNOWN':
      'Online inspection unavailable — this link could not be verified and is NOT marked safe.',
  'reason_URL_ONLINE_INCONCLUSIVE_UNKNOWN':
      'Threat intelligence returned no definitive verdict — absence of hits does NOT prove safety.',
  'reason_URL_INSUFFICIENT_EVIDENCE_UNKNOWN':
      'Insufficient verification evidence — UNKNOWN links are never treated as safe.',
  'urlDec_SAFE': 'SAFE',
  'urlDec_SUSPICIOUS': 'SUSPICIOUS',
  'urlDec_MALICIOUS': 'MALICIOUS',
  'urlDec_UNKNOWN': 'UNKNOWN',
  'online_not_checked': 'Online inspection not checked (local-only)',
  'online_checked': 'Online inspection completed',
  'online_unavailable': 'Online inspection unavailable',
  'online_inconclusive': 'Online inspection inconclusive (no definitive match)',
  'onlineInProgressNotice': 'Online deep inspection running in background...',
  'finalDecisionLabel': 'Final Decision',
  'localInspectionDoneLabel': 'Local inspection completed',
  'onlineInspectionLabel': 'Online Status',
  'incompleteInspectionNotice': 'Inspection incomplete — uncertainty preserved.',
  'unknownNotSafeNotice':
      'This URL could not be verified. UNKNOWN does not mean SAFE.',
  'confidenceSeparateLabel': 'Confidence (separate from decision)',
  'unestablishedConfidenceLabel': 'Not established',
  'riskReasonsTitle': 'Risk Breakdown & Indicators',
  'impersonatedBrandLabel': 'Targeted Brand',
  'warningScreenTitle': 'Link Safety Confirmation',
  'warningConfirmSubtitle':
      'Review this link before continuing. High-risk links are blocked by default.',
  'originalUrlLabel': 'Original URL',
  'normalizedUrlLabel': 'Normalized URL',
  'finalDestinationLabel': 'Final Destination',
  'riskLevelLabel': 'Risk Level',
  'detectionSourceLabel': 'Detection Source',
  'analysisScopeLabel': 'Inspection Scope',
  'redirectAnalysisLabel': 'Redirect Analysis',
  'redirectCompleteLabel': 'Complete',
  'redirectIncompleteLabel': 'Incomplete / Offline',
  'domainOnlyNotice':
      'Domain-only evidence: encrypted HTTPS path and query parameters were not inspected.',
  'goBackBlockAction': 'Go Back / Block',
  'continueAnywayAction': 'Continue Anyway',
  'openSafelyAction': 'Review & Open Safely',
  'blockedCannotOpenNotice':
      'Malformed, unsafe scheme, or SSRF internal targets cannot be opened externally.',
  'urlProtectionTitle': 'System-Wide URL Protection',
  'linkInterceptionLabel': 'Link Interception (Share / Open With)',
  'localVpnLabel': 'Local VPN Destination Guard',
  'lastThreatLabel': 'Last Detected Threat',
  'blockedCountLabel': 'Blocked Destinations',
  'warningCountLabel': 'Warnings Issued',
  'recentProtectionEventsTitle': 'Recent Protection Events',
  'noProtectionEventsLabel': 'No link or VPN protection events recorded yet.',
  'startProtectionAction': 'Start Protection',
  'stopProtectionAction': 'Stop Protection',
  'privacyInfoAction': 'Privacy & HTTPS Limits',
  'vpnConsentTitle': 'Local VPN Consent & Privacy Disclosure',
  'vpnConsentWhy':
      '• Why VPN permission is needed: Android requires OS VpnService consent so AEGIS-X can inspect routed DNS domain lookups locally without root.',
  'vpnConsentObserved':
      '• Observable metadata: Destination IP/port, DNS queries on UDP/53, and unencrypted TLS SNI hostnames where exposed.',
  'vpnConsentEncryptedLimit':
      '• HTTPS limits: Full HTTPS paths, query strings, cookies, and page contents stay end-to-end encrypted — AEGIS-X NEVER installs a root CA or performs TLS interception.',
  'vpnConsentLocalProcessing':
      '• Local-first privacy: Domain inspection and classification run locally on-device; full browsing history is never uploaded.',
  'vpnConsentBackendNote':
      '• Optional backend: Disabled unless you explicitly enable optional cloud inspection.',
  'vpnAgreeAndStartAction': 'Consent & Request OS VPN',
  'cancelAction': 'Cancel',
  'otherVpnConflictNotice':
      'Notice: Another VPN is currently active. Starting AEGIS-X local VPN will replace or conflict with it.',
  'vpnRevokedNotice':
      'Local VPN permission was revoked by Android or another VPN app.',
  'enabledLabel': 'Enabled',
  'disabledLabel': 'Disabled',
  'cloudUrlConsentTitle': 'Cloud URL Threat-Intel Inspection',
  'cloudUrlConsentSubtitle':
      'Sends normalized URLs to your AEGIS-X backend for threat-intelligence feed reputation lookup only (does not fetch target pages).',
  'deepUrlConsentTitle': 'Deep Sandbox URL Inspection',
  'deepUrlConsentSubtitle':
      'Allows the backend to make additional bounded network requests to follow redirects, inspect response headers, and check HTML password/executable signals without executing content. Requires Cloud URL Inspection.',
};

const Map<String, String> arStrings = <String, String>{
  'appTitle': 'AEGIS-X',
  'appSubtitle':
      'إطار دفاعي هجين يتحقق من الهوية الصوتية وكشف التزييف والروابط الخبيثة',
  'navDashboard': 'لوحة الأمان',
  'navVoice': 'التحقق الصوتي',
  'navUrl': 'فحص الروابط',
  'navTimeline': 'الجدول الزمني',
  'navPrivacy': 'الخصوصية والإعدادات',
  'onboardingTitle': 'الموافقة الصريحة والخصوصية أولاً',
  'onboardingBody':
      'يعمل AEGIS-X محلياً على جهازك افتراضياً. لا يتم تسجيل صوتك أو حفظ بصمتك الصوتية إلا بموافقتك الصريحة وبإجراء مرئي منك. لا يقرأ التطبيق رسائل OTP البنكية ولا يتحكم بميكروفون التطبيقات الأخرى.',
  'consentMicrophoneLabel':
      'أوافق على تسجيل صوتي أثناء الجلسات المرئية لإنشاء بصمة صوتية مشفرة محلياً.',
  'consentCloudLabel':
      'تفعيل التحليل السحابي الاختياري للروابط/الصوت (اختياري؛ يتطلب موافقة صريحة).',
  'continueAction': 'متابعة',
  'modelAvailabilityTitle': 'حالة النماذج والتشخيص',
  'modelUnavailableNotice':
      'النموذج غير متوفر (MODEL_UNAVAILABLE) — لا يتم توليد أي درجة مزيفة.',
  'noEvidenceYet': 'لا توجد أدلة كافية في النافذة النشطة (أدلة غير كافية).',
  'refreshBackendHealth': 'تحديث حالة الخادم الخلفي',
  'backendLabel': 'الخادم الخلفي',
  'enrollmentTitle': 'تسجيل البصمة الصوتية',
  'verificationTitle': 'التحقق من الهوية وكشف التزييف',
  'profileManageTitle': 'إدارة وحذف البصمة الصوتية',
  'deleteProfileAction': 'حذف البصمة الصوتية والبيانات المحلية',
  'recordSampleAction': 'بدء التسجيل المرئي',
  'grantMicPermissionAction': 'منح إذن الميكروفون في الواجهة',
  'issueChallengeAction': 'إصدار عبارة تحدٍ',
  'stopAndEnrollAction': 'إيقاف وتسجيل البصمة',
  'verifyOnDeviceAction': 'التحقق على الجهاز (ONNX)',
  'financialActionSwitch': 'معاملة مالية / حساسة (تتطلب تحققاً إضافياً)',
  'enrolledPrefix': 'مُفعّل',
  'encryptedLabel': 'مشفر',
  'modelLabel': 'النموذج',
  'yesLabel': 'نعم',
  'noLabel': 'لا',
  'spokenChallengePrefix': 'عبارة التحقق المنطوقة',
  'recordingActiveBanner': 'التسجيل المرئي في الواجهة نشط الآن',
  'speakerIdentityLabel': 'هوية المتحدث',
  'similarityLabel': 'درجة التشابه',
  'antiSpoofLabel': 'كشف التزييف الصوتي (AASIST)',
  'spoofScoreLabel': 'احتمال التزييف',
  'livenessChallengeLabel': 'تحقق الحيوية المنطوق',
  'audioQualityLabel': 'جودة الصوت',
  'speakerStateLabel': 'حالة المتحدث',
  'impersonationAssessmentLabel': 'التقييم الصوتي',
  'scamTranscriptTitle': 'مؤشرات نص المكالمة الاحتيالي (عربي / مصري / إنجليزي)',
  'scamTranscriptHint': 'اختياري: الصق نصاً منطوقاً للفحص محلياً (لا يُحفظ)...',
  'analyzeTranscriptAction': 'فحص مؤشرات الاحتيال اللغوية',
  'stepUpRequiredBanner':
      'مطلوب تحقق إضافي عبر البصمة أو البنك — الصوت وحده لا يكفي للمعاملات المالية.',
  'completeStepUpAction': 'إتمام التحقق الحيوي للنظام',
  'stepUpResultLabel': 'نتيجة التحقق الإضافي',
  'urlScannerTitle': 'فحص الروابط الآمن',
  'urlInputHint': 'أدخل رابطاً للفحص قبل فتحه...',
  'inspectUrlAction': 'فحص الرابط',
  'openLinkWarning':
      'تحذير: لا يُفتح أي رابط تلقائياً قبل الفحص وتأكيدك الصريح.',
  'statusLabel': 'الحالة',
  'riskScoreLabel': 'درجة الخطورة',
  'explanationLabel': 'التفسير',
  'indicatorsLabel': 'المؤشرات',
  'fusionDecisionLabel': 'قرار الدمج الأمني',
  'recommendedActionLabel': 'الإجراء الموصى به',
  'timelineTitle': 'الجدول الزمني للتهديدات',
  'explanationTitle': 'تفسير المخاطر والإجراء الموصى به',
  'refLabel': 'مرجع',
  'privacySettingsTitle': 'الخصوصية والأذونات وإمكانات النظام',
  'platformLimitationsNote':
      'توضيح قيود النظام: لا يمكن لتطبيق عادي على أندرويد أو iOS كتم الميكروفون عالمياً أو إزالة طبقات التطبيقات الأخرى أو قراءة رسائل التحقق البنكية.',
  'languageLabel': 'اللغة',
  'arabicIndicDigitsLabel': 'استخدام الأرقام العربية الهندية (٠-٩)',
  'osLabel': 'نظام التشغيل',
  'screenProtectionLabel': 'حماية الشاشة',
  'tapjackingProtectionLabel': 'الحماية من اختطاف اللمس',
  'osBiometricStepUpLabel': 'التحقق الحيوي للنظام',
  'globalMicControlLabel': 'التحكم العام بالميكروفون',
  'crossAppOverlayLabel': 'إزالة طبقات التطبيقات الأخرى',
  'smsOtpHarvestingLabel': 'قراءة رسائل التحقق البنكية',
  // Enum statuses
  'status_MATCH': 'مطابق',
  'status_NON_MATCH': 'غير مطابق',
  'status_UNCERTAIN': 'غير مؤكد',
  'status_INSUFFICIENT_AUDIO': 'الصوت غير كافٍ',
  'status_MODEL_UNAVAILABLE': 'النموذج غير متوفر',
  'status_GENUINE': 'حقيقي',
  'status_SPOOF_SUSPECTED': 'اشتباه تزييف',
  'status_PASSED': 'ناجح',
  'status_FAILED': 'فشل',
  'status_EXPIRED': 'منتهي الصلاحية',
  'status_BENIGN': 'آمن',
  'status_SUSPICIOUS': 'مشبوه',
  'status_MALICIOUS': 'خبيث',
  'status_BLOCKED': 'محظور',
  'status_UNKNOWN': 'غير معروف',
  'status_AVAILABLE': 'متاح',
  'status_LIMITED': 'محدود',
  'status_UNAVAILABLE': 'غير متاح',
  // Risk levels
  'risk_LOW': 'منخفض',
  'risk_MEDIUM': 'متوسط',
  'risk_HIGH': 'مرتفع',
  'risk_CRITICAL': 'حرج',
  'risk_INSUFFICIENT_EVIDENCE': 'أدلة غير كافية',
  // Recommended actions
  'action_NONE': 'لا يلزم إجراء',
  'action_WARN_USER': 'تحذير المستخدم',
  'action_REQUIRE_CHALLENGE': 'طلب عبارة تحدٍ',
  'action_REQUIRE_STEP_UP_AUTH': 'طلب تحقق إضافي (بصمة/بنك)',
  'action_BLOCK_LINK_UNTIL_CONFIRMED': 'حظر الرابط حتى التأكيد',
  'action_COLLECT_MORE_EVIDENCE': 'جمع مزيد من الأدلة',
  // Event types
  'event_SPEAKER_VERIFICATION': 'التحقق من المتحدث',
  'event_AUDIO_ANTI_SPOOF': 'كشف التزييف الصوتي',
  'event_CHALLENGE_LIVENESS': 'تحقق الحيوية المنطوق',
  'event_AUDIO_QUALITY': 'جودة الصوت',
  'event_URL_INSPECTION': 'فحص الروابط',
  'event_PLATFORM_SECURITY': 'أمان المنصة',
  'event_USER_STEP_UP': 'التحقق الحيوي الإضافي',
  'event_SYSTEM_DIAGNOSTIC': 'تشخيص النظام',
  // Quality statuses
  'quality_OK': 'جيدة',
  'quality_LOW_SNR': 'ضوضاء مرتفعة',
  'quality_CLIPPING': 'تشويه في الصوت',
  'quality_TOO_SHORT': 'المقطع قصير جداً',
  'quality_SILENCE': 'صمت',
  'quality_UNSUPPORTED_FORMAT': 'صيغة غير مدعومة',
  'quality_DEGRADED': 'منخفضة الجودة',
  'quality_NOT_APPLICABLE': 'غير منطبق',
  'quality_UNKNOWN': 'غير معروفة',
  // Capability & Step-up statuses
  'cap_available': 'متاح',
  'cap_limited': 'محدود',
  'cap_unavailable': 'غير متاح',
  'stepup_APPROVED': 'موافق عليه',
  'stepup_CANCELLED': 'ملغى',
  'stepup_LOCKED_OUT': 'مقفل مؤقتاً',
  'stepup_HARDWARE_UNAVAILABLE': 'العتاد غير متاح',
  'stepup_FAILED': 'فشل',
  // Reason codes & indicators
  'reason_URL_UNSAFE_OR_MALFORMED':
      'تم حظر الرابط لعدم أمان البروتوكول أو عدم صحة الصيغة.',
  'reason_URL_SSRF_PRIVATE_TARGET':
      'تم حظر الوجهة محلياً لكونها عنواناً داخلياً أو محلياً أو للبيانات الوصفية (SSRF).',
  'reason_URL_ML_FLAGGED':
      'رصد المصنف المحلي مؤشرات خطورة أو تصيّد في بنية الرابط.',
  'reason_URL_ML_UNVERIFIED':
      'الدرجة دون عتبة الخطر؛ يظل الرابط غير المُتحقَّق منه بحالة غير معروف ولا يُوسَم كآمن.',
  'reason_URL_BACKEND_VERDICT': 'صدر حكم الرابط عبر خادم التحقق الخلفي.',
  'reason_VOICE_CHECK_MODELS_UNAVAILABLE':
      'نموذج ذكاء اصطناعي محلي أو أكثر غير متوفر؛ لم يتم تلفيق أي درجات.',
  'reason_VOICE_CHECK_OFFLINE_UNAVAILABLE_LIVENESS':
      'اكتمل فحص المتحدث والتزييف محلياً؛ تحدي الحيوية المنطوق غير متاح بدون إنترنت لذا يلزم تحقق إضافي.',
  'reason_VOICE_BACKEND_VERIFIED': 'اكتمل التحقق الصوتي عبر خادم AEGIS-X.',
  'reason_FUSION_NO_EVENTS': 'لا توجد أدلة كافية مُسجَّلة في النافذة النشطة.',
  'reason_FUSION_UNSCORED_ONLY':
      'تتوفر إشارات غير مُقيَّمة أو نماذج غير متاحة فقط في النافذة النشطة.',
  'reason_FUSION_SCORED_SUMMARY':
      'تم تقييم مستوى الخطر المحلي من الإشارات متعددة الوسائط.',
  'reason_FUSION_MISSING_LIVENESS_NOTE':
      'تحدي الحيوية المنطوق غير متاح بدون إنترنت؛ يلزم تأكيد إضافي بالبصمة أو البنك.',
  'reason_BACKEND_UNKNOWN_FALLBACK': 'اكتملت العملية عبر الخادم الخلفي.',
  'status_CONSENT_REQUIRED': 'يلزم منح الموافقة الصريحة على الصوت أولاً.',
  'status_MIC_DENIED': 'تم رفض إذن الميكروفون.',
  'status_MIC_ACTIVE': 'جلسة تسجيل الميكروفون نشطة في الواجهة.',
  'status_MIC_UNAVAILABLE': 'تعذر تشغيل مسجل الصوت الأصلي على هذه المنصة.',
  'status_CHALLENGE_UNAVAILABLE': 'الخادم الخلفي غير متاح لإصدار عبارة التحدي.',
  'status_CHALLENGE_FAILED': 'فشل طلب عبارة التحدي.',
  'status_NO_AUDIO': 'لم يتم التقاط أي صوت.',
  'status_ENROLL_BACKEND_LOCAL_OK':
      'تم تسجيل البصمة الصوتية على الخادم وتغليفها محلياً في مخزن المفاتيح.',
  'status_ENROLL_BACKEND_OK': 'تم تسجيل البصمة الصوتية على الخادم.',
  'status_ENROLL_LOCAL_OK':
      'تم حفظ البصمة الصوتية المحلية وتشفيرها في AndroidKeyStore.',
  'status_ENROLL_UNAVAILABLE':
      'التسجيل الصوتي غير متاح سواء عبر الخادم أو محلياً.',
  'status_ENROLL_ERROR': 'حدث خطأ غير متوقع أثناء تسجيل البصمة الصوتية.',
  'status_VERIFY_ERROR': 'حدث خطأ غير متوقع أثناء التحقق الصوتي.',
  'ind_UNSAFE_OR_MALFORMED_URL': 'بروتوكول غير آمن أو صيغة رابط غير صالحة',
  'ind_SSRF_PRIVATE_OR_METADATA_TARGET': 'هدف شبكة داخلية أو بيانات وصفية (SSRF)',
  'ind_IDN_PUNYCODE_DOMAIN': 'نطاق دولي مُرمّز (xn--)',
  'ind_IP_LITERAL_HOST': 'مضيف بصيغة عنوان IP مباشر',
  'ind_CLEARTEXT_HTTP_SCHEME': 'اتصال HTTP غير مشفر',
  'ind_EMBEDDED_USERINFO': 'بيانات مستخدم مضمّنة (@) في الرابط',
  'ind_NON_STANDARD_PORT': 'منفذ شبكة غير قياسي',
  'ind_SUSPICIOUS_LEXICAL_TOKENS': 'كلمات دلالية شائعة في روابط التصيّد',
  'ind_HIGH_RISK_TLD': 'نطاق مستوى أعلى عالي الخطورة',
  'ind_FREE_HOSTING_OR_SHORTENER': 'استضافة مجانية أو خدمة تقصير روابط',
  'ind_EXECUTABLE_PAYLOAD_LINK': 'رابط ملف تنفيذي (.apk / .exe)',
  'ind_ML_URL_LEXICAL_THRESHOLD_EXCEEDED': 'تجاوز عتبة المصنف اللفظي للروابط',
  'ind_MIXED_SCRIPT_IDN_HOMOGRAPH': 'انتحال أحرف مختلطة في اسم النطاق (Homograph)',
  'ind_OBFUSCATED_IP_HOST': 'تمويه عنوان IP بصيغة غير قياسية',
  'ind_UNEXPANDED_SHORT_URL': 'رابط مختصر لم تُستكمل توسعة وجهته النهائية',
  'ind_DOMAIN_ONLY_INSPECTION': 'فحص على مستوى النطاق فقط (المسار المشفر مخفي)',
  'ind_THREAT_INTEL_DOMAIN_MATCH': 'تطابق النطاق مع قائمة استخبارات التصيّد المحلية',
  'ind_EXECUTABLE_MIME_PAYLOAD': 'رُصد نوع ملف تنفيذي في استجابة الخادم',
  'ind_REDIRECT_RESOLUTION_INCOMPLETE': 'تعذر استكمال تتبع التحويلات (غير متصل)',
  'ind_REDIRECT_SSRF_BLOCKED': 'استهدفت سلسلة التحويل عنواناً داخلياً محظوراً',
  'ind_REDIRECT_LOOP_DETECTED': 'رُصدت حلقة تحويل مفرغة أثناء الفحص',
  'ind_EXCESSIVE_REDIRECT_CHAIN': 'قُطعت سلسلة التحويل لتجاوزها الحد الآمن',
  'ind_REDIRECT_FETCH_INCOMPLETE': 'انتهت مهلة أو فشل جلب التحويلات البعيدة',
  'ind_ONLINE_INSPECTION_UNAVAILABLE': 'الفحص السحابي العميق غير متاح',
  'ind_SANDBOX_CREDENTIAL_FORM_DETECTED': 'تحتوي الصفحة البعيدة على نموذج كلمة مرور',
  'ind_SANDBOX_EXECUTABLE_ARTIFACT_DETECTED': 'تقدّم الاستجابة البعيدة ملفاً تنفيذياً',
  'ind_TYPOSQUAT_SUBSTITUTION': 'انتحال باستبدال الأحرف أو الأرقام (Typosquatting)',
  'ind_TYPOSQUAT_INSERTION_DELETION': 'انتحال بإضافة أو حذف حرف في اسم العلامة',
  'ind_TYPOSQUAT_TRANSPOSITION': 'انتحال بعكس ترتيب حرفين متجاورين',
  'ind_HOMOGLYPH_BRAND_IMPERSONATION':
      'انتحال علامة تجارية بأحرف Unicode/Punycode متشابهة شكلاً',
  'ind_MISLEADING_SUBDOMAIN_IMPERSONATION':
      'استخدام مضلّل لاسم علامة موثوقة داخل نطاق فرعي غير رسمي',
  'ind_BRAND_IMPERSONATION_LOOKALIKE':
      'اسم نطاق مشابه ينتحل علامة تجارية معروفة',
  'ind_RAW_IP_LITERAL_HOST': 'مضيف بصيغة عنوان IP مباشر',
  // Risk tiers, scope, sources, VPN & warning confirmation
  'tier_SAFE': 'آمن',
  'tier_SUSPICIOUS': 'مشبوه',
  'tier_HIGH_RISK': 'عالي الخطورة',
  'tier_UNKNOWN': 'غير معروف',
  'tier_ERROR': 'خطأ',
  'scope_FULL_URL': 'رابط كامل',
  'scope_DOMAIN_ONLY': 'أدلة على مستوى النطاق فقط',
  'src_MANUAL_INPUT': 'فحص يدوي',
  'src_ANDROID_ACTION_SEND': 'رابط مشارَك (ACTION_SEND)',
  'src_ANDROID_ACTION_VIEW': 'طلب فتح رابط (ACTION_VIEW)',
  'src_LOCAL_VPN_DNS': 'مراقبة DNS عبر VPN المحلي',
  'src_LOCAL_VPN_SNI': 'مراقبة TLS SNI عبر VPN المحلي',
  'src_LOCAL_VPN_IP': 'عنوان وجهة عبر VPN المحلي',
  'src_QA_INTENT': 'إشارة اختبار QA',
  'vpn_DISCONNECTED': 'متوقف',
  'vpn_CONNECTING': 'جارٍ التشغيل...',
  'vpn_ACTIVE': 'نشط (حماية DNS محلياً)',
  'vpn_REVOKED': 'تم إلغاء الإذن',
  'vpn_ERROR': 'خطأ',
  'reason_URL_DOMAIN_INTEL_MATCH':
      'تطابق النطاق مع نطاق تصيّد معروف في قاعدة الاستخبارات المحلية.',
  'reason_URL_SHORTENER_UNEXPANDED':
      'تعذر التحقق الكامل من وجهة الرابط المختصر دون اتصال؛ راجعه قبل الفتح.',
  'reason_URL_ALLOWLIST_VERIFIED':
      'نطاق موثوق مدرج في القائمة المسموحة وبمؤشر خطورة منخفض.',
  'reason_URL_USER_BLOCKED_BACK':
      'اختار المستخدم الرجوع / الحظر — لم يتم فتح الوجهة.',
  'reason_URL_USER_CONFIRMED_CONTINUE':
      'أكّد المستخدم المتابعة صراحةً بعد الاطلاع على التحذير.',
  'reason_URL_BRAND_TYPOSQUAT':
      'رُصد تشابه احتيالي أو خطأ إملائي مقصود ينتحل علامة تجارية عبر نطاق غير رسمي.',
  'reason_URL_HOMOGLYPH_BRAND_SPOOF':
      'نطاق انتحال بصري (Homoglyph/Punycode) يقلد علامة تجارية موثوقة.',
  'reason_URL_UNSUPPORTED_SCHEME':
      'بروتوكول رابط غير مدعوم أو خطير تم حظره ومنع تنفيذه.',
  'reason_URL_ONLINE_MALICIOUS_CONFIRMED':
      'تأكيد خطورة الرابط عبر استخبارات التهديدات أو الفحص المعزول.',
  'reason_URL_MALICIOUS_CONFIRMED':
      'رُصدت مؤشرات خطورة خبيثة مؤكدة على هذا الرابط.',
  'reason_URL_REDIRECT_LOOP_OR_TRUNCATED':
      'رُصدت حلقة تحويل مشبوهة أو سلسلة تحويلات مفرطة.',
  'reason_URL_SUSPICIOUS_PRESERVED':
      'تم الإبقاء على الاشتباه المحلي رغم تعذر أو عدم حسم الفحص السحابي.',
  'reason_URL_SUSPICIOUS_SIGNALS':
      'رُصدت إشارات هيكلية أو سمعة مشبوهة؛ يلزم المراجعة قبل الفتح.',
  'reason_URL_HYBRID_ALLOWLIST_SAFE':
      'تم التحقق من أمان الرابط عبر القائمة المسموحة والفحص البعيد السليم.',
  'reason_URL_ONLINE_UNAVAILABLE_LOCAL_SAFE':
      'تطابق مع القائمة المسموحة محلياً مع تعذر إكمال الفحص السحابي.',
  'reason_URL_ONLINE_UNAVAILABLE_UNKNOWN':
      'الفحص السحابي غير متاح — تعذر التحقق من الرابط ولا يُعد آمناً.',
  'reason_URL_ONLINE_INCONCLUSIVE_UNKNOWN':
      'لم تُعد استخبارات التهديدات نتيجة حاسمة — غياب البلاغات لا يثبت الأمان.',
  'reason_URL_INSUFFICIENT_EVIDENCE_UNKNOWN':
      'أدلة التحقق غير كافية — الروابط غير المعروفة لا تُعد آمنة أبداً.',
  'urlDec_SAFE': 'آمن',
  'urlDec_SUSPICIOUS': 'مشبوه',
  'urlDec_MALICIOUS': 'خبيث',
  'urlDec_UNKNOWN': 'غير معروف',
  'online_not_checked': 'لم يُجرَ الفحص السحابي (محلي فقط)',
  'online_checked': 'اكتمل الفحص السحابي',
  'online_unavailable': 'الفحص السحابي غير متاح',
  'online_inconclusive': 'الفحص السحابي غير حاسم (لا تتوفر أدلة سمعة كافية)',
  'onlineInProgressNotice': 'جارٍ استكمال الفحص السحابي العميق دون حظر الواجهة...',
  'finalDecisionLabel': 'القرار النهائي',
  'localInspectionDoneLabel': 'اكتمل الفحص المحلي',
  'onlineInspectionLabel': 'حالة الفحص السحابي',
  'incompleteInspectionNotice': 'الفحص غير مكتمل — تم الإبقاء على حالة عدم اليقين.',
  'unknownNotSafeNotice':
      'تعذر التحقق من أمان هذا الرابط. التصنيف غير معروف لا يعني أنه آمن.',
  'confidenceSeparateLabel': 'درجة الثقة (منفصلة عن القرار)',
  'unestablishedConfidenceLabel': 'غير محددة',
  'riskReasonsTitle': 'تفاصيل أسباب الخطورة والمؤشرات',
  'impersonatedBrandLabel': 'العلامة التجارية المستهدفة',
  'warningScreenTitle': 'تأكيد أمان الرابط',
  'warningConfirmSubtitle':
      'راجع تفاصيل الرابط قبل المتابعة. الروابط عالية الخطورة محظورة افتراضياً.',
  'originalUrlLabel': 'الرابط الأصلي',
  'normalizedUrlLabel': 'الرابط بعد التطبيع',
  'finalDestinationLabel': 'الوجهة النهائية',
  'riskLevelLabel': 'مستوى الخطورة',
  'detectionSourceLabel': 'مصدر الرصد',
  'analysisScopeLabel': 'نطاق الفحص',
  'redirectAnalysisLabel': 'فحص التحويلات',
  'redirectCompleteLabel': 'مكتمل',
  'redirectIncompleteLabel': 'غير مكتمل / دون اتصال',
  'domainOnlyNotice':
      'أدلة نطاق فقط: مسار HTTPS المشفر ومعاملات الاستعلام غير مرئية ولم تُفحص.',
  'goBackBlockAction': 'الرجوع / حظر الرابط',
  'continueAnywayAction': 'المتابعة على أي حال',
  'openSafelyAction': 'مراجعة وفتح بأمان',
  'blockedCannotOpenNotice':
      'لا يمكن فتح الروابط التالفة أو ذات البروتوكول غير الآمن أو أهداف SSRF الداخلية خارجياً.',
  'urlProtectionTitle': 'الحماية الشاملة للروابط',
  'linkInterceptionLabel': 'اعتراض الروابط (المشاركة / الفتح بواسطة)',
  'localVpnLabel': 'حماية الشبكة المحلية (VPN)',
  'lastThreatLabel': 'آخر تهديد مرصود',
  'blockedCountLabel': 'الوجهات المحظورة',
  'warningCountLabel': 'التحذيرات الصادرة',
  'recentProtectionEventsTitle': 'أحدث أحداث الحماية',
  'noProtectionEventsLabel': 'لا توجد أحداث اعتراض روابط أو VPN مسجّلة حتى الآن.',
  'startProtectionAction': 'تشغيل الحماية',
  'stopProtectionAction': 'إيقاف الحماية',
  'privacyInfoAction': 'الخصوصية وحدود HTTPS',
  'vpnConsentTitle': 'موافقة VPN المحلي وإشعار الخصوصية',
  'vpnConsentWhy':
      '• سبب طلب إذن VPN: يتطلب نظام أندرويد موافقة VpnService الرسمية لفحص استعلامات نطاقات DNS محلياً دون صلاحيات الجذر.',
  'vpnConsentObserved':
      '• البيانات المرصودة: عنوان IP والمنفذ، واستعلامات DNS على UDP/53، واسم مضيف TLS SNI غير المشفر عند توفره.',
  'vpnConsentEncryptedLimit':
      '• حدود HTTPS: المسارات الكاملة لمعرف URL ومعاملات الاستعلام والمحتوى تبقى مشفرة تماماً — لا يقوم AEGIS-X أبداً بفك تشفير TLS أو تثبيت شهادة جذر.',
  'vpnConsentLocalProcessing':
      '• معالجة محلية: يتم التحليل محلياً على جهازك؛ ولا يتم إرسال سجل تصفحك الكامل إلى أي خادم.',
  'vpnConsentBackendNote':
      '• الخادم الاختياري: معطّل افتراضياً ولا يُستخدم إلا بموافقتك الصريحة.',
  'vpnAgreeAndStartAction': 'الموافقة وطلب إذن VPN من النظام',
  'cancelAction': 'إلغاء',
  'otherVpnConflictNotice':
      'تنبيه: يوجد تطبيق VPN آخر نشط حالياً؛ تشغيل حماية AEGIS-X سيستبدله أو يتعارض معه.',
  'vpnRevokedNotice': 'تم سحب إذن VPN المحلي من قِبل النظام أو تطبيق آخر.',
  'enabledLabel': 'مُفعّل',
  'disabledLabel': 'معطّل',
  'cloudUrlConsentTitle': 'الفحص السحابي لسمعة الروابط',
  'cloudUrlConsentSubtitle':
      'يرسل الرابط المُطبّع إلى خادم AEGIS-X للتحقق من قوائم التهديدات فقط دون جلب محتوى الصفحة المستهدفة.',
  'deepUrlConsentTitle': 'الفحص السحابي العميق المعزول (Sandbox)',
  'deepUrlConsentSubtitle':
      'يسمح للخادم بإجراء طلبات شبكة إضافية محدودة لتتبع التحويلات وفحص الترويسات ومؤشرات نماذج كلمات المرور أو الملفات التنفيذية دون تشغيلها. يتطلب تفعيل الفحص السحابي أولاً.',
};

class AegisStrings {
  const AegisStrings(this.locale, {this.useArabicIndicDigits = false});

  final AegisLocale locale;
  final bool useArabicIndicDigits;

  bool get isRtl => locale.isRtl;

  Map<String, String> get _table =>
      locale == AegisLocale.ar ? arStrings : enStrings;

  String tr(String key) => _table[key] ?? enStrings[key] ?? key;

  /// Isolates LTR runs (URLs, model IDs, numbers) cleanly inside RTL Arabic prose.
  String ltr(String text) => isRtl ? '\u2066$text\u2069' : text;

  static const Map<String, String> _arabicIndicMap = <String, String>{
    '0': '٠',
    '1': '١',
    '2': '٢',
    '3': '٣',
    '4': '٤',
    '5': '٥',
    '6': '٦',
    '7': '٧',
    '8': '٨',
    '9': '٩',
  };

  /// Formats numeric strings with optional Arabic-Indic digits while keeping LTR isolation.
  String fmtNum(num value, {int fractionDigits = 3}) {
    final String base = value.toStringAsFixed(fractionDigits);
    return fmtDigits(base);
  }

  String fmtDigits(String raw) {
    if (!useArabicIndicDigits || !isRtl) return ltr(raw);
    final StringBuffer sb = StringBuffer();
    for (int i = 0; i < raw.length; i++) {
      final String ch = raw[i];
      sb.write(_arabicIndicMap[ch] ?? ch);
    }
    return ltr(sb.toString());
  }

  String get appTitle => tr('appTitle');
  String get appSubtitle => tr('appSubtitle');
  String get navDashboard => tr('navDashboard');
  String get navVoice => tr('navVoice');
  String get navUrl => tr('navUrl');
  String get navTimeline => tr('navTimeline');
  String get navPrivacy => tr('navPrivacy');
  String get onboardingTitle => tr('onboardingTitle');
  String get onboardingBody => tr('onboardingBody');
  String get consentMicrophoneLabel => tr('consentMicrophoneLabel');
  String get consentCloudLabel => tr('consentCloudLabel');
  String get continueAction => tr('continueAction');
  String get modelAvailabilityTitle => tr('modelAvailabilityTitle');
  String get modelUnavailableNotice => tr('modelUnavailableNotice');
  String get noEvidenceYet => tr('noEvidenceYet');
  String get refreshBackendHealth => tr('refreshBackendHealth');
  String get backendLabel => tr('backendLabel');
  String get enrollmentTitle => tr('enrollmentTitle');
  String get verificationTitle => tr('verificationTitle');
  String get profileManageTitle => tr('profileManageTitle');
  String get deleteProfileAction => tr('deleteProfileAction');
  String get recordSampleAction => tr('recordSampleAction');
  String get grantMicPermissionAction => tr('grantMicPermissionAction');
  String get issueChallengeAction => tr('issueChallengeAction');
  String get stopAndEnrollAction => tr('stopAndEnrollAction');
  String get verifyOnDeviceAction => tr('verifyOnDeviceAction');
  String get financialActionSwitch => tr('financialActionSwitch');
  String get enrolledPrefix => tr('enrolledPrefix');
  String get encryptedLabel => tr('encryptedLabel');
  String get modelLabel => tr('modelLabel');
  String get spokenChallengePrefix => tr('spokenChallengePrefix');
  String get recordingActiveBanner => tr('recordingActiveBanner');
  String get speakerIdentityLabel => tr('speakerIdentityLabel');
  String get similarityLabel => tr('similarityLabel');
  String get antiSpoofLabel => tr('antiSpoofLabel');
  String get spoofScoreLabel => tr('spoofScoreLabel');
  String get livenessChallengeLabel => tr('livenessChallengeLabel');
  String get audioQualityLabel => tr('audioQualityLabel');
  String get speakerStateLabel => tr('speakerStateLabel');
  String get impersonationAssessmentLabel => tr('impersonationAssessmentLabel');
  String get scamTranscriptTitle => tr('scamTranscriptTitle');
  String get scamTranscriptHint => tr('scamTranscriptHint');
  String get analyzeTranscriptAction => tr('analyzeTranscriptAction');
  String get stepUpRequiredBanner => tr('stepUpRequiredBanner');
  String get completeStepUpAction => tr('completeStepUpAction');
  String get stepUpResultLabel => tr('stepUpResultLabel');
  String get urlScannerTitle => tr('urlScannerTitle');
  String get urlInputHint => tr('urlInputHint');
  String get inspectUrlAction => tr('inspectUrlAction');
  String get openLinkWarning => tr('openLinkWarning');
  String get statusLabel => tr('statusLabel');
  String get riskScoreLabel => tr('riskScoreLabel');
  String get explanationLabel => tr('explanationLabel');
  String get indicatorsLabel => tr('indicatorsLabel');
  String get fusionDecisionLabel => tr('fusionDecisionLabel');
  String get recommendedActionLabel => tr('recommendedActionLabel');
  String get timelineTitle => tr('timelineTitle');
  String get explanationTitle => tr('explanationTitle');
  String get refLabel => tr('refLabel');
  String get privacySettingsTitle => tr('privacySettingsTitle');
  String get platformLimitationsNote => tr('platformLimitationsNote');
  String get languageLabel => tr('languageLabel');
  String get arabicIndicDigitsLabel => tr('arabicIndicDigitsLabel');
  String get osLabel => tr('osLabel');
  String get screenProtectionLabel => tr('screenProtectionLabel');
  String get tapjackingProtectionLabel => tr('tapjackingProtectionLabel');
  String get osBiometricStepUpLabel => tr('osBiometricStepUpLabel');
  String get globalMicControlLabel => tr('globalMicControlLabel');
  String get crossAppOverlayLabel => tr('crossAppOverlayLabel');
  String get smsOtpHarvestingLabel => tr('smsOtpHarvestingLabel');
  String get warningScreenTitle => tr('warningScreenTitle');
  String get warningConfirmSubtitle => tr('warningConfirmSubtitle');
  String get originalUrlLabel => tr('originalUrlLabel');
  String get normalizedUrlLabel => tr('normalizedUrlLabel');
  String get finalDestinationLabel => tr('finalDestinationLabel');
  String get riskLevelTitleLabel => tr('riskLevelLabel');
  String get detectionSourceLabel => tr('detectionSourceLabel');
  String get analysisScopeLabel => tr('analysisScopeLabel');
  String get redirectAnalysisLabel => tr('redirectAnalysisLabel');
  String get redirectCompleteLabel => tr('redirectCompleteLabel');
  String get redirectIncompleteLabel => tr('redirectIncompleteLabel');
  String get domainOnlyNotice => tr('domainOnlyNotice');
  String get goBackBlockAction => tr('goBackBlockAction');
  String get continueAnywayAction => tr('continueAnywayAction');
  String get openSafelyAction => tr('openSafelyAction');
  String get blockedCannotOpenNotice => tr('blockedCannotOpenNotice');
  String get urlProtectionTitle => tr('urlProtectionTitle');
  String get linkInterceptionLabel => tr('linkInterceptionLabel');
  String get localVpnLabel => tr('localVpnLabel');
  String get lastThreatLabel => tr('lastThreatLabel');
  String get blockedCountLabel => tr('blockedCountLabel');
  String get warningCountLabel => tr('warningCountLabel');
  String get recentProtectionEventsTitle => tr('recentProtectionEventsTitle');
  String get noProtectionEventsLabel => tr('noProtectionEventsLabel');
  String get startProtectionAction => tr('startProtectionAction');
  String get stopProtectionAction => tr('stopProtectionAction');
  String get privacyInfoAction => tr('privacyInfoAction');
  String get vpnConsentTitle => tr('vpnConsentTitle');
  String get vpnConsentWhy => tr('vpnConsentWhy');
  String get vpnConsentObserved => tr('vpnConsentObserved');
  String get vpnConsentEncryptedLimit => tr('vpnConsentEncryptedLimit');
  String get vpnConsentLocalProcessing => tr('vpnConsentLocalProcessing');
  String get vpnConsentBackendNote => tr('vpnConsentBackendNote');
  String get vpnAgreeAndStartAction => tr('vpnAgreeAndStartAction');
  String get cancelAction => tr('cancelAction');
  String get otherVpnConflictNotice => tr('otherVpnConflictNotice');
  String get vpnRevokedNotice => tr('vpnRevokedNotice');
  String get enabledLabel => tr('enabledLabel');
  String get disabledLabel => tr('disabledLabel');

  String boolText(bool value) => tr(value ? 'yesLabel' : 'noLabel');

  String urlTierLabel(UrlRiskTier tier) => tr('tier_${tier.wireValue}');

  String analysisScopeLabelFor(UrlAnalysisScope scope) =>
      tr('scope_${scope.wireValue}');

  String detectionSourceLabelFor(UrlDetectionSource src) =>
      tr('src_${src.wireValue}');

  String vpnStatusLabel(VpnProtectionStatus st) => tr('vpn_${st.wireValue}');

  String statusLabelFor(EventStatus status) =>
      tr('status_${status.wireValue}');

  String statusWireLabel(String wire) =>
      _table['status_${wire.toUpperCase()}'] ?? tr('status_UNKNOWN');

  String riskLevelLabel(RiskLevel level) => tr('risk_${level.wireValue}');

  String actionLabel(RecommendedAction action) =>
      tr('action_${action.wireValue}');

  String eventTypeLabel(EventType type) => tr('event_${type.wireValue}');

  String qualityLabel(QualityStatus quality) =>
      tr('quality_${quality.wireValue}');

  String capabilityLabel(PlatformCapabilityAvailability cap) =>
      tr('cap_${cap.name}');

  String stepUpStatusLabel(StepUpAuthStatus status) =>
      tr('stepup_${status.wireValue}');

  String get riskReasonsTitle => tr('riskReasonsTitle');
  String get impersonatedBrandLabel => tr('impersonatedBrandLabel');
  String get finalDecisionLabel => tr('finalDecisionLabel');
  String get localInspectionDoneLabel => tr('localInspectionDoneLabel');
  String get onlineInspectionLabel => tr('onlineInspectionLabel');
  String get cloudUrlConsentTitle => tr('cloudUrlConsentTitle');
  String get cloudUrlConsentSubtitle => tr('cloudUrlConsentSubtitle');
  String get deepUrlConsentTitle => tr('deepUrlConsentTitle');
  String get deepUrlConsentSubtitle => tr('deepUrlConsentSubtitle');
  String get incompleteInspectionNotice => tr('incompleteInspectionNotice');
  String get unknownNotSafeNotice => tr('unknownNotSafeNotice');
  String get confidenceSeparateLabel => tr('confidenceSeparateLabel');
  String get unestablishedConfidenceLabel => tr('unestablishedConfidenceLabel');
  String get onlineInProgressNotice => tr('onlineInProgressNotice');

  String urlDecisionLabel(UrlDecisionState decision) =>
      tr('urlDec_${decision.wireValue}');

  String onlineStatusLabel(UrlInspectionReport report) {
    if (report.isOnlineInspectionInProgress) {
      return onlineInProgressNotice;
    }
    return tr('online_${report.onlineStatus.wireValue}');
  }

  String indicatorLabel(String code) {
    if (code.startsWith('BRAND_LOOKALIKE:')) {
      final String brand = code.substring('BRAND_LOOKALIKE:'.length);
      return isRtl
          ? 'انتحال مظهر العلامة التجارية (${ltr(brand)})'
          : 'Brand lookalike: ${ltr(brand)}';
    }
    if (code.startsWith('EXECUTABLE_URL_SUFFIX:')) {
      final String ext = code.substring('EXECUTABLE_URL_SUFFIX:'.length);
      return isRtl
          ? 'ملف تنفيذي قابل للتشغيل (${ltr(ext)})'
          : 'Executable payload suffix (${ltr(ext)})';
    }
    if (code.startsWith('THREAT_INTEL_MALICIOUS:')) {
      final String src = code.substring('THREAT_INTEL_MALICIOUS:'.length);
      return isRtl
          ? 'تطابق قائمة الحظر (${ltr(src)})'
          : 'Threat intelligence match (${ltr(src)})';
    }
    return _table['ind_$code'] ?? tr('ind_SUSPICIOUS_LEXICAL_TOKENS');
  }

  String backendHealthHeader(String schemaVersion, String status) =>
      '$backendLabel (${ltr(schemaVersion)}): ${status.toLowerCase() == 'ok' ? (isRtl ? 'سليم' : 'ok') : statusWireLabel(status)}';

  String formatUrlExplanation(UrlInspectionReport report) {
    final String key = 'reason_${report.reasonCode}';
    final String base =
        _table[key] ?? tr('reason_BACKEND_UNKNOWN_FALLBACK');
    final Object? rawScore = report.reasonParams['score'] ?? report.riskScore;
    final Object? rawThr = report.reasonParams['threshold'];
    final Object? rawModel = report.reasonParams['model'];
    final Object? rawBrand = report.reasonParams['brand'];
    if (report.reasonCode == 'URL_BRAND_TYPOSQUAT' ||
        report.reasonCode == 'URL_HOMOGLYPH_BRAND_SPOOF' ||
        report.reasonCode == 'URL_ML_FLAGGED' ||
        report.reasonCode == 'URL_ML_UNVERIFIED' ||
        report.reasonCode == 'URL_SHORTENER_UNEXPANDED' ||
        report.reasonCode == 'URL_DOMAIN_INTEL_MATCH' ||
        report.reasonCode == 'URL_ONLINE_MALICIOUS_CONFIRMED' ||
        report.reasonCode == 'URL_MALICIOUS_CONFIRMED' ||
        report.reasonCode == 'URL_REDIRECT_LOOP_OR_TRUNCATED' ||
        report.reasonCode == 'URL_SUSPICIOUS_PRESERVED' ||
        report.reasonCode == 'URL_SUSPICIOUS_SIGNALS' ||
        report.reasonCode == 'URL_ONLINE_UNAVAILABLE_UNKNOWN' ||
        report.reasonCode == 'URL_ONLINE_INCONCLUSIVE_UNKNOWN' ||
        report.reasonCode == 'URL_INSUFFICIENT_EVIDENCE_UNKNOWN') {
      final List<String> parts = <String>[base];
      if (rawBrand != null && rawBrand.toString().isNotEmpty) {
        parts.add('$impersonatedBrandLabel: ${ltr(rawBrand.toString())}.');
      }
      if (rawModel != null) parts.add('$modelLabel: ${ltr(rawModel.toString())}');
      if (rawScore is num) {
        final String scoreTxt = fmtNum(rawScore, fractionDigits: 3);
        if (rawThr is num) {
          parts.add('($scoreTxt / ${fmtNum(rawThr, fractionDigits: 3)})');
        } else {
          parts.add('($scoreTxt)');
        }
      }
      return parts.join(' ');
    }
    return base;
  }

  String formatVoiceExplanation(VoiceAnalysisReport report) {
    final String key = 'reason_${report.reasonCode}';
    return _table[key] ?? tr('reason_BACKEND_UNKNOWN_FALLBACK');
  }

  String formatFusionDecision(FusionDecision decision) {
    if (decision.reasonCode == 'FUSION_NO_EVENTS') {
      return tr('reason_FUSION_NO_EVENTS');
    }
    if (decision.reasonCode == 'FUSION_UNSCORED_ONLY') {
      return tr('reason_FUSION_UNSCORED_ONLY');
    }
    final String lvl = riskLevelLabel(decision.riskLevel);
    final String scoreTxt = decision.aggregatedRiskScore != null
        ? fmtNum(decision.aggregatedRiskScore!, fractionDigits: 3)
        : ltr('—');
    final Object? count = decision.reasonParams['signalCount'] ?? decision.contributions.length;
    final bool missingLive = decision.reasonParams['missingLiveness'] == true ||
        decision.contributions.any(
          (SignalContribution c) =>
              c.eventType == EventType.challengeLiveness &&
              c.status == EventStatus.unavailable,
        );
    final String base = isRtl
        ? '$lvl ($riskScoreLabel: $scoreTxt، إشارات: ${fmtDigits(count.toString())})'
        : '$lvl (score=$scoreTxt, signals=$count)';
    if (missingLive) {
      return '$base — ${tr('reason_FUSION_MISSING_LIVENESS_NOTE')}';
    }
    return base;
  }

  String formatVoiceStatus(String? statusCode, {Map<String, Object?> params = const <String, Object?>{}}) {
    if (statusCode == null) return '';
    final String key = 'status_$statusCode';
    if (_table.containsKey(key)) return _table[key]!;
    final String rKey = 'reason_$statusCode';
    if (_table.containsKey(rKey)) return _table[rKey]!;
    return tr('reason_BACKEND_UNKNOWN_FALLBACK');
  }
}
