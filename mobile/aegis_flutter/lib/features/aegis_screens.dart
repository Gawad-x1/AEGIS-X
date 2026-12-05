import 'dart:async';

import 'package:flutter/material.dart';

import '../application/aegis_app_state.dart';
import '../core/l10n/app_localizations.dart';
import '../core/platform/aegis_platform_bridge.dart';
import '../data/repositories/backend_api_client.dart';
import '../domain/models/fusion_decision.dart';
import '../domain/models/security_event.dart';
import '../domain/repositories/aegis_repositories.dart';

/// Shared design tokens for AEGIS-X Material 3 screens (AX-704).
class AegisTheme {
  const AegisTheme._();

  static ThemeData buildLight() => ThemeData(
    useMaterial3: true,
    colorSchemeSeed: const Color(0xFF0B4F6C),
    brightness: Brightness.light,
  );

  static ThemeData buildDark() => ThemeData(
    useMaterial3: true,
    colorSchemeSeed: const Color(0xFF145C9E),
    brightness: Brightness.dark,
  );
}

/// 1. Onboarding and Explicit Consent Screen (AX-705).
class OnboardingConsentScreen extends StatefulWidget {
  const OnboardingConsentScreen({
    super.key,
    required this.state,
    required this.onComplete,
  });

  final AegisAppState state;
  final VoidCallback onComplete;

  @override
  State<OnboardingConsentScreen> createState() =>
      _OnboardingConsentScreenState();
}

class _OnboardingConsentScreenState extends State<OnboardingConsentScreen> {
  bool _voiceConsent = false;
  bool _cloudConsent = false;

  @override
  Widget build(BuildContext context) {
    final AegisStrings s = widget.state.strings;
    return Scaffold(
      appBar: AppBar(title: Text(s.onboardingTitle)),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(s.onboardingBody, style: Theme.of(context).textTheme.bodyLarge),
            const SizedBox(height: 16),
            SwitchListTile(
              title: Text(s.consentMicrophoneLabel),
              value: _voiceConsent,
              onChanged: (bool v) => setState(() => _voiceConsent = v),
            ),
            SwitchListTile(
              title: Text(s.consentCloudLabel),
              value: _cloudConsent,
              onChanged: (bool v) => setState(() => _cloudConsent = v),
            ),
            const SizedBox(height: 16),
            FilledButton(
              onPressed: () async {
                await widget.state.completeOnboarding(
                  voiceConsent: _voiceConsent,
                  cloudConsent: _cloudConsent,
                );
                widget.onComplete();
              },
              child: Text(s.continueAction),
            ),
          ],
        ),
      ),
    );
  }
}

/// 2 & 11. Security Dashboard + Model Diagnostics Screen (AX-706).
class SecurityDashboardScreen extends StatefulWidget {
  const SecurityDashboardScreen({super.key, required this.state});

  final AegisAppState state;

  @override
  State<SecurityDashboardScreen> createState() =>
      _SecurityDashboardScreenState();
}

class _SecurityDashboardScreenState extends State<SecurityDashboardScreen> {
  @override
  Widget build(BuildContext context) {
    final AegisStrings s = widget.state.strings;
    final FusionDecision? decision = widget.state.latestDecision;
    final BackendHealthStatus? health = widget.state.backendHealth;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  s.navDashboard,
                  style: Theme.of(context).textTheme.titleLarge,
                ),
                const SizedBox(height: 8),
                Text(
                  decision == null
                      ? s.noEvidenceYet
                      : s.formatFusionDecision(decision),
                ),
                if (decision != null) ...<Widget>[
                  const SizedBox(height: 6),
                  Text(
                    '${s.recommendedActionLabel}: ${s.actionLabel(decision.recommendedAction)}',
                    style: Theme.of(context).textTheme.bodyMedium,
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  s.modelAvailabilityTitle,
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 8),
                if (health == null || !health.allAvailable)
                  Text(s.modelUnavailableNotice),
                if (health != null) ...<Widget>[
                  const SizedBox(height: 8),
                  Text(s.backendHealthHeader(health.schemaVersion, health.status)),
                  for (final MapEntry<String, String> entry
                      in health.models.entries)
                    Row(
                      children: <Widget>[
                        Icon(
                          entry.value == 'AVAILABLE'
                              ? Icons.check_circle_outline
                              : Icons.warning_amber_rounded,
                          size: 18,
                          color: entry.value == 'AVAILABLE'
                              ? Colors.green
                              : Theme.of(context).colorScheme.error,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            '${s.ltr(entry.key)}: ${s.statusWireLabel(entry.value)}',
                          ),
                        ),
                      ],
                    ),
                ],
                if (widget.state.lastVoiceReport != null) ...<Widget>[
                  const SizedBox(height: 8),
                  for (final MapEntry<String, String> entry
                      in widget.state.lastVoiceReport!.modelVersions.entries)
                    Text('${s.ltr(entry.key)}: ${s.ltr(entry.value)}'),
                ],
                if (widget.state.backendApiClient != null) ...<Widget>[
                  const SizedBox(height: 12),
                  OutlinedButton.icon(
                    onPressed: () async {
                      await widget.state.refreshDiagnostics();
                      if (mounted) setState(() {});
                    },
                    icon: const Icon(Icons.refresh),
                    label: Text(s.refreshBackendHealth),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}

/// 3, 4, 5, 6. Voice Enrollment, Verification, Anti-Spoof Result & Profile Management (AX-707 / AX-708).
class VoiceSecurityScreen extends StatefulWidget {
  const VoiceSecurityScreen({super.key, required this.state});

  final AegisAppState state;

  @override
  State<VoiceSecurityScreen> createState() => _VoiceSecurityScreenState();
}

class _VoiceSecurityScreenState extends State<VoiceSecurityScreen> {
  StreamSubscription<MicStreamSample>? _micSub;
  final TextEditingController _transcriptController = TextEditingController();
  bool _busy = false;
  bool _financialAction = true;

  @override
  void initState() {
    super.initState();
    _micSub = widget.state.platformBridge.micTelemetryStream().listen((
      MicStreamSample sample,
    ) {
      if (!mounted) return;
      setState(() {
        widget.state.liveMicRms = sample.rms;
        widget.state.liveMicElapsedMs = sample.elapsedMs;
      });
    });
  }

  @override
  void dispose() {
    _micSub?.cancel();
    _transcriptController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AegisStrings s = widget.state.strings;
    final VoiceAnalysisReport? report = widget.state.lastVoiceReport;
    final VoiceProfileSummary? profile = widget.state.enrolledProfile;
    final BackendChallenge? ch = widget.state.activeChallenge;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Text(s.enrollmentTitle, style: Theme.of(context).textTheme.titleLarge),
        const SizedBox(height: 8),
        Text(
          widget.state.canEnrollVoice
              ? s.recordSampleAction
              : s.consentMicrophoneLabel,
        ),
        const SizedBox(height: 12),
        if (!widget.state.microphonePermissionGranted)
          OutlinedButton.icon(
            onPressed: widget.state.voiceConsentGranted && !_busy
                ? () async {
                    await widget.state.requestMicrophonePermission();
                    if (mounted) setState(() {});
                  }
                : null,
            icon: const Icon(Icons.mic),
            label: Text(s.grantMicPermissionAction),
          ),
        if (profile != null)
          Card(
            child: ListTile(
              leading: const Icon(Icons.verified_user),
              title: Text('${s.enrolledPrefix}: ${s.ltr(profile.profileId)}'),
              subtitle: Text(
                '${s.encryptedLabel}: ${s.boolText(profile.encryptedAtRest)} | ${s.modelLabel}: ${s.ltr(profile.modelVersion)}',
              ),
            ),
          ),
        if (ch != null)
          Card(
            color: Theme.of(context).colorScheme.secondaryContainer,
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    '${s.spokenChallengePrefix} (${s.ltr(ch.language.toUpperCase())}):',
                    style: Theme.of(context).textTheme.labelLarge,
                  ),
                  const SizedBox(height: 4),
                  Text(ch.phrase, style: Theme.of(context).textTheme.titleMedium),
                ],
              ),
            ),
          ),
        if (widget.state.isRecordingSession) ...<Widget>[
          const SizedBox(height: 8),
          Card(
            color: Theme.of(context).colorScheme.errorContainer,
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    '${s.recordingActiveBanner} (${s.fmtNum(widget.state.liveMicElapsedMs / 1000.0, fractionDigits: 1)}s)',
                    style: const TextStyle(fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 8),
                  LinearProgressIndicator(
                    value: (widget.state.liveMicRms * 5.0).clamp(0.05, 1.0),
                  ),
                ],
              ),
            ),
          ),
        ],
        SwitchListTile(
          title: Text(s.financialActionSwitch),
          value: _financialAction,
          onChanged: (bool v) => setState(() => _financialAction = v),
        ),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            OutlinedButton.icon(
              onPressed: !_busy && widget.state.backendApiClient != null
                  ? () async {
                      setState(() => _busy = true);
                      await widget.state.issueVoiceChallenge();
                      if (mounted) setState(() => _busy = false);
                    }
                  : null,
              icon: const Icon(Icons.record_voice_over),
              label: Text(s.issueChallengeAction),
            ),
            FilledButton.icon(
              onPressed: widget.state.canEnrollVoice &&
                      !widget.state.isRecordingSession &&
                      !_busy
                  ? () async {
                      await widget.state.startVisibleRecording();
                      if (mounted) setState(() {});
                    }
                  : null,
              icon: const Icon(Icons.fiber_manual_record),
              label: Text(s.recordSampleAction),
            ),
            FilledButton.tonal(
              onPressed: widget.state.isRecordingSession && !_busy
                  ? () async {
                      setState(() => _busy = true);
                      await widget.state.stopRecordingAndEnroll();
                      if (mounted) setState(() => _busy = false);
                    }
                  : null,
              child: Text(s.stopAndEnrollAction),
            ),
            FilledButton(
              onPressed: widget.state.isRecordingSession &&
                      profile != null &&
                      !_busy
                  ? () async {
                      setState(() => _busy = true);
                      await widget.state.stopRecordingAndVerify(
                        financialAction: _financialAction,
                      );
                      if (mounted) setState(() => _busy = false);
                    }
                  : null,
              child: Text(s.verificationTitle),
            ),
            OutlinedButton.icon(
              onPressed: widget.state.isRecordingSession && !_busy
                  ? () async {
                      setState(() => _busy = true);
                      await widget.state.stopRecordingAndVerify(
                        financialAction: _financialAction,
                        forceOnDevice: true,
                      );
                      if (mounted) setState(() => _busy = false);
                    }
                  : null,
              icon: const Icon(Icons.memory),
              label: Text(s.verifyOnDeviceAction),
            ),
          ],
        ),
        if (widget.state.lastVoiceStatusMessage != null) ...<Widget>[
          const SizedBox(height: 8),
          Text(widget.state.lastVoiceStatusMessage!),
        ],
        const SizedBox(height: 16),
        if (report != null)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    '${s.speakerIdentityLabel}: ${s.statusLabelFor(report.speakerStatus)}',
                  ),
                  if (report.speakerSimilarity != null)
                    Text(
                      '${s.similarityLabel}: ${s.fmtNum(report.speakerSimilarity!, fractionDigits: 4)}',
                    ),
                  Text(
                    '${s.antiSpoofLabel}: ${s.statusLabelFor(report.spoofStatus)}',
                  ),
                  if (report.spoofScore != null)
                    Text(
                      '${s.spoofScoreLabel}: ${s.fmtNum(report.spoofScore!, fractionDigits: 4)}',
                    ),
                  Text(
                    '${s.livenessChallengeLabel}: ${s.statusLabelFor(report.livenessStatus)}',
                  ),
                  Text(
                    '${s.audioQualityLabel}: ${s.qualityLabel(report.qualityStatus)}',
                  ),
                  if (report.speakerState != null)
                    Text(
                      '${s.speakerStateLabel}: ${s.ltr(report.speakerState!)}',
                    ),
                  if (report.impersonationAssessment != null)
                    Text(
                      '${s.impersonationAssessmentLabel}: ${s.ltr(report.impersonationAssessment!)}',
                    ),
                  if (report.qualityDetails != null)
                    Text(
                      '${s.fmtNum(report.qualityDetails!.durationSeconds, fractionDigits: 2)}s | '
                      'clip=${s.fmtNum(report.qualityDetails!.clippingRatio * 100, fractionDigits: 1)}% | '
                      'silence=${s.fmtNum(report.qualityDetails!.silenceRatio * 100, fractionDigits: 1)}%'
                      '${report.qualityDetails!.snrDb != null ? ' | SNR=${s.fmtNum(report.qualityDetails!.snrDb!, fractionDigits: 1)}dB' : ''}',
                    ),
                  const SizedBox(height: 8),
                  Text(s.formatVoiceExplanation(report)),
                  if (report.stepUpRequired) ...<Widget>[
                    const SizedBox(height: 8),
                    Text(
                      s.stepUpRequiredBanner,
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                    const SizedBox(height: 8),
                    FilledButton.icon(
                      onPressed: () async {
                        await widget.state.performBiometricStepUp();
                        if (mounted) setState(() {});
                      },
                      icon: const Icon(Icons.fingerprint),
                      label: Text(s.completeStepUpAction),
                    ),
                    if (widget.state.lastStepUpResponse != null)
                      Text(
                        '${s.stepUpResultLabel}: ${s.stepUpStatusLabel(widget.state.lastStepUpResponse!.status)}',
                      ),
                  ],
                ],
              ),
            ),
          ),
        if (widget.state.latestDecision != null) ...<Widget>[
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    s.fusionDecisionLabel,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  const SizedBox(height: 4),
                  Text(s.formatFusionDecision(widget.state.latestDecision!)),
                  Text(
                    '${s.recommendedActionLabel}: ${s.actionLabel(widget.state.latestDecision!.recommendedAction)}',
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  s.scamTranscriptTitle,
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _transcriptController,
                  maxLines: 2,
                  decoration: InputDecoration(
                    border: const OutlineInputBorder(),
                    hintText: s.scamTranscriptHint,
                  ),
                ),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  onPressed: !_busy
                      ? () async {
                          final String txt = _transcriptController.text.trim();
                          if (txt.isEmpty) return;
                          setState(() => _busy = true);
                          await widget.state.analyzeVoiceTranscriptIndicators(txt);
                          if (mounted) setState(() => _busy = false);
                        }
                      : null,
                  icon: const Icon(Icons.translate),
                  label: Text(s.analyzeTranscriptAction),
                ),
                if (widget.state.lastScamLanguageSummary != null) ...<Widget>[
                  const SizedBox(height: 8),
                  Text(
                    '${s.statusLabel}: ${widget.state.lastScamLanguageSummary!.severity} '
                    '(${s.fmtNum(widget.state.lastScamLanguageSummary!.riskScore, fractionDigits: 2)})',
                    style: const TextStyle(fontWeight: FontWeight.bold),
                  ),
                  Text(widget.state.lastScamLanguageSummary!.summary),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        OutlinedButton(
          onPressed: () async {
            await widget.state.deleteAllLocalData();
            if (mounted) setState(() {});
          },
          child: Text(s.deleteProfileAction),
        ),
      ],
    );
  }
}

/// 7. URL Scanner and Explanation Screen (AX-709).
class UrlScannerScreen extends StatefulWidget {
  const UrlScannerScreen({super.key, required this.state});

  final AegisAppState state;

  @override
  State<UrlScannerScreen> createState() => _UrlScannerScreenState();
}

class _UrlScannerScreenState extends State<UrlScannerScreen> {
  final TextEditingController _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AegisStrings s = widget.state.strings;
    final UrlInspectionReport? report = widget.state.lastUrlReport;
    final FusionDecision? decision = widget.state.latestDecision;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Text(s.urlScannerTitle, style: Theme.of(context).textTheme.titleLarge),
        const SizedBox(height: 8),
        Text(s.openLinkWarning),
        const SizedBox(height: 12),
        Directionality(
          textDirection: TextDirection.ltr,
          child: TextField(
            controller: _controller,
            decoration: InputDecoration(
              border: const OutlineInputBorder(),
              hintText: s.urlInputHint,
              hintTextDirection:
                  s.isRtl ? TextDirection.rtl : TextDirection.ltr,
            ),
          ),
        ),
        const SizedBox(height: 12),
        FilledButton(
          onPressed: () async {
            await widget.state.inspectUrlLocally(
              _controller.text,
              onPreliminaryReport: (_) {
                if (mounted) setState(() {});
              },
            );
            if (mounted) setState(() {});
          },
          child: Text(s.inspectUrlAction),
        ),
        if (report != null) ...<Widget>[
          const SizedBox(height: 10),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text('${s.statusLabel}: ${s.statusLabelFor(report.status)}'),
                  const SizedBox(height: 6),
                  _UrlHybridSummaryBanner(report: report, strings: s),
                  const SizedBox(height: 6),
                  Text(
                    '${s.riskLevelTitleLabel}: ${s.urlTierLabel(report.riskTier)} (${s.analysisScopeLabelFor(report.analysisScope)})',
                  ),
                  if (report.canonicalUrl.isNotEmpty)
                    Text(s.ltr(report.canonicalUrl)),
                  if (report.riskScore != null)
                    Text(
                      '${s.riskScoreLabel}: ${s.fmtNum(report.riskScore!, fractionDigits: 3)}',
                    ),
                  Text(
                    '${s.confidenceSeparateLabel}: ${report.confidence != null ? s.fmtNum(report.confidence!, fractionDigits: 3) : s.unestablishedConfidenceLabel}',
                  ),
                  const SizedBox(height: 4),
                  Text('${s.explanationLabel}: ${s.formatUrlExplanation(report)}'),
                  if (report.indicators.isNotEmpty) ...<Widget>[
                    const SizedBox(height: 8),
                    Text('${s.indicatorsLabel}:'),
                    const SizedBox(height: 4),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: <Widget>[
                        for (final String ind in report.indicators)
                          Chip(label: Text(s.indicatorLabel(ind))),
                      ],
                    ),
                  ],
                  const SizedBox(height: 10),
                  FilledButton.tonalIcon(
                    onPressed: () {
                      widget.state.pendingConfirmationReport = report;
                      Navigator.of(context).push(
                        MaterialPageRoute<void>(
                          builder: (_) => Directionality(
                            textDirection: s.isRtl ? TextDirection.rtl : TextDirection.ltr,
                            child: UrlConfirmationScreen(
                              state: widget.state,
                              onResolved: () {
                                Navigator.of(context).pop();
                                if (mounted) setState(() {});
                              },
                            ),
                          ),
                        ),
                      );
                    },
                    icon: const Icon(Icons.open_in_new),
                    label: Text(s.openSafelyAction),
                  ),
                ],
              ),
            ),
          ),
        ],
        if (decision != null) ...<Widget>[
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    s.fusionDecisionLabel,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  const SizedBox(height: 4),
                  Text(s.formatFusionDecision(decision)),
                  Text(
                    '${s.recommendedActionLabel}: ${s.actionLabel(decision.recommendedAction)}',
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        UrlProtectionSection(
          state: widget.state,
          onStateChanged: () {
            if (mounted) setState(() {});
          },
        ),
      ],
    );
  }
}

/// System-wide URL Protection control & telemetry section (Link Interception + Local VpnService).
class UrlProtectionSection extends StatelessWidget {
  const UrlProtectionSection({
    super.key,
    required this.state,
    required this.onStateChanged,
  });

  final AegisAppState state;
  final VoidCallback onStateChanged;

  Future<void> _showConsentDialog(BuildContext context, {required bool startAfter}) async {
    final AegisStrings s = state.strings;
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext ctx) => Directionality(
        textDirection: s.isRtl ? TextDirection.rtl : TextDirection.ltr,
        child: AlertDialog(
          title: Text(s.vpnConsentTitle),
          content: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Text(s.vpnConsentWhy),
                const SizedBox(height: 8),
                Text(s.vpnConsentObserved),
                const SizedBox(height: 8),
                Text(s.vpnConsentEncryptedLimit),
                const SizedBox(height: 8),
                Text(s.vpnConsentLocalProcessing),
                const SizedBox(height: 8),
                Text(s.vpnConsentBackendNote),
              ],
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(s.cancelAction),
            ),
            if (startAfter)
              FilledButton(
                onPressed: () => Navigator.of(ctx).pop(true),
                child: Text(s.vpnAgreeAndStartAction),
              ),
          ],
        ),
      ),
    );
    if (confirmed == true) {
      state.vpnConsentExplained = true;
      await state.startLocalVpnProtection();
      onStateChanged();
    }
  }

  @override
  Widget build(BuildContext context) {
    final AegisStrings s = state.strings;
    final VpnStatusPayload vpn = state.vpnStatus;
    final bool vpnActive = vpn.status == VpnProtectionStatus.active ||
        vpn.status == VpnProtectionStatus.connecting;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                const Icon(Icons.vpn_lock),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    s.urlProtectionTitle,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(s.linkInterceptionLabel),
              subtitle: Text(
                state.linkInterceptionEnabled ? s.enabledLabel : s.disabledLabel,
              ),
              value: state.linkInterceptionEnabled,
              onChanged: (bool val) {
                state.linkInterceptionEnabled = val;
                onStateChanged();
              },
            ),
            Text('${s.localVpnLabel}: ${s.vpnStatusLabel(vpn.status)}'),
            Text(
              '${s.blockedCountLabel}: ${s.fmtDigits((state.blockedDestinationsCount + vpn.blockedCount).toString())} | '
              '${s.warningCountLabel}: ${s.fmtDigits((state.warningDestinationsCount + vpn.warningCount).toString())}',
            ),
            if ((state.lastDetectedThreatTarget ?? vpn.lastThreatDomain) != null)
              Text(
                '${s.lastThreatLabel}: ${s.ltr((state.lastDetectedThreatTarget ?? vpn.lastThreatDomain)!)}',
              ),
            if (vpn.otherVpnActive) ...<Widget>[
              const SizedBox(height: 6),
              Text(
                s.otherVpnConflictNotice,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ],
            if (vpn.status == VpnProtectionStatus.revoked) ...<Widget>[
              const SizedBox(height: 6),
              Text(
                s.vpnRevokedNotice,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ],
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: <Widget>[
                if (!vpnActive)
                  FilledButton.icon(
                    onPressed: () => _showConsentDialog(context, startAfter: true),
                    icon: const Icon(Icons.shield),
                    label: Text(s.startProtectionAction),
                  )
                else
                  FilledButton.tonalIcon(
                    onPressed: () async {
                      await state.stopLocalVpnProtection();
                      onStateChanged();
                    },
                    icon: const Icon(Icons.stop_circle_outlined),
                    label: Text(s.stopProtectionAction),
                  ),
                OutlinedButton.icon(
                  onPressed: () => _showConsentDialog(context, startAfter: false),
                  icon: const Icon(Icons.privacy_tip_outlined),
                  label: Text(s.privacyInfoAction),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text(
              s.recentProtectionEventsTitle,
              style: Theme.of(context).textTheme.titleSmall,
            ),
            const SizedBox(height: 4),
            if (state.protectionEvents.isEmpty)
              Text(s.noProtectionEventsLabel)
            else
              for (final UrlProtectionEvent ev in state.protectionEvents.take(5))
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 2),
                  child: Text(
                    '• ${s.urlTierLabel(ev.riskTier)} (${s.analysisScopeLabelFor(ev.analysisScope)}) — ${s.detectionSourceLabelFor(ev.source)}: ${s.ltr(ev.target)}',
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
          ],
        ),
      ),
    );
  }
}

/// Reusable Hybrid URL decision & stage disclosure card enforcing `UNKNOWN != SAFE` styling.
class _UrlHybridSummaryBanner extends StatelessWidget {
  const _UrlHybridSummaryBanner({
    required this.report,
    required this.strings,
  });

  final UrlInspectionReport report;
  final AegisStrings strings;

  @override
  Widget build(BuildContext context) {
    final ColorScheme scheme = Theme.of(context).colorScheme;
    final bool isIncomplete = !report.redirectAnalysisComplete ||
        report.onlineStatus == OnlineInspectionStatus.unavailable ||
        report.onlineStatus == OnlineInspectionStatus.inconclusive ||
        (report.onlineStatus == OnlineInspectionStatus.notChecked &&
            report.decision == UrlDecisionState.unknown);
    final bool verifiedSafeDisplay =
        report.decision == UrlDecisionState.safe &&
            !report.isOnlineInspectionInProgress &&
            report.onlineStatus != OnlineInspectionStatus.unavailable &&
            report.onlineStatus != OnlineInspectionStatus.inconclusive;

    // Never display green SAFE styling or "SAFE" when decision is UNKNOWN or online check is pending/unavailable/inconclusive.
    final Color bgColor;
    final IconData iconData;
    final String finalDecisionText;
    if (report.isOnlineInspectionInProgress &&
        report.decision == UrlDecisionState.safe) {
      bgColor = scheme.surfaceContainerHighest;
      iconData = Icons.help_outline;
      finalDecisionText =
          '${strings.finalDecisionLabel}: ${strings.onlineInProgressNotice}';
    } else {
      switch (report.decision) {
        case UrlDecisionState.safe:
          bgColor = verifiedSafeDisplay
              ? Colors.teal.withValues(alpha: 0.14)
              : scheme.surfaceContainerHighest;
          iconData = verifiedSafeDisplay
              ? Icons.verified_user_outlined
              : Icons.help_outline;
          finalDecisionText = verifiedSafeDisplay
              ? '${strings.finalDecisionLabel}: ${strings.urlDecisionLabel(report.decision)}'
              : '${strings.finalDecisionLabel}: ${strings.urlDecisionLabel(UrlDecisionState.unknown)}';
        case UrlDecisionState.suspicious:
          bgColor = scheme.secondaryContainer;
          iconData = Icons.warning_amber_rounded;
          finalDecisionText =
              '${strings.finalDecisionLabel}: ${strings.urlDecisionLabel(report.decision)}';
        case UrlDecisionState.malicious:
          bgColor = scheme.errorContainer;
          iconData = Icons.gpp_bad_outlined;
          finalDecisionText =
              '${strings.finalDecisionLabel}: ${strings.urlDecisionLabel(report.decision)}';
        case UrlDecisionState.unknown:
          bgColor = scheme.surfaceContainerHighest;
          iconData = Icons.help_outline;
          finalDecisionText =
              '${strings.finalDecisionLabel}: ${strings.urlDecisionLabel(report.decision)}';
      }
    }

    final String onlineDecisionSuffix =
        (!report.isOnlineInspectionInProgress && report.onlineDecision != null)
            ? ' (${strings.urlDecisionLabel(report.onlineDecision!)})'
            : '';

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: bgColor,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(iconData, size: 20),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  finalDecisionText,
                  style: Theme.of(context).textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
              ),
            ],
          ),
          if (report.localInspectionComplete)
            Text(
              '• ${strings.localInspectionDoneLabel} (${strings.urlDecisionLabel(report.localDecision)})',
            ),
          Text(
            '• ${strings.onlineInspectionLabel}: ${strings.onlineStatusLabel(report)}$onlineDecisionSuffix',
          ),
          if (isIncomplete && !report.isOnlineInspectionInProgress)
            Text(
              '• ${strings.incompleteInspectionNotice}',
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
          if (report.decision == UrlDecisionState.unknown)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                strings.unknownNotSafeNotice,
                style: TextStyle(
                  fontWeight: FontWeight.w600,
                  color: scheme.onSurface,
                ),
              ),
            ),
        ],
      ),
    );
  }
}

/// Dedicated CONFIRM Warning & Link Confirmation Screen (default action: Go Back / Block).
class UrlConfirmationScreen extends StatelessWidget {
  const UrlConfirmationScreen({
    super.key,
    required this.state,
    required this.onResolved,
    this.onLocaleToggled,
  });

  final AegisAppState state;
  final VoidCallback onResolved;
  final VoidCallback? onLocaleToggled;

  @override
  Widget build(BuildContext context) {
    final AegisStrings s = state.strings;
    final UrlInspectionReport? report =
        state.pendingConfirmationReport ?? state.lastUrlReport;

    if (report == null) {
      return Scaffold(
        appBar: AppBar(title: Text(s.warningScreenTitle)),
        body: Center(
          child: FilledButton(
            onPressed: onResolved,
            child: Text(s.goBackBlockAction),
          ),
        ),
      );
    }

    final bool highOrBlocked = report.riskTier == UrlRiskTier.highRisk ||
        report.riskTier == UrlRiskTier.error ||
        report.status == EventStatus.blocked ||
        report.status == EventStatus.malicious;
    final bool hardBlockedCannotOpen = report.riskTier == UrlRiskTier.error ||
        report.status == EventStatus.blocked ||
        report.canonicalUrl.isEmpty;

    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (bool didPop, Object? _) async {
        if (didPop) return;
        // Dismiss / back gesture defaults to Go Back / Block — never Continue Anyway.
        await state.confirmPendingUrlAction(UrlConfirmationAction.goBackBlocked);
        onResolved();
      },
      child: Scaffold(
        appBar: AppBar(
          title: Text(s.warningScreenTitle),
          automaticallyImplyLeading: false,
          actions: <Widget>[
            if (onLocaleToggled != null)
              IconButton(
                onPressed: onLocaleToggled,
                icon: const Icon(Icons.translate),
                tooltip: s.languageLabel,
              ),
          ],
        ),
        body: ListView(
          padding: const EdgeInsets.all(16),
          children: <Widget>[
            Card(
              color: highOrBlocked
                  ? Theme.of(context).colorScheme.errorContainer
                  : Theme.of(context).colorScheme.secondaryContainer,
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Icon(
                          highOrBlocked
                              ? Icons.gpp_bad_outlined
                              : Icons.warning_amber_rounded,
                          size: 28,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            '${s.riskLevelTitleLabel}: ${s.urlTierLabel(report.riskTier)} (${s.statusLabelFor(report.status)})',
                            style: Theme.of(context).textTheme.titleMedium,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Text(s.warningConfirmSubtitle),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const SizedBox(height: 12),
                    _UrlHybridSummaryBanner(report: report, strings: s),
                    const SizedBox(height: 10),
                    Text(
                      '${s.confidenceSeparateLabel}: ${report.confidence != null ? s.fmtNum(report.confidence!, fractionDigits: 3) : s.unestablishedConfidenceLabel}',
                    ),
                    const Divider(height: 18),
                    Text(
                      '${s.originalUrlLabel}: ${s.ltr(report.originalUrl.isNotEmpty ? report.originalUrl : report.canonicalUrl)}',
                    ),
                    const SizedBox(height: 6),
                    Text(
                      '${s.normalizedUrlLabel}: ${s.ltr(report.canonicalUrl.isNotEmpty ? report.canonicalUrl : '—')}',
                    ),
                    const SizedBox(height: 6),
                    Text(
                      '${s.finalDestinationLabel}: ${s.ltr(report.finalUrl.isNotEmpty ? report.finalUrl : '—')}',
                    ),
                    const Divider(height: 18),
                    Text(
                      '${s.detectionSourceLabel}: ${s.detectionSourceLabelFor(report.detectionSource)}',
                    ),
                    Text(
                      '${s.analysisScopeLabel}: ${s.analysisScopeLabelFor(report.analysisScope)}',
                    ),
                    Text(
                      '${s.redirectAnalysisLabel}: ${report.redirectAnalysisComplete ? s.redirectCompleteLabel : s.redirectIncompleteLabel}',
                    ),
                    if (report.riskScore != null)
                      Text(
                        '${s.riskScoreLabel}: ${s.fmtNum(report.riskScore!, fractionDigits: 3)}',
                      ),
                    if (report.analysisScope == UrlAnalysisScope.domainOnly) ...<Widget>[
                      const SizedBox(height: 8),
                      Text(
                        s.domainOnlyNotice,
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                    ],
                    const SizedBox(height: 8),
                    Text('${s.explanationLabel}: ${s.formatUrlExplanation(report)}'),
                    if (report.reasonParams['brand'] != null &&
                        report.reasonParams['brand'].toString().isNotEmpty) ...<Widget>[
                      const SizedBox(height: 6),
                      Text(
                        '${s.impersonatedBrandLabel}: ${s.ltr(report.reasonParams['brand'].toString())}',
                        style: TextStyle(
                          fontWeight: FontWeight.w600,
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    ],
                    if (report.indicators.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 10),
                      Text(
                        s.riskReasonsTitle,
                        style: Theme.of(context).textTheme.titleSmall,
                      ),
                      const SizedBox(height: 4),
                      for (final String ind in report.indicators)
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 2),
                          child: Text('• ${s.indicatorLabel(ind)}'),
                        ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 6,
                        runSpacing: 6,
                        children: <Widget>[
                          for (final String ind in report.indicators)
                            Chip(label: Text(s.indicatorLabel(ind))),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ],
        ),
        bottomNavigationBar: SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 16),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                if (hardBlockedCannotOpen) ...<Widget>[
                  Text(
                    s.blockedCannotOpenNotice,
                    style: TextStyle(color: Theme.of(context).colorScheme.error),
                  ),
                  const SizedBox(height: 8),
                ],
                FilledButton.icon(
                  onPressed: () async {
                    await state.confirmPendingUrlAction(
                      UrlConfirmationAction.goBackBlocked,
                    );
                    onResolved();
                  },
                  icon: const Icon(Icons.block),
                  label: Text(s.goBackBlockAction),
                ),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  onPressed: hardBlockedCannotOpen
                      ? null
                      : () async {
                          await state.confirmPendingUrlAction(
                            UrlConfirmationAction.continueAnyway,
                          );
                          onResolved();
                        },
                  icon: const Icon(Icons.open_in_browser),
                  label: Text(s.continueAnywayAction),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// 8 & 9. Threat Timeline and Risk Explanation Screen (AX-710).
class ThreatTimelineScreen extends StatelessWidget {
  const ThreatTimelineScreen({super.key, required this.state});

  final AegisAppState state;

  @override
  Widget build(BuildContext context) {
    final AegisStrings s = state.strings;
    final List<SecurityEvent> events = state.timelineEvents;
    final FusionDecision? decision = state.latestDecision;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Text(s.timelineTitle, style: Theme.of(context).textTheme.titleLarge),
        const SizedBox(height: 8),
        Text(
          s.explanationTitle,
          style: Theme.of(context).textTheme.titleMedium,
        ),
        const SizedBox(height: 8),
        if (decision != null)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(s.formatFusionDecision(decision)),
                  Text(
                    '${s.recommendedActionLabel}: ${s.actionLabel(decision.recommendedAction)}',
                  ),
                ],
              ),
            ),
          ),
        if (events.isEmpty) Text(s.noEvidenceYet),
        for (final SecurityEvent ev in events)
          Card(
            child: ListTile(
              title: Text(
                '${s.eventTypeLabel(ev.eventType)} — ${s.statusLabelFor(ev.status)}',
              ),
              subtitle: Text(
                '${s.ltr(ev.sourceModule)} | ${s.refLabel}=${s.ltr(ev.evidenceReference)} | ${s.ltr(ev.eventTimeUtc.toIso8601String())}',
              ),
            ),
          ),
      ],
    );
  }
}

/// 10. Privacy, Permissions, OS Capability Matrix & Settings Screen (AX-711 / AX-807).
class PrivacySettingsScreen extends StatefulWidget {
  const PrivacySettingsScreen({
    super.key,
    required this.state,
    required this.onLocaleToggled,
    this.onArabicIndicToggled,
    this.onConsentChanged,
  });

  final AegisAppState state;
  final VoidCallback onLocaleToggled;
  final ValueChanged<bool>? onArabicIndicToggled;
  final VoidCallback? onConsentChanged;

  @override
  State<PrivacySettingsScreen> createState() => _PrivacySettingsScreenState();
}

class _PrivacySettingsScreenState extends State<PrivacySettingsScreen> {
  @override
  Widget build(BuildContext context) {
    final AegisStrings s = widget.state.strings;
    final PlatformCapabilityMatrix? caps = widget.state.platformCapabilities;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Text(
          s.privacySettingsTitle,
          style: Theme.of(context).textTheme.titleLarge,
        ),
        const SizedBox(height: 8),
        Text(s.platformLimitationsNote),
        const SizedBox(height: 12),
        ListTile(
          title: Text('${s.languageLabel}: ${widget.state.locale.displayName}'),
          trailing: OutlinedButton(
            onPressed: widget.onLocaleToggled,
            child: Text(
              widget.state.locale == AegisLocale.en
                  ? 'العربية (RTL)'
                  : 'English (LTR)',
            ),
          ),
        ),
        SwitchListTile(
          title: Text(s.arabicIndicDigitsLabel),
          value: widget.state.useArabicIndicDigits,
          onChanged: widget.onArabicIndicToggled,
        ),
        const Divider(),
        SwitchListTile(
          title: Text(s.cloudUrlConsentTitle),
          subtitle: Text(s.cloudUrlConsentSubtitle),
          value: widget.state.cloudAnalysisConsent,
          onChanged: (bool enabled) async {
            await widget.state.setCloudAnalysisConsent(enabled);
            if (mounted) setState(() {});
            widget.onConsentChanged?.call();
          },
        ),
        SwitchListTile(
          title: Text(s.deepUrlConsentTitle),
          subtitle: Text(s.deepUrlConsentSubtitle),
          value: widget.state.canRunDeepUrlInspection,
          onChanged: widget.state.cloudAnalysisConsent
              ? (bool enabled) async {
                  await widget.state.setDeepUrlInspectionConsent(enabled);
                  if (mounted) setState(() {});
                  widget.onConsentChanged?.call();
                }
              : null,
        ),
        if (caps != null) ...<Widget>[
          const Divider(),
          Text('${s.osLabel}: ${s.ltr(caps.platformName)}'),
          Text(
            '${s.screenProtectionLabel}: ${s.capabilityLabel(caps.screenProtection)}',
          ),
          Text(
            '${s.tapjackingProtectionLabel}: ${s.capabilityLabel(caps.tapjackingProtection)}',
          ),
          Text(
            '${s.osBiometricStepUpLabel}: ${s.capabilityLabel(caps.osBiometricStepUp)}',
          ),
          Text(
            '${s.globalMicControlLabel}: ${s.capabilityLabel(caps.globalMicControl)}',
          ),
          Text(
            '${s.crossAppOverlayLabel}: ${s.capabilityLabel(caps.crossAppOverlayRemoval)}',
          ),
          Text(
            '${s.smsOtpHarvestingLabel}: ${s.capabilityLabel(caps.smsOtpHarvesting)}',
          ),
        ],
        const SizedBox(height: 16),
        FilledButton.tonal(
          onPressed: () async => widget.state.deleteAllLocalData(),
          child: Text(s.deleteProfileAction),
        ),
      ],
    );
  }
}
