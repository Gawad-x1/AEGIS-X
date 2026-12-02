import 'dart:convert';
import 'dart:io';

import '../../lib/domain/models/fusion_decision.dart';
import '../../lib/domain/models/security_event.dart';

void _expect(bool condition, String message) {
  if (!condition) {
    throw StateError('Assertion failed: $message');
  }
}

void main() {
  final File fixtureFile = File(
    '${Directory.current.path}/contracts/fixtures/events_parity_v1.json',
  );
  final File fallbackFixtureFile = File(
    '${Directory.current.path}/../../contracts/fixtures/events_parity_v1.json',
  );
  final File targetFile = fixtureFile.existsSync()
      ? fixtureFile
      : fallbackFixtureFile;

  _expect(targetFile.existsSync(), 'Parity fixture file must exist.');

  final Map<String, dynamic> fixture =
      jsonDecode(targetFile.readAsStringSync()) as Map<String, dynamic>;
  final List<dynamic> eventsJson = fixture['events'] as List<dynamic>;
  _expect(eventsJson.length == 4, 'Expected 4 parity fixture events.');

  for (final dynamic item in eventsJson) {
    final Map<String, dynamic> raw = item as Map<String, dynamic>;
    final SecurityEvent event = SecurityEvent.fromJson(raw);
    final Map<String, Object?> roundTrip = event.toJson();

    _expect(roundTrip['event_id'] == raw['event_id'], 'event_id mismatch');
    _expect(
      roundTrip['schema_version'] == SecurityEventContract.schemaVersion,
      'schema_version mismatch',
    );
    _expect(
      roundTrip['event_type'] == raw['event_type'],
      'event_type mismatch',
    );
    _expect(roundTrip['status'] == raw['status'], 'status mismatch');
    _expect(
      roundTrip['quality_status'] == raw['quality_status'],
      'quality_status mismatch',
    );
  }

  // Verify privacy guard rejects prohibited attribute keys
  bool privacyRejected = false;
  try {
    SecurityEvent(
      eventId: 'evt-bad-privacy',
      eventType: EventType.speakerVerification,
      sourceModule: 'ecapa_tdnn',
      eventTimeUtc: DateTime.utc(2026, 11, 26, 10, 0, 0),
      ingestTimeUtc: DateTime.utc(2026, 11, 26, 10, 0, 1),
      confidence: 0.9,
      riskScore: 0.1,
      modelVersion: 'ecapa-v1',
      status: EventStatus.match,
      qualityStatus: QualityStatus.ok,
      evidenceReference: 'ref-bad',
      privacyClassification: PrivacyClassification.pseudonymizedRisk,
      attributes: const <String, Object?>{'raw_audio': 'base64...'},
    );
  } on FormatException {
    privacyRejected = true;
  }
  _expect(privacyRejected, 'Prohibited raw_audio attribute must be rejected.');

  // Verify MODEL_UNAVAILABLE cannot carry fabricated scores
  bool scoreRejected = false;
  try {
    SecurityEvent(
      eventId: 'evt-bad-score',
      eventType: EventType.audioAntiSpoof,
      sourceModule: 'aasist',
      eventTimeUtc: DateTime.utc(2026, 11, 26, 10, 0, 0),
      ingestTimeUtc: DateTime.utc(2026, 11, 26, 10, 0, 1),
      confidence: 0.99,
      riskScore: 0.01,
      modelVersion: 'unavailable',
      status: EventStatus.modelUnavailable,
      qualityStatus: QualityStatus.unknown,
      evidenceReference: 'ref-unavail',
      privacyClassification: PrivacyClassification.internalMetadata,
    );
  } on FormatException {
    scoreRejected = true;
  }
  _expect(scoreRejected, 'MODEL_UNAVAILABLE must reject fabricated scores.');

  // Verify FusionDecision round-trip serialization
  final FusionDecision decision = FusionDecision(
    decisionId: 'dec-001',
    correlationId: 'corr-001',
    evaluatedAtUtc: DateTime.utc(2026, 11, 26, 10, 0, 15),
    windowStartUtc: DateTime.utc(2026, 11, 26, 9, 55, 15),
    windowEndUtc: DateTime.utc(2026, 11, 26, 10, 0, 15),
    riskLevel: RiskLevel.critical,
    aggregatedRiskScore: 0.92,
    calibrationVersion: 'baseline-cal-1.0.0',
    thresholdSource: 'initial-policy-placeholder-not-dataset-calibrated',
    modelDisclaimer: 'Deterministic interpretable baseline; not GAT/ML.',
    recommendedAction: RecommendedAction.requireStepUpAuth,
    contributions: const <SignalContribution>[
      SignalContribution(
        eventId: 'evt-spoof-002',
        eventType: EventType.audioAntiSpoof,
        sourceModule: 'aasist',
        status: EventStatus.spoofSuspected,
        riskScore: 0.93,
        weightApplied: 0.55,
        evidenceReference: 'spoof-ev-002',
      ),
    ],
    uncertainties: const <String>['LIVENESS_NOT_PRESENT'],
    explanationSummary: 'High spoof suspicion and malicious URL detected.',
    eventIdsUsed: const <String>['evt-spoof-002'],
  );

  final FusionDecision decodedDecision = FusionDecision.fromJson(
    decision.toJson(),
  );
  _expect(
    decodedDecision.riskLevel == RiskLevel.critical,
    'FusionDecision riskLevel mismatch',
  );
  _expect(
    decodedDecision.recommendedAction == RecommendedAction.requireStepUpAuth,
    'FusionDecision recommendedAction mismatch',
  );

  stdout.writeln(
    'DART_CONTRACT_PARITY_OK: 4 fixture events + invariants passed.',
  );
}
