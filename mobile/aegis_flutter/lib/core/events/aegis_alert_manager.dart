import 'dart:collection';

import '../../domain/models/fusion_decision.dart';
import '../../domain/models/security_event.dart';
import 'aegis_clock.dart';

enum AlertSeverity {
  informational('INFORMATIONAL', 0),
  low('LOW', 1),
  medium('MEDIUM', 2),
  high('HIGH', 3),
  critical('CRITICAL', 4);

  const AlertSeverity(this.wireValue, this.rank);
  final String wireValue;
  final int rank;

  static AlertSeverity fromRiskLevel(RiskLevel level) {
    switch (level) {
      case RiskLevel.insufficientEvidence:
        return AlertSeverity.informational;
      case RiskLevel.low:
        return AlertSeverity.low;
      case RiskLevel.medium:
        return AlertSeverity.medium;
      case RiskLevel.high:
        return AlertSeverity.high;
      case RiskLevel.critical:
        return AlertSeverity.critical;
    }
  }

  static AlertSeverity fromEvent(SecurityEvent event) {
    final double score = event.riskScore ?? 0.0;
    switch (event.status) {
      case EventStatus.blocked:
      case EventStatus.malicious:
      case EventStatus.spoofSuspected:
        return score >= 0.85 ? AlertSeverity.critical : AlertSeverity.high;
      case EventStatus.nonMatch:
      case EventStatus.suspicious:
      case EventStatus.failed:
        return score >= 0.65 ? AlertSeverity.high : AlertSeverity.medium;
      case EventStatus.unknown:
      case EventStatus.uncertain:
      case EventStatus.modelUnavailable:
        return score >= 0.35 ? AlertSeverity.medium : AlertSeverity.informational;
      default:
        return AlertSeverity.low;
    }
  }
}

enum AlertLifecycleState {
  newAlert('NEW'),
  active('ACTIVE'),
  cooldownSuppressed('COOLDOWN_SUPPRESSED'),
  escalated('ESCALATED'),
  dismissed('DISMISSED'),
  expired('EXPIRED');

  const AlertLifecycleState(this.wireValue);
  final String wireValue;
}

class AegisAlertRecord {
  const AegisAlertRecord({
    required this.alertKey,
    required this.groupKey,
    required this.severity,
    required this.state,
    required this.sourceModule,
    required this.eventType,
    required this.lastDecisionOrEventId,
    required this.firstTriggeredUtc,
    required this.lastUpdatedUtc,
    this.lastNotifiedUtc,
    this.suppressedCount = 0,
    required this.eventIds,
    required this.reasonCode,
    required this.explanationSummary,
  });

  final String alertKey;
  final String groupKey;
  final AlertSeverity severity;
  final AlertLifecycleState state;
  final String sourceModule;
  final EventType eventType;
  final String lastDecisionOrEventId;
  final DateTime firstTriggeredUtc;
  final DateTime lastUpdatedUtc;
  final DateTime? lastNotifiedUtc;
  final int suppressedCount;
  final List<String> eventIds;
  final String reasonCode;
  final String explanationSummary;

  bool get isActiveForDisplay =>
      state != AlertLifecycleState.dismissed &&
      state != AlertLifecycleState.expired &&
      severity.rank >= AlertSeverity.medium.rank;

  AegisAlertRecord copyWith({
    AlertSeverity? severity,
    AlertLifecycleState? state,
    String? lastDecisionOrEventId,
    DateTime? lastUpdatedUtc,
    DateTime? lastNotifiedUtc,
    int? suppressedCount,
    List<String>? eventIds,
    String? reasonCode,
    String? explanationSummary,
  }) =>
      AegisAlertRecord(
        alertKey: alertKey,
        groupKey: groupKey,
        severity: severity ?? this.severity,
        state: state ?? this.state,
        sourceModule: sourceModule,
        eventType: eventType,
        lastDecisionOrEventId:
            lastDecisionOrEventId ?? this.lastDecisionOrEventId,
        firstTriggeredUtc: firstTriggeredUtc,
        lastUpdatedUtc: lastUpdatedUtc ?? this.lastUpdatedUtc,
        lastNotifiedUtc: lastNotifiedUtc ?? this.lastNotifiedUtc,
        suppressedCount: suppressedCount ?? this.suppressedCount,
        eventIds: eventIds ?? this.eventIds,
        reasonCode: reasonCode ?? this.reasonCode,
        explanationSummary: explanationSummary ?? this.explanationSummary,
      );
}

class AlertTransitionResult {
  const AlertTransitionResult({
    required this.record,
    required this.shouldNotifyUser,
    required this.reason,
  });

  final AegisAlertRecord record;
  final bool shouldNotifyUser;
  final String reason;
}

/// Unified AlertManager supporting immediate alerts, fusion alerts, grouping, cooldown, and dismissal tracking.
class AegisAlertManager {
  AegisAlertManager({
    this.cooldown = const Duration(seconds: 120),
    this.expiration = const Duration(seconds: 900),
    this.maxAlerts = 100,
    AegisClock? clock,
  }) : _clock = clock ?? const SystemAegisClock();

  final Duration cooldown;
  final Duration expiration;
  final int maxAlerts;
  final AegisClock _clock;

  final LinkedHashMap<String, AegisAlertRecord> _alerts =
      LinkedHashMap<String, AegisAlertRecord>();

  AlertTransitionResult processEvent(SecurityEvent event) {
    final AlertSeverity sev = AlertSeverity.fromEvent(event);
    final String corr = (event.correlationId != null &&
            event.correlationId!.trim().isNotEmpty)
        ? event.correlationId!.trim()
        : 'ev:${event.eventType.wireValue}:${event.sourceModule}';
    final String groupKey = '${event.modality.wireValue}:${event.status.wireValue}';
    return _transition(
      alertKey: corr,
      groupKey: groupKey,
      incomingSeverity: sev,
      sourceModule: event.sourceModule,
      eventType: event.eventType,
      idRef: event.eventId,
      nowUtc: event.ingestTimeUtc.toUtc(),
      reasonCode: 'ALERT_${event.eventType.wireValue}_${event.status.wireValue}',
      explanation:
          'Immediate ${sev.wireValue} alert from ${event.sourceModule} (${event.status.wireValue}).',
      isFusionDecision: false,
    );
  }

  AlertTransitionResult processDecision(FusionDecision decision) {
    final AlertSeverity sev = AlertSeverity.fromRiskLevel(decision.riskLevel);
    final String key = (decision.correlationId != null &&
            decision.correlationId!.trim().isNotEmpty)
        ? decision.correlationId!.trim()
        : '__global__';
    final EventType primaryType = decision.contributions.isNotEmpty
        ? decision.contributions.first.eventType
        : EventType.systemDiagnostic;
    final String primarySource = decision.contributions.isNotEmpty
        ? decision.contributions.first.sourceModule
        : 'fusion_engine';
    return _transition(
      alertKey: key,
      groupKey: 'FUSION:${decision.riskLevel.wireValue}',
      incomingSeverity: sev,
      sourceModule: primarySource,
      eventType: primaryType,
      idRef: decision.decisionId,
      nowUtc: decision.evaluatedAtUtc.toUtc(),
      reasonCode: decision.reasonCode,
      explanation: decision.explanationSummary,
      isFusionDecision: true,
    );
  }

  AegisAlertRecord? dismiss(String alertKey) {
    final AegisAlertRecord? existing = _alerts[alertKey];
    if (existing == null || existing.state == AlertLifecycleState.expired) {
      return existing;
    }
    final AegisAlertRecord updated = existing.copyWith(
      state: AlertLifecycleState.dismissed,
      lastUpdatedUtc: _clock.nowUtc(),
    );
    _alerts[alertKey] = updated;
    return updated;
  }

  List<String> expireStale() {
    final DateTime now = _clock.nowUtc();
    final List<String> expired = <String>[];
    for (final String k in _alerts.keys.toList()) {
      final AegisAlertRecord rec = _alerts[k]!;
      if (rec.state != AlertLifecycleState.expired &&
          !now.subtract(expiration).isBefore(rec.lastUpdatedUtc)) {
        _alerts[k] = rec.copyWith(
          state: AlertLifecycleState.expired,
          lastUpdatedUtc: now,
        );
        expired.add(k);
      }
    }
    return expired;
  }

  List<AegisAlertRecord> listAlerts({bool activeOnly = false}) {
    final List<AegisAlertRecord> values = _alerts.values
        .where((AegisAlertRecord r) => !activeOnly || r.isActiveForDisplay)
        .toList()
      ..sort(
        (AegisAlertRecord a, AegisAlertRecord b) =>
            b.lastUpdatedUtc.compareTo(a.lastUpdatedUtc),
      );
    return List<AegisAlertRecord>.unmodifiable(values);
  }

  Map<String, List<AegisAlertRecord>> groupedActiveAlerts() {
    final Map<String, List<AegisAlertRecord>> groups =
        <String, List<AegisAlertRecord>>{};
    for (final AegisAlertRecord rec in listAlerts(activeOnly: true)) {
      groups.putIfAbsent(rec.groupKey, () => <AegisAlertRecord>[]).add(rec);
    }
    return groups;
  }

  AegisAlertRecord? getAlert(String alertKey) => _alerts[alertKey];

  void clear() => _alerts.clear();

  AlertTransitionResult _transition({
    required String alertKey,
    required String groupKey,
    required AlertSeverity incomingSeverity,
    required String sourceModule,
    required EventType eventType,
    required String idRef,
    required DateTime nowUtc,
    required String reasonCode,
    required String explanation,
    required bool isFusionDecision,
  }) {
    AegisAlertRecord? existing = _alerts[alertKey];
    if (existing != null &&
        !nowUtc.subtract(expiration).isBefore(existing.lastUpdatedUtc)) {
      existing = existing.copyWith(
        state: AlertLifecycleState.expired,
        lastUpdatedUtc: nowUtc,
      );
      _alerts[alertKey] = existing;
    }

    if (incomingSeverity.rank < AlertSeverity.medium.rank) {
      if (existing == null || existing.state == AlertLifecycleState.expired) {
        final AegisAlertRecord infoRec = AegisAlertRecord(
          alertKey: alertKey,
          groupKey: groupKey,
          severity: incomingSeverity,
          state: AlertLifecycleState.expired,
          sourceModule: sourceModule,
          eventType: eventType,
          lastDecisionOrEventId: idRef,
          firstTriggeredUtc: nowUtc,
          lastUpdatedUtc: nowUtc,
          eventIds: <String>[idRef],
          reasonCode: reasonCode,
          explanationSummary: explanation,
        );
        _putBounded(alertKey, infoRec);
        return AlertTransitionResult(
          record: infoRec,
          shouldNotifyUser: false,
          reason: 'Severity below alert threshold; no notification emitted.',
        );
      }
      final bool sameProducer =
          existing.eventType == eventType && existing.sourceModule == sourceModule;
      if (!isFusionDecision && !sameProducer) {
        return AlertTransitionResult(
          record: existing,
          shouldNotifyUser: false,
          reason: 'Lower-severity peer signal ignored; active alert retained.',
        );
      }
      final AegisAlertRecord resolved = existing.copyWith(
        severity: incomingSeverity,
        state: AlertLifecycleState.expired,
        lastDecisionOrEventId: idRef,
        lastUpdatedUtc: nowUtc,
        reasonCode: reasonCode,
        explanationSummary: explanation,
      );
      _putBounded(alertKey, resolved);
      return AlertTransitionResult(
        record: resolved,
        shouldNotifyUser: false,
        reason: 'Risk resolved below alert threshold; alert expired.',
      );
    }

    if (existing == null || existing.state == AlertLifecycleState.expired) {
      final AegisAlertRecord fresh = AegisAlertRecord(
        alertKey: alertKey,
        groupKey: groupKey,
        severity: incomingSeverity,
        state: AlertLifecycleState.newAlert,
        sourceModule: sourceModule,
        eventType: eventType,
        lastDecisionOrEventId: idRef,
        firstTriggeredUtc: nowUtc,
        lastUpdatedUtc: nowUtc,
        lastNotifiedUtc: nowUtc,
        eventIds: <String>[idRef],
        reasonCode: reasonCode,
        explanationSummary: explanation,
      );
      _putBounded(alertKey, fresh);
      return AlertTransitionResult(
        record: fresh,
        shouldNotifyUser: true,
        reason: 'New ${incomingSeverity.wireValue} alert triggered.',
      );
    }

    final List<String> mergedIds = existing.eventIds.contains(idRef)
        ? existing.eventIds
        : <String>[...existing.eventIds, idRef];

    // Escalation strictly overrides cooldown and prior dismissal.
    if (incomingSeverity.rank > existing.severity.rank) {
      final AegisAlertRecord escalated = existing.copyWith(
        severity: incomingSeverity,
        state: AlertLifecycleState.escalated,
        lastDecisionOrEventId: idRef,
        lastUpdatedUtc: nowUtc,
        lastNotifiedUtc: nowUtc,
        eventIds: mergedIds,
        reasonCode: reasonCode,
        explanationSummary: explanation,
      );
      _putBounded(alertKey, escalated);
      return AlertTransitionResult(
        record: escalated,
        shouldNotifyUser: true,
        reason: 'Alert escalated from ${existing.severity.wireValue} to ${incomingSeverity.wireValue}.',
      );
    }

    // Immediate window evaluation right after processEvent should correlate cleanly without marking suppressed.
    if (isFusionDecision &&
        existing.state == AlertLifecycleState.newAlert &&
        incomingSeverity == existing.severity &&
        nowUtc.difference(existing.lastUpdatedUtc).inSeconds.abs() <= 2) {
      final AegisAlertRecord correlated = existing.copyWith(
        lastDecisionOrEventId: idRef,
        lastUpdatedUtc: nowUtc,
        eventIds: mergedIds,
        reasonCode: reasonCode,
        explanationSummary: explanation,
      );
      _putBounded(alertKey, correlated);
      return AlertTransitionResult(
        record: correlated,
        shouldNotifyUser: false,
        reason: 'Correlated fusion decision matched active immediate alert.',
      );
    }

    if (existing.state == AlertLifecycleState.dismissed) {
      final bool withinCooldown = existing.lastNotifiedUtc != null &&
          nowUtc.difference(existing.lastUpdatedUtc) < cooldown;
      if (withinCooldown) {
        final AegisAlertRecord kept = existing.copyWith(
          lastDecisionOrEventId: idRef,
          lastUpdatedUtc: nowUtc,
          suppressedCount: existing.suppressedCount + 1,
          eventIds: mergedIds,
        );
        _putBounded(alertKey, kept);
        return AlertTransitionResult(
          record: kept,
          shouldNotifyUser: false,
          reason: 'Alert remains dismissed within cooldown.',
        );
      }
      final AegisAlertRecord reopened = existing.copyWith(
        severity: incomingSeverity,
        state: AlertLifecycleState.active,
        lastDecisionOrEventId: idRef,
        lastUpdatedUtc: nowUtc,
        lastNotifiedUtc: nowUtc,
        eventIds: mergedIds,
        reasonCode: reasonCode,
        explanationSummary: explanation,
      );
      _putBounded(alertKey, reopened);
      return AlertTransitionResult(
        record: reopened,
        shouldNotifyUser: true,
        reason: 'Alert reactivated after cooldown elapsed.',
      );
    }

    final bool inCooldown = existing.lastNotifiedUtc != null &&
        nowUtc.difference(existing.lastNotifiedUtc!) < cooldown;
    if (inCooldown) {
      final AegisAlertRecord suppressed = existing.copyWith(
        state: AlertLifecycleState.cooldownSuppressed,
        lastDecisionOrEventId: idRef,
        lastUpdatedUtc: nowUtc,
        suppressedCount: existing.suppressedCount + 1,
        eventIds: mergedIds,
      );
      _putBounded(alertKey, suppressed);
      return AlertTransitionResult(
        record: suppressed,
        shouldNotifyUser: false,
        reason: 'Repeated alert suppressed within cooldown window.',
      );
    }

    final AegisAlertRecord active = existing.copyWith(
      severity: incomingSeverity,
      state: AlertLifecycleState.active,
      lastDecisionOrEventId: idRef,
      lastUpdatedUtc: nowUtc,
      lastNotifiedUtc: nowUtc,
      eventIds: mergedIds,
      reasonCode: reasonCode,
      explanationSummary: explanation,
    );
    _putBounded(alertKey, active);
    return AlertTransitionResult(
      record: active,
      shouldNotifyUser: true,
      reason: 'Cooldown elapsed; re-notifying active risk.',
    );
  }

  void _putBounded(String key, AegisAlertRecord record) {
    while (_alerts.length >= maxAlerts && _alerts.isNotEmpty && !_alerts.containsKey(key)) {
      _alerts.remove(_alerts.keys.first);
    }
    _alerts[key] = record;
  }
}
