import 'dart:collection';
import 'dart:convert';

import '../../domain/models/security_event.dart';
import 'aegis_clock.dart';

typedef AegisEventHandler = Future<void> Function(SecurityEvent event);
typedef AegisBusLogCallback = void Function(
  String tag,
  String message, {
  bool isError,
  Object? error,
  StackTrace? stackTrace,
});

class EventPublishResult {
  const EventPublishResult({
    required this.eventId,
    required this.accepted,
    required this.duplicate,
    required this.duplicateReason,
    required this.dispatchedSubscribers,
    this.subscriberFailures = const <String, Object>{},
    this.validationError,
  });

  final String eventId;
  final bool accepted;
  final bool duplicate;
  final String? duplicateReason;
  final int dispatchedSubscribers;
  final Map<String, Object> subscriberFailures;
  final Object? validationError;

  bool get hadSubscriberFailure => subscriberFailures.isNotEmpty;
}

class _SubscriberEntry {
  const _SubscriberEntry({
    required this.id,
    required this.handler,
    this.eventTypes,
    this.modalities,
  });

  final String id;
  final AegisEventHandler handler;
  final Set<EventType>? eventTypes;
  final Set<EventModality>? modalities;

  bool matches(SecurityEvent event) {
    if (eventTypes != null && !eventTypes!.contains(event.eventType)) {
      return false;
    }
    if (modalities != null && !modalities!.contains(event.modality)) {
      return false;
    }
    return true;
  }
}

class AegisSubscription {
  AegisSubscription._(this._onCancel);
  final void Function() _onCancel;
  bool _cancelled = false;

  bool get isCancelled => _cancelled;

  void cancel() {
    if (_cancelled) return;
    _cancelled = true;
    _onCancel();
  }
}

/// Event-driven central bus with canonical validation, duplicate suppression, and subscriber error isolation.
class AegisEventBus {
  AegisEventBus({
    AegisClock? clock,
    this.maxDedupeEntries = 2000,
    this.dedupeTtl = const Duration(minutes: 15),
    this.onLog,
  }) : _clock = clock ?? const SystemAegisClock();

  final AegisClock _clock;
  final int maxDedupeEntries;
  final Duration dedupeTtl;
  final AegisBusLogCallback? onLog;

  final List<_SubscriberEntry> _subscribers = <_SubscriberEntry>[];
  final LinkedHashMap<String, DateTime> _seenIds = LinkedHashMap<String, DateTime>();
  final LinkedHashMap<String, DateTime> _seenFingerprints = LinkedHashMap<String, DateTime>();

  int _publishedCount = 0;
  int _suppressedDuplicateCount = 0;
  int _subscriberErrorCount = 0;

  int get publishedCount => _publishedCount;
  int get suppressedDuplicateCount => _suppressedDuplicateCount;
  int get subscriberErrorCount => _subscriberErrorCount;
  int get subscriberCount => _subscribers.length;

  /// Deterministic canonical semantic fingerprint matching Python `EventNormalizer._compute_evidence_fingerprint`.
  static String computeEvidenceFingerprint(SecurityEvent event) {
    final String corrKey =
        (event.correlationId == null || event.correlationId!.trim().isEmpty)
            ? '__global__'
            : event.correlationId!.trim();
    final Map<String, Object?> canonical = <String, Object?>{
      'correlation_key': corrKey,
      'event_type': event.eventType.wireValue,
      'source_module': event.sourceModule.trim().toLowerCase(),
      'status': event.status.wireValue,
      'quality_status': event.qualityStatus.wireValue,
      'risk_score': event.riskScore,
      'evidence_reference': event.evidenceReference,
      'event_time_utc': event.eventTimeUtc.toUtc().toIso8601String(),
    };
    final String encoded = jsonEncode(canonical);
    // 64-bit FNV-1a hex + length suffix (pure Dart, zero crypto dep needed for in-memory dedupe key)
    int h1 = 0xcbf29ce484222325;
    for (final int byte in utf8.encode(encoded)) {
      h1 ^= byte;
      h1 = (h1 * 0x100000001b3) & 0x7FFFFFFFFFFFFFFF;
    }
    return '${h1.toRadixString(16)}:${encoded.length}:$corrKey:${event.eventType.wireValue}';
  }

  AegisSubscription subscribe(
    String subscriberId,
    AegisEventHandler handler, {
    Set<EventType>? eventTypes,
    Set<EventModality>? modalities,
  }) {
    final _SubscriberEntry entry = _SubscriberEntry(
      id: subscriberId,
      handler: handler,
      eventTypes: eventTypes,
      modalities: modalities,
    );
    _subscribers.add(entry);
    return AegisSubscription._(() {
      _subscribers.remove(entry);
    });
  }

  Future<EventPublishResult> publish(SecurityEvent event) async {
    try {
      // Canonical normalization & schema guard round-trip
      final SecurityEvent normalized = _canonicalizeAndValidate(event);
      final DateTime now = normalized.ingestTimeUtc;
      _evictExpired(now);

      if (_seenIds.containsKey(normalized.eventId)) {
        _suppressedDuplicateCount++;
        _log('Duplicate event_id suppressed id=${normalized.eventId}');
        return EventPublishResult(
          eventId: normalized.eventId,
          accepted: false,
          duplicate: true,
          duplicateReason: 'DUPLICATE_EVENT_ID',
          dispatchedSubscribers: 0,
        );
      }

      final String fp = computeEvidenceFingerprint(normalized);
      if (_seenFingerprints.containsKey(fp)) {
        _suppressedDuplicateCount++;
        _log('Duplicate semantic evidence suppressed id=${normalized.eventId}');
        return EventPublishResult(
          eventId: normalized.eventId,
          accepted: false,
          duplicate: true,
          duplicateReason: 'DUPLICATE_EVIDENCE',
          dispatchedSubscribers: 0,
        );
      }

      _remember(_seenIds, normalized.eventId, now);
      _remember(_seenFingerprints, fp, now);
      _publishedCount++;

      final List<_SubscriberEntry> snapshot = List<_SubscriberEntry>.from(_subscribers);
      final Map<String, Object> failures = <String, Object>{};
      int dispatched = 0;

      for (final _SubscriberEntry sub in snapshot) {
        if (!sub.matches(normalized)) continue;
        dispatched++;
        try {
          await sub.handler(normalized);
        } catch (err, st) {
          _subscriberErrorCount++;
          failures[sub.id] = err;
          _log(
            'Subscriber ${sub.id} failed for event=${normalized.eventId} (isolated)',
            isError: true,
            error: err,
            stackTrace: st,
          );
        }
      }

      return EventPublishResult(
        eventId: normalized.eventId,
        accepted: true,
        duplicate: false,
        duplicateReason: null,
        dispatchedSubscribers: dispatched,
        subscriberFailures: Map<String, Object>.unmodifiable(failures),
      );
    } catch (err, st) {
      _log(
        'Rejected invalid event id=${event.eventId}',
        isError: true,
        error: err,
        stackTrace: st,
      );
      return EventPublishResult(
        eventId: event.eventId,
        accepted: false,
        duplicate: false,
        duplicateReason: null,
        dispatchedSubscribers: 0,
        validationError: err,
      );
    }
  }

  /// Convenience factory for modules creating validated unique events via testable clock.
  SecurityEvent buildEvent({
    required String eventId,
    required EventType eventType,
    required String sourceModule,
    DateTime? eventTimeUtc,
    DateTime? ingestTimeUtc,
    double? confidence,
    double? riskScore,
    required String modelVersion,
    required EventStatus status,
    required QualityStatus qualityStatus,
    required String evidenceReference,
    required PrivacyClassification privacyClassification,
    String? correlationId,
    Map<String, Object?> attributes = const <String, Object?>{},
  }) {
    final DateTime evTime = (eventTimeUtc ?? _clock.nowUtc()).toUtc();
    final DateTime inTime = (ingestTimeUtc ?? _clock.nowUtc()).toUtc();
    return SecurityEvent(
      eventId: eventId,
      eventType: eventType,
      sourceModule: sourceModule,
      eventTimeUtc: evTime,
      ingestTimeUtc: inTime,
      confidence: confidence,
      riskScore: riskScore,
      modelVersion: modelVersion,
      status: status,
      qualityStatus: qualityStatus,
      evidenceReference: SecurityEvent.safeEvidenceRef(evidenceReference),
      privacyClassification: privacyClassification,
      correlationId: correlationId,
      attributes: attributes,
    );
  }

  void clear() {
    _seenIds.clear();
    _seenFingerprints.clear();
    _publishedCount = 0;
    _suppressedDuplicateCount = 0;
    _subscriberErrorCount = 0;
  }

  SecurityEvent _canonicalizeAndValidate(SecurityEvent event) {
    final String? cleanCorr =
        (event.correlationId == null || event.correlationId!.trim().isEmpty)
            ? null
            : event.correlationId!.trim();
    return SecurityEvent(
      eventId: event.eventId.trim(),
      schemaVersion: event.schemaVersion,
      eventType: event.eventType,
      sourceModule: event.sourceModule.trim().toLowerCase(),
      eventTimeUtc: event.eventTimeUtc.toUtc(),
      ingestTimeUtc: event.ingestTimeUtc.toUtc(),
      confidence: event.confidence,
      riskScore: event.riskScore,
      modelVersion: event.modelVersion,
      status: event.status,
      qualityStatus: event.qualityStatus,
      evidenceReference: event.evidenceReference,
      privacyClassification: event.privacyClassification,
      correlationId: cleanCorr,
      attributes: event.attributes,
    );
  }

  void _evictExpired(DateTime nowUtc) {
    final DateTime cutoff = nowUtc.subtract(dedupeTtl);
    _seenIds.removeWhere((_, DateTime ts) => ts.isBefore(cutoff));
    _seenFingerprints.removeWhere((_, DateTime ts) => ts.isBefore(cutoff));
  }

  void _remember(LinkedHashMap<String, DateTime> cache, String key, DateTime ts) {
    while (cache.length >= maxDedupeEntries && cache.isNotEmpty) {
      cache.remove(cache.keys.first);
    }
    cache[key] = ts;
  }

  void _log(
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  }) {
    onLog?.call(
      'AEGIS_EVENT_BUS',
      message,
      isError: isError,
      error: error,
      stackTrace: stackTrace,
    );
  }
}
