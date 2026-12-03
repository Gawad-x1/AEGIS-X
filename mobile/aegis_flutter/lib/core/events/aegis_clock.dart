/// Testable UTC clock abstraction for event windowing, alerts, and expiration tests.
abstract interface class AegisClock {
  DateTime nowUtc();
}

class SystemAegisClock implements AegisClock {
  const SystemAegisClock();

  @override
  DateTime nowUtc() => DateTime.now().toUtc();
}

class ManualAegisClock implements AegisClock {
  ManualAegisClock(DateTime initialUtc)
      : _now = initialUtc.toUtc();

  DateTime _now;

  @override
  DateTime nowUtc() => _now;

  void advance(Duration delta) {
    _now = _now.add(delta);
  }

  void setNow(DateTime nextUtc) {
    _now = nextUtc.toUtc();
  }
}
