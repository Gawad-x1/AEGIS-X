"""Cross-language URL brand typosquatting & explainability parity tests (ADV-P04)."""

from __future__ import annotations

import json
from pathlib import Path
import time

import pytest

from ai_engine.fusion.schemas import EventStatus
from ai_engine.url import (
    SmartURLInspector,
    extract_lexical_features,
    parse_and_canonicalize_url,
)

_FIXTURES_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "fixtures"
    / "url_parity_fixtures.json"
)


def _load_fixtures() -> dict:
    return json.loads(_FIXTURES_PATH.read_text(encoding="utf-8"))


@pytest.mark.unit
@pytest.mark.parametrize(
    "case",
    _load_fixtures()["cases"],
    ids=lambda c: str(c["id"]),
)
def test_python_url_typosquat_and_risk_parity(case: dict) -> None:
    inspector = SmartURLInspector()
    url = str(case["url"])

    result = inspector.inspect(url, allow_sandbox_fetch=False)
    expected_python_status = (
        "UNKNOWN"
        if case["expected_python_status"] == "BENIGN"
        else case["expected_python_status"]
    )
    assert result.status.value == expected_python_status, (
        f"{case['id']}: expected {expected_python_status}, got {result.status.value} "
        f"(score={result.risk_score}, indicators={result.indicators})"
    )
    assert case["min_risk_score"] <= result.risk_score <= case["max_risk_score"], (
        f"{case['id']}: risk_score={result.risk_score} outside "
        f"[{case['min_risk_score']}, {case['max_risk_score']}]"
    )

    parsed = parse_and_canonicalize_url(url)
    features = extract_lexical_features(parsed)
    assert features.brand_lookalike_detected is case["expected_brand_lookalike"]
    assert features.matched_brand_lookalike == case["expected_brand"]
    assert features.brand_lookalike_mechanism == case["expected_mechanism"]

    if case["expected_brand_lookalike"]:
        brand = str(case["expected_brand"])
        assert f"BRAND_LOOKALIKE:{brand}" in result.indicators
        assert str(case["expected_mechanism"]) in result.indicators
        assert brand in result.explanation.lower()


@pytest.mark.unit
def test_python_url_fixture_accuracy_false_positives_and_latency() -> None:
    cases = _load_fixtures()["cases"]
    inspector = SmartURLInspector()

    correct = 0
    false_positives = 0
    total_benign = 0
    latencies_ms: list[float] = []

    for case in cases:
        t0 = time.perf_counter()
        res = inspector.inspect(str(case["url"]), allow_sandbox_fetch=False)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        if case["expected_python_status"] == EventStatus.BENIGN.value:
            total_benign += 1
            if res.status in {EventStatus.SUSPICIOUS, EventStatus.MALICIOUS, EventStatus.BLOCKED}:
                false_positives += 1
        expected_st = (
            EventStatus.UNKNOWN.value
            if case["expected_python_status"] == EventStatus.BENIGN.value
            else case["expected_python_status"]
        )
        if res.status.value == expected_st:
            correct += 1

    accuracy = correct / len(cases)
    avg_ms = sum(latencies_ms) / len(latencies_ms)
    max_ms = max(latencies_ms)

    assert total_benign >= 8
    assert false_positives == 0
    assert accuracy == pytest.approx(1.0)
    assert avg_ms < 25.0
    assert max_ms < 100.0
