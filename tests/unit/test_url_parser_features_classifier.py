"""Unit tests for URL parser, lexical features, classifier, eval, and UI policy (AX-601..AX-609)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ai_engine.contracts import UrlDecisionState
from ai_engine.fusion.schemas import EventStatus
from ai_engine.url import (
    CompositeThreatIntel,
    LinkUserAction,
    LocalThreatFeedAdapter,
    SmartURLInspector,
    UrlLexicalClassifier,
    UrlParseError,
    UrlParseErrorCode,
    evaluate_link_open_policy,
    extract_lexical_features,
    parse_and_canonicalize_url,
)
from research.evaluation.url_eval import (
    UrlEvalSample,
    UrlSplitLeakageError,
    assert_time_aware_url_split,
    compute_url_metrics,
)


@pytest.mark.unit
def test_url_parser_canonicalization_idn_homograph_and_malformed_inputs() -> None:
    parsed = parse_and_canonicalize_url("HTTPS://user:pass@Example.COM:443/a/b/../c/?x=1#frag")
    assert parsed.canonical_url == "https://example.com/a/c/?x=1"
    assert parsed.has_embedded_userinfo is True
    assert parsed.port is None

    # Mixed Latin + Cyrillic 'а' (U+0430) homograph
    homograph = parse_and_canonicalize_url("https://p\u0430ypal.com/signin")
    assert homograph.is_idn_punycode is True
    assert homograph.mixed_script_homograph is True
    assert homograph.ascii_host.startswith("xn--")

    # Integer & hex IPv4 obfuscation
    obf = parse_and_canonicalize_url("http://2130706433/admin")
    assert obf.is_ip_literal is True
    assert obf.is_obfuscated_ip is True
    assert obf.normalized_ip_literal == "127.0.0.1"

    for bad_url, expected_code in [
        ("", UrlParseErrorCode.EMPTY_URL),
        ("https://" + "a" * 2050 + ".com", UrlParseErrorCode.URL_TOO_LONG),
        ("https://example.com/a b", UrlParseErrorCode.CONTROL_CHARACTERS),
        ("javascript:alert(1)", UrlParseErrorCode.UNSUPPORTED_SCHEME),
        ("file:///etc/passwd", UrlParseErrorCode.UNSUPPORTED_SCHEME),
        ("https:///missing-host", UrlParseErrorCode.MISSING_HOST),
    ]:
        with pytest.raises(UrlParseError) as exc_info:
            parse_and_canonicalize_url(bad_url)
        assert exc_info.value.code == expected_code


@pytest.mark.unit
def test_classifier_does_not_flag_long_https_login_bank_urls_as_malicious() -> None:
    inspector = SmartURLInspector()
    clf = UrlLexicalClassifier()

    benign_long_url = (
        "https://secure.chase.com/web/auth/login/bank-account-summary"
        "?session=abc1234567890&redirect=/accounts/checking&locale=en-US"
    )
    parsed = parse_and_canonicalize_url(benign_long_url)
    features = extract_lexical_features(parsed)
    score = clf.predict(features)
    assert score.risk_score < clf.config.suspicious_threshold

    res = inspector.inspect(benign_long_url, allow_sandbox_fetch=False)
    # Without explicit allowlist or online verification, offline URLs stay UNKNOWN (never SAFE/MALICIOUS)
    assert res.status == EventStatus.UNKNOWN
    assert res.decision == UrlDecisionState.UNKNOWN
    assert res.indicators == ()

    gate_unknown = evaluate_link_open_policy(res)
    assert gate_unknown.auto_open_permitted is False
    assert gate_unknown.labelled_safe is False

    # With verified allowlist policy evidence, official long login/bank URL resolves SAFE/BENIGN
    allowlist_inspector = SmartURLInspector(
        threat_intel=CompositeThreatIntel(
            [
                LocalThreatFeedAdapter(
                    source_name="verified_allowlist",
                    benign_domains={"chase.com"},
                )
            ]
        )
    )
    res_safe = allowlist_inspector.inspect(benign_long_url, allow_sandbox_fetch=False)
    assert res_safe.status == EventStatus.BENIGN
    assert res_safe.decision == UrlDecisionState.SAFE
    gate_benign = evaluate_link_open_policy(res_safe)
    assert gate_benign.auto_open_permitted is False
    assert gate_benign.user_action == LinkUserAction.OPEN_ALLOWED_WITH_CONFIRMATION

    # High-risk structural combination (homograph + apk payload)
    phish_res = inspector.inspect("https://p\u0430ypal-verify.example/update.apk")
    assert phish_res.status == EventStatus.MALICIOUS
    assert "MIXED_SCRIPT_IDN_HOMOGRAPH" in phish_res.indicators
    assert "EXECUTABLE_URL_SUFFIX:.apk" in phish_res.indicators

    gate_phish = evaluate_link_open_policy(phish_res)
    assert gate_phish.auto_open_permitted is False
    assert gate_phish.labelled_safe is False
    assert gate_phish.user_action == LinkUserAction.BLOCKED_DO_NOT_OPEN


@pytest.mark.unit
def test_url_time_aware_evaluation_and_leakage_guards(tmp_path: Path) -> None:
    t0 = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)
    train = [
        UrlEvalSample("https://a.example/1", "a.example", t0, True, 0.9),
        UrlEvalSample("https://b.example/1", "b.example", t0 + timedelta(days=1), False, 0.1),
    ]
    eval_valid = [
        UrlEvalSample("https://c.example/1", "c.example", t0 + timedelta(days=5), True, 0.85),
        UrlEvalSample("https://d.example/1", "d.example", t0 + timedelta(days=6), False, 0.20),
    ]
    assert_time_aware_url_split(train, eval_valid)
    report = compute_url_metrics(
        eval_valid, applied_threshold=0.70, output_json_path=tmp_path / "url_eval.json"
    )
    assert (tmp_path / "url_eval.json").exists()
    assert report.precision == pytest.approx(1.0)
    assert report.recall == pytest.approx(1.0)
    assert report.fpr == pytest.approx(0.0)

    # Temporal leakage check
    with pytest.raises(UrlSplitLeakageError, match="Temporal leakage"):
        assert_time_aware_url_split(
            train,
            [UrlEvalSample("https://c.example/1", "c.example", t0, True, 0.8)],
        )

    # Domain leakage check
    with pytest.raises(UrlSplitLeakageError, match="Domain leakage"):
        assert_time_aware_url_split(
            train,
            [UrlEvalSample("https://a.example/2", "a.example", t0 + timedelta(days=5), True, 0.8)],
        )
