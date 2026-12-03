"""Bilingual (Arabic/English) challenge transcript normalization and matching (AX-503)."""

from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata

from pydantic import BaseModel, ConfigDict, Field

from ai_engine.fusion.schemas import EventStatus

_ARABIC_DIACRITICS_RE = re.compile(r"[\u064B-\u065F\u0670\u06D6-\u06ED]")
_NON_WORD_RE = re.compile(r"[^\w\s]", re.UNICODE)
_WHITESPACE_RE = re.compile(r"\s+")
_ARABIC_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")


def normalize_challenge_text(text: str) -> str:
    """Normalize English and Arabic text for robust phrase comparison."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.translate(_ARABIC_DIGITS)
    normalized = _ARABIC_DIACRITICS_RE.sub("", normalized)
    normalized = normalized.replace("ـ", "")  # strip tatweel
    normalized = re.sub(r"[أإآٱ]", "ا", normalized)
    normalized = normalized.replace("ى", "ي").replace("ة", "ه")
    normalized = normalized.casefold()
    normalized = _NON_WORD_RE.sub(" ", normalized)
    normalized = _WHITESPACE_RE.sub(" ", normalized).strip()
    return normalized


_EGYPTIAN_NUMBER_SYNONYMS: dict[str, str] = {
    "تلاته": "ثلاثه",
    "تلات": "ثلاث",
    "اتنين": "اثنين",
    "ميه": "ماء",
    "امان": "امان",
    "zero": "0",
    "صفر": "0",
    "one": "1",
    "واحد": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "اربعه": "4",
    "five": "5",
    "خمسه": "5",
}


def normalize_egyptian_arabic(text: str) -> str:
    """Apply conservative Egyptian Arabic phonological & code-switch normalization."""
    base = normalize_challenge_text(text)
    # Common Egyptian spoken consonant shifts in ASR transcripts:
    # ث->ت/س, ذ->د, ظ->ز/ض, ق->ا (hamza realization), ئ/ؤ->ا
    phon = (
        base.replace("ث", "ت")
        .replace("ذ", "د")
        .replace("ظ", "ز")
        .replace("ئ", "ا")
        .replace("ؤ", "ا")
        .replace("ء", "ا")
    )
    tokens: list[str] = []
    for tok in phon.split():
        mapped = _EGYPTIAN_NUMBER_SYNONYMS.get(tok, tok)
        # Normalize Egyptian future/progressive prefixes when attached directly (بـ / هـ / حـ on 4+ chars)
        if len(mapped) >= 4 and mapped.startswith(("ب", "ه")) and mapped[1:] not in _EGYPTIAN_NUMBER_SYNONYMS:
            # Keep literal token as primary; prefix handling stays conservative via mapped forms
            tokens.append(mapped)
        else:
            tokens.append(mapped)
    return " ".join(tokens)


def _token_edit_distance(tokens_a: list[str], tokens_b: list[str]) -> int:
    m, n = len(tokens_a), len(tokens_b)
    dp = list(range(n + 1))
    for i in range(1, m + 1):
        prev = dp[0]
        dp[0] = i
        for j in range(1, n + 1):
            cur = dp[j]
            cost = 0 if tokens_a[i - 1] == tokens_b[j - 1] else 1
            dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + cost)
            prev = cur
    return dp[n]


class ChallengeMatchConfig(BaseModel):
    """Thresholds governing exact, partial, and low-confidence challenge matching."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    pass_similarity_threshold: float = Field(default=0.85, gt=0.0, le=1.0)
    uncertain_similarity_threshold: float = Field(default=0.50, ge=0.0, le=1.0)
    min_asr_confidence: float = Field(default=0.60, ge=0.0, le=1.0)


@dataclass(frozen=True)
class ChallengeMatchResult:
    """Result of comparing an ASR transcript against the issued challenge phrase."""

    status: EventStatus
    token_similarity: float
    normalized_expected: str
    normalized_observed: str
    asr_confidence: float | None
    reason: str


class ChallengeMatcher:
    """Compares normalized challenge phrases against ASR outputs."""

    def __init__(self, config: ChallengeMatchConfig | None = None) -> None:
        self._config = config or ChallengeMatchConfig()

    def match(
        self,
        *,
        expected_phrase: str,
        observed_transcript: str | None,
        asr_confidence: float | None,
    ) -> ChallengeMatchResult:
        """Evaluate exact, partial, mismatch, and low-confidence cases."""
        norm_exp = normalize_challenge_text(expected_phrase)
        if not observed_transcript or not observed_transcript.strip():
            return ChallengeMatchResult(
                status=EventStatus.FAILED,
                token_similarity=0.0,
                normalized_expected=norm_exp,
                normalized_observed="",
                asr_confidence=asr_confidence,
                reason="Empty ASR transcript; challenge phrase not spoken or unrecognized.",
            )

        norm_obs = normalize_challenge_text(observed_transcript)
        exp_tokens = norm_exp.split()
        obs_tokens = norm_obs.split()

        if not exp_tokens or not obs_tokens:
            return ChallengeMatchResult(
                status=EventStatus.FAILED,
                token_similarity=0.0,
                normalized_expected=norm_exp,
                normalized_observed=norm_obs,
                asr_confidence=asr_confidence,
                reason="No matchable tokens in challenge comparison.",
            )

        dist = _token_edit_distance(exp_tokens, obs_tokens)
        denom = max(len(exp_tokens), len(obs_tokens))
        literal_similarity = max(0.0, 1.0 - (dist / float(denom)))

        egy_exp_tokens = normalize_egyptian_arabic(expected_phrase).split()
        egy_obs_tokens = normalize_egyptian_arabic(observed_transcript).split()
        if egy_exp_tokens and egy_obs_tokens:
            egy_dist = _token_edit_distance(egy_exp_tokens, egy_obs_tokens)
            egy_denom = max(len(egy_exp_tokens), len(egy_obs_tokens))
            egy_similarity = max(0.0, 1.0 - (egy_dist / float(egy_denom)))
        else:
            egy_similarity = 0.0
        similarity = max(literal_similarity, egy_similarity)

        if asr_confidence is None or asr_confidence < self._config.min_asr_confidence:
            return ChallengeMatchResult(
                status=EventStatus.UNCERTAIN,
                token_similarity=round(similarity, 4),
                normalized_expected=norm_exp,
                normalized_observed=norm_obs,
                asr_confidence=asr_confidence,
                reason=(
                    f"ASR confidence ({asr_confidence}) below minimum "
                    f"{self._config.min_asr_confidence:.2f}; returning UNCERTAIN."
                ),
            )

        if similarity >= self._config.pass_similarity_threshold:
            return ChallengeMatchResult(
                status=EventStatus.PASSED,
                token_similarity=round(similarity, 4),
                normalized_expected=norm_exp,
                normalized_observed=norm_obs,
                asr_confidence=asr_confidence,
                reason=f"Challenge phrase matched (token_similarity={similarity:.2f}).",
            )

        if similarity >= self._config.uncertain_similarity_threshold:
            return ChallengeMatchResult(
                status=EventStatus.UNCERTAIN,
                token_similarity=round(similarity, 4),
                normalized_expected=norm_exp,
                normalized_observed=norm_obs,
                asr_confidence=asr_confidence,
                reason=f"Partial challenge phrase match (token_similarity={similarity:.2f}).",
            )

        return ChallengeMatchResult(
            status=EventStatus.FAILED,
            token_similarity=round(similarity, 4),
            normalized_expected=norm_exp,
            normalized_observed=norm_obs,
            asr_confidence=asr_confidence,
            reason=f"Challenge phrase mismatch (token_similarity={similarity:.2f}).",
        )
