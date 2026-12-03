"""Fresh unpredictable challenge phrase generator with anti-reuse and expiry (AX-501)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import secrets
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

_ENGLISH_WORDS: tuple[str, ...] = (
    "amber", "bridge", "canyon", "delta", "ember", "falcon", "glacier", "harbor",
    "indigo", "jasper", "kernel", "lantern", "meadow", "nebula", "olive", "prism",
    "quartz", "river", "summit", "timber", "umbra", "valley", "willow", "zenith",
    "anchor", "beacon", "cobalt", "dune", "echo", "fjord", "granite", "horizon",
)

_ARABIC_WORDS: tuple[str, ...] = (
    "نهر", "جبل", "شمس", "قمر", "بحر", "نور", "سماء", "غيم",
    "صخر", "ورد", "نسيم", "فجر", "طريق", "ميناء", "مصباح", "ظل",
    "زيتون", "واحة", "رمال", "برق", "مطر", "ربيع", "صوت", "امان",
)

_EGYPTIAN_ARABIC_WORDS: tuple[str, ...] = (
    "بيت", "شارع", "باب", "نور", "قمر", "بحر", "شمس", "مية",
    "كوبري", "مكتب", "شنطة", "ساعة", "كتاب", "شباك", "قهوة", "مفتاح",
    "ورقة", "كارت", "بريد", "رقم", "صوت", "امان", "طريق", "ربيع",
)


class ChallengeStatus(StrEnum):
    ACTIVE = "ACTIVE"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"
    EXHAUSTED = "EXHAUSTED"


class ChallengePolicy(BaseModel):
    """Configuration for unpredictable session challenge generation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    word_count: int = Field(default=4, ge=3, le=8)
    ttl_seconds: float = Field(default=60.0, gt=5.0, le=300.0)
    max_attempts: int = Field(default=2, ge=1, le=5)
    anti_reuse_history_size: int = Field(default=200, ge=10)


@dataclass(frozen=True)
class ChallengeRecord:
    """Issued voice challenge phrase with expiry and attempt budget."""

    challenge_id: str
    session_id: str
    phrase: str
    language: Literal["en", "ar", "ar-eg"]
    issued_at_utc: datetime
    expires_at_utc: datetime
    attempts_used: int
    max_attempts: int
    status: ChallengeStatus


class ChallengeGenerator:
    """Generates CSPRNG unpredictable phrases preventing reuse within session history."""

    def __init__(self, policy: ChallengePolicy | None = None) -> None:
        self._policy = policy or ChallengePolicy()
        self._challenges: dict[str, ChallengeRecord] = {}
        self._recent_phrases: dict[str, deque[str]] = {}

    @property
    def policy(self) -> ChallengePolicy:
        return self._policy

    def issue(
        self,
        session_id: str,
        *,
        language: Literal["en", "ar", "ar-eg"] = "en",
        now_utc: datetime | None = None,
    ) -> ChallengeRecord:
        """Issue a fresh unpredictable challenge phrase not recently used in this session."""
        if not session_id.strip():
            raise ValueError("session_id cannot be blank.")

        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if language == "ar-eg":
            vocab = _EGYPTIAN_ARABIC_WORDS
        elif language == "ar":
            vocab = _ARABIC_WORDS
        else:
            vocab = _ENGLISH_WORDS
        history = self._recent_phrases.setdefault(
            session_id, deque(maxlen=self._policy.anti_reuse_history_size)
        )

        phrase = ""
        for _ in range(32):
            words = [secrets.choice(vocab) for _ in range(self._policy.word_count)]
            candidate = " ".join(words)
            if candidate not in history:
                phrase = candidate
                break
        if not phrase:
            # Fallback appending random 2-digit salt if small vocab collided
            phrase = f"{' '.join(secrets.choice(vocab) for _ in range(self._policy.word_count))} {secrets.randbelow(90) + 10}"

        history.append(phrase)
        challenge_id = f"chg-{secrets.token_hex(8)}"
        record = ChallengeRecord(
            challenge_id=challenge_id,
            session_id=session_id,
            phrase=phrase,
            language=language,
            issued_at_utc=now,
            expires_at_utc=now + timedelta(seconds=self._policy.ttl_seconds),
            attempts_used=0,
            max_attempts=self._policy.max_attempts,
            status=ChallengeStatus.ACTIVE,
        )
        self._challenges[challenge_id] = record
        return record

    def get(self, challenge_id: str, *, now_utc: datetime | None = None) -> ChallengeRecord | None:
        """Fetch a challenge record, updating EXPIRED status if past expiry."""
        rec = self._challenges.get(challenge_id)
        if rec is None:
            return None
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if rec.status == ChallengeStatus.ACTIVE and now > rec.expires_at_utc:
            rec = replace(rec, status=ChallengeStatus.EXPIRED)
            self._challenges[challenge_id] = rec
        return rec

    def record_attempt(
        self,
        challenge_id: str,
        *,
        passed: bool,
        now_utc: datetime | None = None,
    ) -> ChallengeRecord:
        """Consume an attempt and update challenge lifecycle state."""
        rec = self.get(challenge_id, now_utc=now_utc)
        if rec is None:
            raise KeyError(f"Unknown challenge_id '{challenge_id}'.")
        if rec.status != ChallengeStatus.ACTIVE:
            return rec

        new_attempts = rec.attempts_used + 1
        if passed:
            new_status = ChallengeStatus.CONSUMED
        elif new_attempts >= rec.max_attempts:
            new_status = ChallengeStatus.EXHAUSTED
        else:
            new_status = ChallengeStatus.ACTIVE

        updated = replace(rec, attempts_used=new_attempts, status=new_status)
        self._challenges[challenge_id] = updated
        return updated
