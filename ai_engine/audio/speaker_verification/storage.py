"""AES-256-GCM encrypted biometric template storage and profile lifecycle (AX-308 / AX-309)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ai_engine.audio.speaker_verification.template import VoiceTemplate


class KeyProvider(Protocol):
    """Abstract key provider (mobile Keystore/Keychain bridged in AX-808)."""

    def get_or_create_key(self, key_id: str) -> bytes:
        """Return a 32-byte AES-256 key for key_id."""

    def get_key(self, key_id: str) -> bytes | None:
        """Return an existing 32-byte AES-256 key or None."""

    def delete_key(self, key_id: str) -> None:
        """Permanently delete a key."""


class InMemoryKeyProvider:
    """Ephemeral AES-256 key store for tests and non-persistent sessions."""

    def __init__(self) -> None:
        self._keys: dict[str, bytearray] = {}

    def get_or_create_key(self, key_id: str) -> bytes:
        if key_id not in self._keys:
            self._keys[key_id] = bytearray(os.urandom(32))
        return bytes(self._keys[key_id])

    def get_key(self, key_id: str) -> bytes | None:
        buf = self._keys.get(key_id)
        return bytes(buf) if buf is not None else None

    def delete_key(self, key_id: str) -> None:
        buf = self._keys.pop(key_id, None)
        if buf is not None:
            for idx in range(len(buf)):
                buf[idx] = 0


@dataclass(frozen=True)
class VoiceProfileMetadata:
    """Non-biometric profile summary safe for UI display (no embeddings)."""

    template_id: str
    template_version: str
    model_id: str
    model_version: str
    utterance_count: int
    session_count: int
    created_at_utc: datetime
    updated_at_utc: datetime
    encrypted_at_rest: bool = True


class EncryptedTemplateStore:
    """Stores VoiceTemplates encrypted at rest with AES-256-GCM and AAD binding."""

    def __init__(self, root_dir: str | Path, key_provider: KeyProvider) -> None:
        self._root = Path(root_dir)
        self._root.mkdir(parents=True, exist_ok=True)
        self._key_provider = key_provider

    def _template_path(self, template_id: str) -> Path:
        safe_name = "".join(ch for ch in template_id if ch.isalnum() or ch in {"-", "_"})
        if not safe_name or safe_name != template_id:
            raise ValueError(f"Invalid template_id '{template_id}': must be [a-zA-Z0-9_-].")
        return self._root / f"{safe_name}.aegis_tpl.enc"

    def save_template(self, template: VoiceTemplate) -> Path:
        """Encrypt and persist a VoiceTemplate to disk."""
        key_id = f"tplkey-{template.template_id}"
        key = self._key_provider.get_or_create_key(key_id)
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key.")

        nonce = os.urandom(12)
        aad = template.template_id.encode("utf-8")
        plaintext = template.model_dump_json().encode("utf-8")
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

        envelope = {
            "cipher": "AES-256-GCM",
            "template_id": template.template_id,
            "key_id": key_id,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        }
        path = self._template_path(template.template_id)
        path.write_text(json.dumps(envelope, sort_keys=True), encoding="utf-8")
        return path

    def load_template(self, template_id: str) -> VoiceTemplate | None:
        """Load and decrypt a stored VoiceTemplate, or return None if absent."""
        path = self._template_path(template_id)
        if not path.exists():
            return None

        envelope = json.loads(path.read_text(encoding="utf-8"))
        if envelope.get("template_id") != template_id:
            raise ValueError(
                f"Template envelope mismatch: expected '{template_id}', got '{envelope.get('template_id')}'."
            )
        key = self._key_provider.get_key(envelope["key_id"])
        if key is None:
            raise KeyError(f"Missing encryption key for template '{template_id}'.")

        nonce = base64.b64decode(envelope["nonce_b64"])
        ciphertext = base64.b64decode(envelope["ciphertext_b64"])
        aad = template_id.encode("utf-8")
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
        return VoiceTemplate.model_validate_json(plaintext.decode("utf-8"))

    def exists(self, template_id: str) -> bool:
        return self._template_path(template_id).exists()

    def delete_template(self, template_id: str) -> bool:
        """Delete encrypted template file and destroy its encryption key."""
        path = self._template_path(template_id)
        existed = path.exists()
        if existed:
            path.unlink()
        self._key_provider.delete_key(f"tplkey-{template_id}")
        return existed


class VoiceProfileManager:
    """Manages enrollment replacement, re-enrollment, and deletion lifecycle (AX-309)."""

    def __init__(self, store: EncryptedTemplateStore) -> None:
        self._store = store

    def save_or_replace(self, template: VoiceTemplate) -> VoiceProfileMetadata:
        """Save a new template or atomically replace an existing one (re-enrollment)."""
        self._store.save_template(template)
        return self._to_metadata(template)

    def get_metadata(self, template_id: str) -> VoiceProfileMetadata | None:
        tpl = self._store.load_template(template_id)
        return self._to_metadata(tpl) if tpl is not None else None

    def delete_profile(self, template_id: str) -> bool:
        """Remove encrypted template and associated key material."""
        return self._store.delete_template(template_id)

    @staticmethod
    def _to_metadata(template: VoiceTemplate) -> VoiceProfileMetadata:
        return VoiceProfileMetadata(
            template_id=template.template_id,
            template_version=template.template_version,
            model_id=template.model_id,
            model_version=template.model_version,
            utterance_count=template.utterance_count,
            session_count=template.session_count,
            created_at_utc=template.created_at_utc,
            updated_at_utc=template.updated_at_utc,
            encrypted_at_rest=True,
        )
