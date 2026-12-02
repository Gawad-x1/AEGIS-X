"""Dataset manifest schema and leakage audit utilities (AX-401 / AX-1101)."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class DatasetSplitSummary(BaseModel):
    """Summary and integrity hash for a single dataset partition."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    split_name: str = Field(min_length=1)
    utterance_count: int = Field(ge=0)
    bonafide_count: int = Field(ge=0)
    spoof_count: int = Field(ge=0)
    speaker_ids: tuple[str, ...] = ()
    attack_types: tuple[str, ...] = ()
    protocol_sha256: str = Field(min_length=64, max_length=64)


class DatasetManifest(BaseModel):
    """Audited dataset manifest recording license, provenance, and leakage status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    source_url: str = Field(min_length=1)
    license_name: str = Field(min_length=1)
    permitted_use_verified: bool
    access_terms_notes: str = Field(min_length=1)
    recorded_at_utc: datetime
    preprocessing_config_version: str = Field(min_length=1)
    splits: tuple[DatasetSplitSummary, ...]

    def verify_split_leakage(self) -> None:
        """Raise ValueError if speakers overlap across train/dev/eval splits."""
        seen: dict[str, str] = {}
        for split in self.splits:
            for spk in split.speaker_ids:
                prev_split = seen.get(spk)
                if prev_split is not None and prev_split != split.split_name:
                    raise ValueError(
                        f"Speaker leakage in dataset '{self.dataset_id}': "
                        f"speaker '{spk}' appears in both '{prev_split}' and '{split.split_name}'."
                    )
                seen[spk] = split.split_name


def compute_protocol_sha256(lines: list[str]) -> str:
    """Compute canonical SHA-256 over protocol lines for split reproducibility."""
    digest = hashlib.sha256()
    for line in sorted(lines):
        digest.update(line.encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def save_dataset_manifest(manifest: DatasetManifest, path: str | Path) -> Path:
    """Validate leakage rules and write manifest JSON to disk."""
    manifest.verify_split_leakage()
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    return out


def load_dataset_manifest(path: str | Path) -> DatasetManifest:
    """Load and validate a dataset manifest JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    manifest = DatasetManifest.model_validate(raw)
    manifest.verify_split_leakage()
    return manifest
