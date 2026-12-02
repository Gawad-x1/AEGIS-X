"""Speaker embedding similarity scoring (AX-305)."""

from __future__ import annotations

import numpy as np


def cosine_similarity(emb_a: np.ndarray, emb_b: np.ndarray) -> float:
    """Compute bounded cosine similarity in [-1.0, 1.0] between two 1-D embeddings."""
    a = np.asarray(emb_a, dtype=np.float64).reshape(-1)
    b = np.asarray(emb_b, dtype=np.float64).reshape(-1)
    if a.shape != b.shape or a.size == 0:
        raise ValueError(f"Incompatible embedding shapes: {a.shape} vs {b.shape}.")
    if not (np.all(np.isfinite(a)) and np.all(np.isfinite(b))):
        raise ValueError("Embeddings must contain only finite values.")

    norm_a = float(np.linalg.norm(a))
    norm_b = float(np.linalg.norm(b))
    if norm_a <= 1e-8 or norm_b <= 1e-8:
        raise ValueError("Cannot compute cosine similarity for zero-norm embedding.")

    sim = float(np.dot(a, b) / (norm_a * norm_b))
    return float(np.clip(sim, -1.0, 1.0))


class SpeakerScorer:
    """Reproducible similarity scorer with optional cohort S-normalization."""

    def __init__(self, cohort_embeddings: np.ndarray | None = None) -> None:
        self._cohort: np.ndarray | None = None
        if cohort_embeddings is not None:
            arr = np.asarray(cohort_embeddings, dtype=np.float64)
            if arr.ndim != 2 or arr.shape[0] < 2:
                raise ValueError("cohort_embeddings must have shape (N >= 2, D).")
            norms = np.linalg.norm(arr, axis=1, keepdims=True)
            if np.any(norms <= 1e-8):
                raise ValueError("Cohort contains zero-norm embedding.")
            self._cohort = arr / norms

    def score(self, enrolled_embedding: np.ndarray, test_embedding: np.ndarray) -> float:
        """Return raw cosine similarity, or S-normalized z-score mapped via sigmoid if cohort set."""
        raw_cos = cosine_similarity(enrolled_embedding, test_embedding)
        if self._cohort is None:
            return raw_cos

        enr = np.asarray(enrolled_embedding, dtype=np.float64).reshape(-1)
        tst = np.asarray(test_embedding, dtype=np.float64).reshape(-1)
        enr = enr / float(np.linalg.norm(enr))
        tst = tst / float(np.linalg.norm(tst))

        enr_cohort = self._cohort @ enr
        tst_cohort = self._cohort @ tst

        mu_e, std_e = float(np.mean(enr_cohort)), max(1e-6, float(np.std(enr_cohort)))
        mu_t, std_t = float(np.mean(tst_cohort)), max(1e-6, float(np.std(tst_cohort)))
        s_norm = 0.5 * (((raw_cos - mu_e) / std_e) + ((raw_cos - mu_t) / std_t))
        return float(round(s_norm, 6))
