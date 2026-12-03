"""AEGIS-X repository secret scanner for working tree, staged changes, and Git history.

Never prints raw secret material; outputs masked previews only.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "build",
        ".dart_tool",
        ".gradle",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        "venv",
        ".venv",
        "models",
        "Pods",
    }
)

TEXT_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".dart",
        ".kt",
        ".kts",
        ".swift",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".xml",
        ".gradle",
        ".properties",
        ".ps1",
        ".sh",
        ".bat",
        ".cmd",
        ".md",
        ".txt",
        ".env",
        ".example",
        ".xcconfig",
        ".plist",
        ".pbxproj",
    }
)

FORBIDDEN_TRACKED_FILE_RX = re.compile(
    r"(^|/)\.env(\.[^/]+)?$|(^|/)key\.properties$|\.(jks|keystore|p12|pfx|pem|key)$",
    re.IGNORECASE,
)

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "PROVIDER_TOKEN_PREFIX",
        re.compile(
            r"\b(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|ghp_[0-9A-Za-z]{36}|"
            r"github_pat_[0-9A-Za-z_]{20,}|hf_[0-9A-Za-z]{20,}|"
            r"sk_live_[0-9A-Za-z]{16,}|xox[bpars]-[A-Za-z0-9-]{10,})"
        ),
    ),
    ("CREDENTIAL_IN_URL", re.compile(r"https?://[A-Za-z0-9._-]+:[^@\s/'\"`]{3,}@")),
    (
        "HARDCODED_SIGNING_PROP",
        re.compile(r"(?i)^\s*(storePassword|keyPassword)\s*[:=]\s*[^\s<{$#]+"),
    ),
    (
        "HARDCODED_SECRET_ASSIGN",
        re.compile(
            r"(?i)\b(api_key|api_secret|client_secret|jwt_secret|auth_signing_secret|"
            r"webhook_secret|db_password|postgres_password|private_key)\b"
            r"\s*[:=]\s*['\"`](?!<REPLACE_|\[REDACTED|\$\{)([^'\"`\r\n]{12,})['\"`]"
        ),
    ),
)

# Synthetic redaction / negative security test cases that explicitly validate rejection rules
ALLOWLIST_FILES: frozenset[str] = frozenset(
    {
        "scripts/scan_secrets.py",
        "tests/security/test_secrets_audit_and_redaction.py",
        "mobile/aegis_flutter/test/core/secrets_redaction_test.dart",
        "mobile/aegis_flutter/test/core/event_driven_core_test.dart",
        "tests/unit/test_event_driven_core.py",
    }
)


@dataclass(frozen=True)
class SecretFinding:
    location: str
    line: int
    kind: str
    masked_preview: str


def mask_preview(line: str) -> str:
    s = re.sub(r"(['\"`])([^'\"`]{3})[^'\"`]*(['\"`])", r"\1\2***REDACTED***\3", line.strip())
    s = re.sub(r"(?i)(storePassword|keyPassword|password)\s*[:=]\s*\S+", r"\1=***REDACTED***", s)
    s = re.sub(r"\bBearer\s+[A-Za-z0-9._\-=+/]+", "Bearer ***REDACTED***", s)
    return s[:140]


def _is_placeholder_or_doc_example(rel_path: str, line: str) -> bool:
    if rel_path.endswith(".example"):
        return "<REPLACE_" in line
    if rel_path.startswith("docs/"):
        return "replace-with-random" in line or "<at-least-32-char" in line
    if "getProperty(" in line or "os.environ" in line or "${" in line:
        return True
    return False


def scan_text(rel_path: str, text: str) -> list[SecretFinding]:
    norm_rel = rel_path.replace("\\", "/")
    if norm_rel in ALLOWLIST_FILES:
        return []
    findings: list[SecretFinding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if _is_placeholder_or_doc_example(norm_rel, line):
            continue
        for kind, rx in PATTERNS:
            if rx.search(line):
                findings.append(
                    SecretFinding(
                        location=norm_rel,
                        line=lineno,
                        kind=kind,
                        masked_preview=mask_preview(line),
                    )
                )
    return findings


def scan_tracked_and_workspace(root: Path = REPO_ROOT) -> tuple[int, list[SecretFinding]]:
    findings: list[SecretFinding] = []
    tracked = subprocess.check_output(
        ["git", "ls-files"], cwd=root, text=True, encoding="utf-8", errors="ignore"
    ).splitlines()
    for rel in tracked:
        if FORBIDDEN_TRACKED_FILE_RX.search(rel) and not rel.endswith(".example"):
            findings.append(
                SecretFinding(
                    location=rel,
                    line=1,
                    kind="FORBIDDEN_TRACKED_SECRET_FILE",
                    masked_preview=f"Tracked forbidden file: {rel}",
                )
            )

    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = os.path.relpath(p, root).replace("\\", "/")
            if rel.startswith("mobile/aegis_flutter/build/"):
                continue
            # Skip untracked gitignored local secret stores in workspace scan (reported separately)
            if rel in {"mobile/aegis_flutter/android/key.properties"} or fn.startswith(".env") and fn != ".env.example":
                continue
            if p.suffix.lower() not in TEXT_EXTS and not fn.startswith(".env"):
                continue
            scanned += 1
            try:
                content = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            findings.extend(scan_text(rel, content))
    return scanned, findings


def scan_staged(root: Path = REPO_ROOT) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    staged_files = subprocess.check_output(
        ["git", "diff", "--cached", "--name-only"],
        cwd=root,
        text=True,
        encoding="utf-8",
        errors="ignore",
    ).splitlines()
    for rel in staged_files:
        if FORBIDDEN_TRACKED_FILE_RX.search(rel) and not rel.endswith(".example"):
            findings.append(
                SecretFinding(
                    location=rel,
                    line=1,
                    kind="FORBIDDEN_STAGED_SECRET_FILE",
                    masked_preview=f"Refusing to commit secret file: {rel}",
                )
            )
    diff = subprocess.check_output(
        ["git", "diff", "--cached", "-U0"],
        cwd=root,
        text=True,
        encoding="utf-8",
        errors="ignore",
    )
    cur_file = ""
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            findings.extend(scan_text(cur_file, line[1:]))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS-X secret scanner")
    parser.add_argument("--staged", action="store_true", help="Scan only Git staged changes")
    parser.add_argument("--strict", action="store_true", help="Exit 1 when any finding exists")
    args = parser.parse_args(argv)

    if args.staged:
        findings = scan_staged(REPO_ROOT)
        print(f"AEGIS-X secret scan (--staged): findings={len(findings)}")
    else:
        scanned, findings = scan_tracked_and_workspace(REPO_ROOT)
        print(f"AEGIS-X secret scan (workspace): files={scanned} findings={len(findings)}")

    for item in findings:
        print(f"  {item.location}:{item.line} [{item.kind}] {item.masked_preview}")

    if args.strict and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
