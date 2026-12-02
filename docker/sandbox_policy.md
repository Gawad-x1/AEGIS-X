# AX-607 — Isolated URL Inspection Sandbox Policy

## 1. Non-Negotiable Isolation Rules

1. **Zero On-Device Execution:** Suspicious URLs, redirects, `.apk`, `.exe`, `.msi`, or script payloads are **never** fetched or executed on the mobile device.
2. **Disposable Container Per/Bounded Worker:** Dynamic URL fetching runs inside an ephemeral Docker container with:
   - `--read-only` root filesystem and tmpfs size caps
   - `--cap-drop=ALL`, `--security-opt=no-new-privileges`
   - Non-root unprivileged UID
   - Hard CPU/memory (`--memory=256m --cpus=0.5`) and timeout (`<= 6s`) limits
3. **Egress & SSRF Firewall:**
   - Container egress network blocks RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), multicast, and CGNAT (`100.64.0.0/10`).
   - Every redirect hop re-runs `SsrfGuard` (`ai_engine/url/ssrf.py`) before opening any socket.
4. **Binary Non-Execution:** Downloaded binary files (`.apk`, `.exe`, etc.) are never executed; inspection stops at MIME/header/size check or static hash reputation lookup.
