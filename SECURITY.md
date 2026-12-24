# Security Policy

## Reporting a Vulnerability

Because Isola manages local proxy routing, credential isolation (`CLAUDE_CONFIG_DIR` / Keychain separation), macOS `sandbox-exec` Seatbelt profiles, and optional root `pf` firewall rules, we take security issues — especially **fail-open leaks, privilege escalation, command injection, or cross-account credential/IP mixing** — seriously.

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using GitHub Security Advisories:

- **GitHub Security Advisories**: https://github.com/erywim/isola/security/advisories/new

When reporting, please include as much of the following as possible:
- A clear description of the vulnerability and its security impact (e.g., direct IP leak, sandbox escape, privilege escalation in `pfguard`, secret disclosure).
- Step-by-step reproduction instructions or a minimal proof of concept.
- Affected macOS version, CPU architecture, and Isola version/commit SHA.
- Any suggested fix or mitigation, if you have one.

We aim to acknowledge reports within **72 hours** and work with you on a coordinated fix and disclosure timeline.

## Security Design Principles

Isola follows a **fail-closed** model:
- Local `sing-box` configs must never fall back to a `direct` outbound for protected accounts.
- Sensitive proxy credentials (`password`, `uuid`, `token`, Clash API secrets) are redacted from IPC payloads sent to the frontend WebView and kept out of logs.
- Optional privileged operations (such as installing the `pf` anchor daemon) are isolated to explicit user-triggered actions and validated against fixed constants in `src-tauri/src/guard_spec.rs`.
- Third-party runtime binaries downloaded from inside the app (`sing-box`, `LuLu`) are fetched over HTTPS from official upstream releases and verified (checksum / Apple code signature where applicable).

## Out of Scope

- Third-party vulnerabilities inside upstream tools (`sing-box`, Clash Verge / Mihomo, LuLu, Docker, Claude Code, Antigravity) — please report those directly to the respective upstream maintainers.
- Issues requiring pre-existing arbitrary root code execution on the host machine.
