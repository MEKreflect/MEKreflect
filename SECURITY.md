# Security Policy

MEKreflect treats security vulnerabilities in `MEKreflect/MEKreflect` (including policy evaluation bypasses, loopback browser perimeter issues, filesystem containment escapes, subprocess boundary bugs, and receipt or Passport verifier flaws) as highest-priority engineering defects.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue or pull request for suspected security vulnerabilities.

Report issues privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):** Navigate to `Security -> Advisories -> Report a vulnerability` on `https://github.com/MEKreflect/MEKreflect`.
2. **Direct Email:** Send details to `info@mekreflect.com` with subject `[SECURITY] MEKreflect`.

Include:

- Release tag or commit SHA, Python version (`python3 --version`), and OS (`uname -srm`).
- Minimal offline reproduction steps running strictly on loopback or disposable temporary directories.
- Expected fail-closed behavior versus observed behavior.

## Offline Artifact Verification

- **Repository Integrity:** Verify every tracked file offline against root `SHA256SUMS.txt`:
  - macOS: `shasum -a 256 -c SHA256SUMS.txt`
  - Linux: `sha256sum -c SHA256SUMS.txt`
- **Release Archive Provenance:** Verify published release tarballs using Sigstore Cosign and GitHub SLSA Build Level 2 attestations attached to each GitHub Release.
- **Notarized macOS Binaries:** For signed binary verification instructions and Apple Developer ID alignment, see [`MEKreflect/.github/SECURITY.md`](https://github.com/MEKreflect/.github/blob/main/SECURITY.md) and [`https://mekreflect.com/developers/SHA256SUMS`](https://mekreflect.com/developers/SHA256SUMS).

## Response Targets

- **Acknowledgment:** Within 72 hours.
- **Remediation:** Within 14 days for confirmed high-severity defects, paired with regression tests and updated `SHA256SUMS.txt`.
- **Safe Harbor:** Good-faith security research conducted strictly against local copies of MEKreflect software is welcomed and authorized.
