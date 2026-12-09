# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability in any OpenA2A project, please report it responsibly.

**Email:** info@opena2a.org

Please include:
- Description of the vulnerability
- Steps to reproduce
- Affected tool/version
- Potential impact

We will acknowledge receipt within 48 hours and provide a timeline for remediation.

## Scope

This policy covers all repositories under the [opena2a-org](https://github.com/opena2a-org) GitHub organization.

## Known advisories

This section covers what you inherit by installing `opena2a-cli`, not the whole organization. It
exists so a reporter can tell what we already know about from what is new. Last checked 2026-08-25.

### adm-zip (GHSA-xcpc-8h2w-3j85): resolved

- **What it was.** "adm-zip: Crafted ZIP file triggers 4GB memory allocation." High, CVSS 7.5,
  reached transitively through `opena2a-cli` to `hackmyagent` to `onnxruntime-node` to `adm-zip`;
  no code in this repository calls `adm-zip`. Advisory:
  <https://github.com/advisories/GHSA-xcpc-8h2w-3j85>
- **Why it is gone.** `onnxruntime-node@1.29.0` declares `adm-zip: ^0.6.0`, the patched range.
  `hackmyagent@0.30.0`, which this CLI pins, declares `onnxruntime-node: ^1.27.0`, so a fresh
  install resolves `adm-zip@0.6.1` or a later 0.6 release; `0.6.1` is also the version this
  repository's root `overrides` pins. Measured 2026-08-25, when the newest release was `0.6.0`;
  the consumer-resolution audit that gated this advisory now finds zero high or critical
  advisories in the published closure.
- **Verify.** `npm ls adm-zip` in the tree where you installed shows `0.6.1` or later (`0.6.0`
  itself is affected by GHSA-vwc7-r8mq-g2x9, which covers versions up to and including `0.6.0`),
  and `npm audit --omit=dev` reports no adm-zip advisory. If it shows an older version, reinstall.

## Change control

Changes to the automated review and release configuration (everything under
`.github/`) need an approval on the pull request's current head commit, which
a required status check enforces. Ordinary pull requests are gated by status
checks alone.
