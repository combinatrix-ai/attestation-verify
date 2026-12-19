# Changelog

All notable changes to this project are documented in this file.

## Unreleased

- Accept Rekor v1 tree changes under the same public-good hostname and signing
  key in `Verifier::github_public_good`. Explicit checkpoint pins remain exact.

## 0.1.1

- Add `GithubPolicy::tag_release` to check the same exact tag on the source
  and signing workflow, with optional numeric source ID pins.
- Add `Verifier::github_public_good` to bind the embedded trust root to
  the exact Rekor v1 checkpoint origin.
- Require serde_json 1.0.157 or later and refresh yanked dependencies.

## 0.1.0

Initial crates.io release.

- Verify GitHub Actions SLSA provenance bundles fully offline.
- Enforce DSSE, Rekor v1 SET/inclusion/checkpoint, Fulcio/X.509, SCT, subject,
  and GitHub identity-policy checks as one fail-closed chain.
- Support embedded public-good or caller-supplied Sigstore trust roots.
- Bound attacker-controlled parsing, allocation, and checkpoint-signature
  work.
- Test against real GitHub fixtures, the supported sigstore-conformance
  subset, differential `gh attestation verify` behavior, and fuzz targets.
