# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0-preview.2] - 2026-12-23

### Changed

- Renamed HIBP provider metrics from `password_screening.*` to `hibp_password_screening.*` to distinguish provider-level measurements from future end-to-end composite metrics.
- Clarified in documentation and the MVC sample README that HIBP metrics describe provider behavior and may differ from the final composite outcome when a fallback provider is configured.

## [1.0.0-preview.1] - 2026-12-23

### Added

- Provider-agnostic password screening contracts (`IPasswordScreeningService`, `IPasswordScreeningProvider`) and registration helpers.
- Fallback-first provider composition that stops on the first `Breached` or `NotBreached` result and continues to later providers only on `NotVerified`.
- Have I Been Pwned (HIBP) Pwned Passwords provider using k-anonymity, deliberate SHA-1/NTLM hashing, HTTPS enforcement, bounded response parsing, outbound token-bucket rate limiting, and provider metrics.
- Optional FusionCache range response caching with conditional revalidation, stale fallback on transport failures, distributed L2 cache support, and cache metrics.
- ASP.NET Core Identity password validator integration with `Allow`, `Reject`, and `AllowAndRequireChange` policies and an `IPasswordScreeningUserState<TUser>` adapter.
- MVC Identity sample, unit/integration/contract/property tests, Trim/AOT analysis, MinVer versioning, and package smoke checks.
- CI workflows for build/test/packaging, vulnerability scanning, Semgrep, live HIBP tests, and mutation testing.

[Unreleased]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.2...HEAD
[1.0.0-preview.2]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.1...v1.0.0-preview.2
[1.0.0-preview.1]: https://github.com/aotkidych/BreachScreening/releases/tag/v1.0.0-preview.1
