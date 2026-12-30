# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Clarified the logging privacy boundary: library log messages and structured properties exclude the password, full hash, and prefix, while host-supplied handler/resilience/mapper exception payloads are logged verbatim and must be kept free of sensitive request details or redacted by the logging pipeline. Added service/cache boundary tests.
- Converted library logging to internal source-generated `[LoggerMessage]` `ILogger` extension methods with stable `EventId`s per category, and documented the event IDs.
- HIBP completion debug logs (event `1009`) now include `FailureReason` so log and metric dimensions can be correlated.
- Unified HIBP timeout warnings into event `1003` using one template with an optional exception.
- Lowered `PasswordTooLong` and outbound HIBP rate-limit rejection logs from `Warning` to `Debug` to reduce warning amplification from untrusted input, and documented per-attempt log volume/filtering guidance.
- HIBP range cache validation now logs a malformed cached entry warning once per cached entry instance instead of repeating the warning on every request while the invalid entry remains cached.

## [1.0.0-rc.1] - 2026-12-29

### Changed

- API freeze for 1.0.0: promoted the public API baseline entries to `PublicAPI.Shipped.txt`; no runtime behavior changes since `1.0.0-preview.7`.

## [1.0.0-preview.7] - 2026-12-28

### Added

- Added composite screening metrics on the `BreachScreening.Password` meter (`password_screening.requests`, tagged with the final `outcome`: `breached`, `not_breached`, or `not_verified`) and blacklist provider metrics on the `BreachScreening.Password.Blacklist` meter (`blacklist_password_screening.requests`, tagged with `outcome`: `breached` or `no_decision`); meter names are exposed via `PasswordScreeningDiagnostics` and `BlacklistPasswordScreeningDiagnostics`, and metrics are recorded only when subscribed.
- Added unit and cross-package integration tests covering composite/blacklist metrics, multi-provider fallbacks, and short-circuit behavior.

### Changed

- MVC sample now subscribes to the composite and blacklist meters in OpenTelemetry and documents their metrics.
- Extracted HIBP range response creation for cached and upstream bodies into `HibpRangeResponseFactory`.
- Refactored HIBP range response parsing to use shared `LineBreak` helpers and an extracted internal `SuffixMatchState`, replacing scattered `ref` parameters with encapsulated per-request state; added unit tests for line-break helpers and parser state.
- HIBP range cache streaming validation now uses stack-allocated read/line buffers.
- Refactored HIBP range cache internals by extracting cached-entry validation, response-body reading, and pooled stream ownership transfer into `HibpRangeCacheEntryValidator`, `HibpRangeResponseBodyReader`, and `RecyclableStreamLease`; removed the dead streaming-validation branch and redundant Content-Length overflow flag.
- Added unit tests for known `Content-Length` early EOF/extra-byte handling and `DecompressToStream` gzip length validation.
- Documented avoiding repeated configuration binding inside `AddHibpPasswordScreening` callbacks.
- Clarified that invalid HIBP range cache entries are ignored for the current request and replaced by the next cacheable write (or expire) rather than removed unconditionally.
- Shared HIBP hash-length and max-line-length constants with the cache validator, and validated the embedded blacklist hash resource length is a multiple of 16 bytes.

### Fixed

- HIBP range cache now rejects response bodies that end before their declared `Content-Length` with `InvalidDataException` instead of truncating and caching them.
- HIBP `BaseAddress` validation now rejects URIs containing user information (`user:pass@`), preventing credentials from appearing in cache keys.
- Identity `PasswordScreeningValidator` now switches explicitly on `PasswordScreeningStatus`; `NoDecision` and undefined statuses are treated as `NotVerified` (with a warning) instead of verified success, so they cannot clear the required-password-change flag.

## [1.0.0-preview.6] - 2026-12-27

### Changed

- HIBP range cache now performs a fresh-only FusionCache lookup first, so fresh cache hits require a single cache read; stale entries are fetched only when the fresh lookup misses.
- HIBP range response matching now streams lines incrementally through a bounded line buffer instead of buffering the full response body, avoiding `StringBuilder` growth copies, the full-body `ToString()` copy, and intermediate `Array.Resize` allocations on cached and live responses.
- HIBP range cache now validates and serves gzip-compressed cached bodies from a single pooled decompression pass (including stale revalidation and fallback paths) instead of decompressing twice or allocating a full decompressed `byte[]` per hit; invalid or oversized compressed entries are still rejected as cache misses.
- MVC sample now binds `Hibp:RateLimiting` configuration once at startup instead of rerunning configuration binding inside the per-resolution options callback.
- HIBP provider and range cache metrics now check `Instrument.Enabled` before constructing `TagList` or recording, avoiding tag allocations when no listener is subscribed.
- SHA-1 and NTLM password hashing now use bounded stack-allocated buffers instead of per-call heap `byte[]` allocations while preserving buffer zeroing and max-length validation.
- Blacklist screening now reuses cached completed tasks for `Breached` and `NoDecision` outcomes, avoiding a per-call `Task.FromResult` allocation.
- HIBP range cache response-body buffering now reads directly into a single `byte[]` when `Content-Length` is known and uses a pooled `RecyclableMemoryStream` when unknown, reducing `MemoryStream` growth and copy allocations on cache misses.
- HIBP screening debug completion logging now checks `ILogger.IsEnabled(LogLevel.Debug)` before formatting its arguments, avoiding per-request logging argument allocations when debug logging is disabled.
- Added allocation guardrail tests for compressed and uncompressed fresh cache hits, cache misses, and maximum-size range response parsing, and tightened the matcher allocation bound from 16 MiB to 64 KiB.
- HIBP provider construction is now deferred until the HIBP provider is actually invoked, avoiding HIBP options/HttpClient/provider setup on blacklist-short-circuited requests; DI-created HIBP services also skip redundant constructor options validation.

## [1.0.0-preview.5] - 2026-12-26

### Added

- Added `PasswordScreeningStatus.NoDecision` (`3`) and `PasswordScreeningResult.NoDecision` so composer providers can abstain and let later providers decide without recording a failure; composite screening continues on `NoDecision`, preserves the first `NotVerified` failure reason, and returns `NotBreached` when all providers return `NoDecision`.
- Added `BreachScreening.Password.Blacklist` package with 1,000 embedded XxHash128 (128-bit) common-password hashes as an embedded binary resource (no plaintext), `BreachScreening.Password` compatibility via `AddBlacklistPasswordScreening()`, optional `BlacklistPasswordScreeningOptions`/additional-password configuration (up to 1,000,000 entries) with `IValidateOptions` and `ValidateOnStart`, provider priority via `IPasswordScreeningProvider.Order` and `PasswordScreeningProviderOrders` constants making blacklist first regardless of registration order, and `Breached(1)`/`NoDecision` semantics; wired into unit/integration tests, package smoke, trim analysis, and the MVC sample.

### Changed

- Lowered `PasswordScreeningContext.MaxPasswordLength` from 1024 to 128 characters.
- Clarified that `HibpRangeCacheOptions.FailSafeMaxDuration` is the total cache lifetime from the last write or successful `304` revalidation, not an additional stale window after `Duration`; with the defaults, stale fallback is available for roughly 4 days after 72-hour freshness expires.
- Clarified oversized-response behavior in the technical documentation: `invalid_response` without the cache package, and `Unavailable` (not cached) when the cache handler enforces the 1 MiB cap.
- Rephrased the core package README so internal provider composition is described through the public `IPasswordScreeningService`/`AddPasswordScreening()` contract.
- Corrected sample README punctuation and technical-doc wording around the public HIBP provider and configurable hashing/prefix options.

### Fixed

- HIBP range cache stale fallback now also covers transport `IOException` failures thrown while sending the request before response headers are received, in addition to response-body read failures.
- HIBP outbound rate limiting now consumes one token per outbound attempt (including retries from host resilience handlers) regardless of whether resilience is registered before or after `AddHibpPasswordScreening`; previously retries ran inside the rate limiter when resilience was chained after screening.
- HIBP screening now propagates caller cancellation instead of reporting `Unavailable` or `Timeout` when transport exceptions occur after cancellation was requested.

## [1.0.0-preview.4] - 2026-12-25

### Changed

- Each source package now ships its own NuGet README instead of reusing the repository root README.
- HIBP range cache now stores compressible range responses as standard gzip bytes using built-in `GZipStream` (~47% smaller on recorded fixtures) and decompresses cached payloads on hits; tiny/incompressible and legacy raw entries remain supported. Added `CompressionEnabled` (default `true`) and `CompressionLevel` (default `Optimal`) options for new writes; reads always detect gzip magic.
- Documented why the HIBP range cache stores prefix-range responses, including the k-anonymity and privacy/security reasons.
- Renamed internal cache handler types to `CachingHibpPrefixRangeHandler` and `CachingHibpPrefixRangeHandlerOrderingFilter` to reflect prefix-range caching.

### Fixed

- HIBP range cache stale fallback now also covers transport `HttpRequestException`/`IOException` failures while reading a refreshed response body after headers are received, instead of returning `Unavailable` when a valid retained cached body exists.

## [1.0.0-preview.3] - 2026-12-24

### Changed

- HIBP range cache now serves fresh entries directly for the full `Duration` (including entries with `ETag` / `Last-Modified`) and only sends conditional revalidation requests after an entry becomes stale; a `304 Not Modified` refreshes the freshness and fail-safe windows.
- Updated HIBP range cache default `Duration` to 72 hours; `FailSafeMaxDuration` remains 7 days.
- Added 5% `MemoryCache` compaction headroom (`SizeLimit = ceil(MaxEntries / 0.95)`) so the post-compaction low watermark stays at or above `MaxEntries`.
- Clarified HIBP range cache terminology, behavior, eviction, memory documentation, and why repeated popular passwords—not distinct top-list passwords—drive L1 cache hits.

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

[Unreleased]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-rc.1...HEAD
[1.0.0-rc.1]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.7...v1.0.0-rc.1
[1.0.0-preview.7]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.6...v1.0.0-preview.7
[1.0.0-preview.6]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.5...v1.0.0-preview.6
[1.0.0-preview.5]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.4...v1.0.0-preview.5
[1.0.0-preview.4]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.3...v1.0.0-preview.4
[1.0.0-preview.3]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.2...v1.0.0-preview.3
[1.0.0-preview.2]: https://github.com/aotkidych/BreachScreening/compare/v1.0.0-preview.1...v1.0.0-preview.2
[1.0.0-preview.1]: https://github.com/aotkidych/BreachScreening/releases/tag/v1.0.0-preview.1
