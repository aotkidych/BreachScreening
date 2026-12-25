# Testing

This document maps the BreachScreening test implementation and quality gates. Tests target `net10.0` and run with xUnit; run `dotnet` build/test/pack invocations sequentially because parallel runs in the same workspace can lock output files or corrupt restore state.

## Test projects

| Project | Focus |
|---|---|
| `tests/BreachScreening.Password.Hibp.Tests` | Core contracts and composition, HIBP provider options/validation, SHA-1/NTLM hashing, suffix parsing, URI building, outbound rate limiting, metrics/logging, contract/allocation tests, FsCheck properties, and provider integration tests (host startup, resilience, real loopback HTTP transport, live HIBP opt-in). |
| `tests/BreachScreening.Password.Hibp.Cache.Tests` | Cache handler behavior, options/configuration validation, gzip compression, cache metrics, handler races, distributed L2 round-trips, fault injection, concurrency, resilience/rate-limit ordering, revalidation/stale fallback/retention, and cache contract tests. |
| `tests/BreachScreening.Password.Blacklist.Tests` | Embedded HMAC-SHA256 hash data shape/chaining, hash-builder creation, match/miss behavior, options validation/loading, additional-password registration, provider ordering by `Order` regardless of registration order, cancellation/DI composition, and HIBP integration tests (blocked passwords skip HIBP; misses continue to HIBP and preserve failures). |
| `tests/BreachScreening.Password.AspNetCore.Identity.Tests` | Identity validator unit tests, options/user-state validation, DI registration, and `UserManager<TUser>` pipeline tests with a real `InMemoryUserPasswordStore` and data protection/token providers. |
| `tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests` | End-to-end HTTP tests against the MVC sample using `WebApplicationFactory<Program>` and AngleSharp for forms, cookies, and anti-forgery tokens. The sample consumes published `BreachScreening.*` packages (`BreachScreeningPackageVersion`); rerun `eng/update-sample-package-version.ps1` after publishing a package release. |

Server fixtures live in `tests/Fixtures/Hibp/` and are linked into the Hibp and Cache test outputs as `None` items. They are recorded real HIBP response shapes and must not be edited; contract tests assert exact counts and formats.

## Layers and gates

| # | Layer / gate | Where it runs | What it covers |
|---|---|---|---|
| 1 | Unit tests | All xUnit projects | Pure logic: option validation, hashing, suffix matching, URI builder, result/context invariants, validator policies, cache compression, cache keys/metrics, ordering filters. |
| 2 | Property-based tests | `BreachScreening.Password.Hibp.Tests/PropertyBased` | Deterministic FsCheck properties (`[Property(MaxTest = ...)]`) for parser, URI builder, context, and options validation. |
| 3 | Contract and guardrail tests | Hibp/Cache `Contract` folders and fixtures | Recorded HIBP fixture parsing/caching, provider/cache response-size limits kept in sync, and the 1 MiB parsing allocation guardrail. |
| 4 | Integration tests | `Integration` folders plus internal pipeline tests | Real DI composition, `IConfiguration` binding, host startup validation, resilience/retry mapping, rate limiting, cache lifecycle/concurrency/distributed/fault behavior, observability, and `SocketsHttpHandler` behavior through `RawHttpServer`. |
| 5 | Identity and MVC end-to-end tests | Identity tests and MVC tests | `UserManager.CreateAsync`/`ChangePasswordAsync`/`ResetPasswordAsync` policies and cache revalidation; sample registration, login, change/add/reset password flows, local blacklist short-circuiting HIBP, fail-open `AllowAndRequireChange`, and temporary SQLite isolation. |
| 6 | Package smoke test | `eng/package-smoke` (CI and `eng/run-local-checks.ps1`) | Restores only packed `.nupkg` files from `artifacts/packages`, builds a standalone consumer, and exercises HIBP NTLM screening, cache fresh hit, Identity validation, `304` revalidation, stale fallback against a local TCP server, and blacklist package behavior. |
| 7 | Trim and AOT analysis | `eng/trim-analysis` | Publishes a `PublishTrimmed` consumer with trim/AOT analyzers and `TreatWarningsAsErrors`; local script uses `win-x64`, CI also publishes `linux-x64`. |
| 8 | Live HIBP contract test | `BreachScreening.Password.Hibp.Tests` (`Category=Live`) | Opt-in check against the real Pwned Passwords API. Skipped by default; enable with `BREACH_SCREENING_RUN_LIVE_TESTS=1` or the manual/weekly `Live Tests` workflow. Never make it a PR dependency. |
| 9 | Mutation testing | `.github/workflows/mutation.yml` | Stryker.NET 5.2.0 with `stryker-config.json`, run manually/weekly only; do not add it as a PR gate. |

Additional quality and security gates:

- **Public API compatibility:** `PublicAPI.Shipped.txt`/`PublicAPI.Unshipped.txt` in each `src` project are enforced by `Microsoft.CodeAnalysis.PublicApiAnalyzers`; `RS0016`/`RS0017`/`RS0018` fail the build.
- **NuGet vulnerability scan:** `eng/run-local-checks.ps1` and `.github/workflows/build.yml` check direct and transitive packages; CI fails on vulnerabilities. Ensure NuGet advisory data is reachable when interpreting local results.
- **Semgrep CE:** `.github/workflows/semgrep.yml` runs `semgrep scan --config auto --error` on PRs and pushes.

## Test implementation steps

1. **Choose the lowest layer that proves the behavior.**
   - Pure parsing/validation/hashing/compression logic belongs in unit tests.
   - Parser/URI/options invariants with wide input spaces belong in deterministic FsCheck properties.
   - Recorded HIBP payloads and cross-package constants belong in contract tests.
   - DI registration, options binding, HTTP pipeline ordering, resilience, caching, and observability need integration tests.
2. **Use the real pipeline for pipeline behavior.** Use `AddHibpPasswordScreening`, `AddHibpRangeCache`, and `AddPasswordScreeningValidator<TUser>` with a stub primary handler for most cases; use `RawHttpServer` when the test depends on real `SocketsHttpHandler` behavior (gzip/deflate, chunked bodies, resets, redirects, TLS, timeouts).
3. **Keep failure tests at the right boundary.** Verify cache stale fallback and response-size exceptions at the handler layer, and provider status/failure reasons at the service layer; avoid claiming stale fallback for timeouts, cancellation, non-success statuses, oversized bodies, corrupt data, or host resilience rejections.
4. **Use short timing windows deliberately.** Cache tests use `Duration` around 50–400 ms and explicit `Task.Delay` margins; preserve enough headroom for loaded CI machines when adjusting timings or retention windows.
5. **Isolate metrics assertions.** Tests using the global `MeterListener` (`MetricsCapture`) belong to `[Collection("HibpMetrics")]` or `[Collection("HibpRangeCacheMetrics")]` (both disable parallelization); keep `MetricsCapture` thread-safe. Prefer a custom `IMeterFactory` when testing `System.Net.Http` metrics.
6. **Keep secrets and plaintext out of tests and logs.** Use the known test password `"password"` only for screening behavior; assert that logs/metrics do not contain passwords, full hashes, or prefixes.
7. **Update public API files for public changes.** Add new or changed public symbols to `PublicAPI.Unshipped.txt`; never remove shipped entries without a deliberate breaking-change release.
8. **Run verification before pushing.**
   - Focused: `dotnet test tests/<project>/<project>.csproj --configuration Release --filter "FullyQualifiedName~Name"`
   - Full local pipeline: `powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\run-local-checks.ps1` (restore, Release build/tests, trim/AOT, vulnerability scan, pack, package smoke)
   - Manual CI equivalents:
     ```powershell
     dotnet restore BreachScreening.slnx
     dotnet build BreachScreening.slnx --configuration Release --no-restore
     dotnet test BreachScreening.slnx --configuration Release --no-build
     dotnet pack BreachScreening.slnx --configuration Release --no-build --output artifacts/packages
     ```

## Coverage map by behavior

| Behavior | Primary coverage |
|---|---|
| Context/result invariants and failure reasons | `PasswordScreeningContextTests`, `PasswordScreeningResultTests`, `CompositePasswordScreeningServiceTests` |
| Local blacklist pre-check and NoDecision composition | `BlacklistPasswordScreeningTests`, `BlacklistHibpIntegrationTests`, `NoDecisionCompositionIntegrationTests` |
| HIBP options, hashing, URI, parsing bounds | `HibpPasswordScreeningOptionsTests`, `HibpPasswordScreeningOptionsValidatorTests`, `Sha1PasswordHasherTests`, `NtlmPasswordHasherTests`, `HibpRangeUriBuilderTests`, `HibpRangeSuffixMatcherTests`, property tests |
| HIBP transport, timeout, failure mapping, metrics/logging | `HibpPasswordScreeningServiceTests`, `ObservabilityIntegrationTests`, `RealHttpTransportIntegrationTests`, `ResiliencePipelineIntegrationTests`, `HostStartupIntegrationTests` |
| Outbound rate limiting and handler ordering | `HibpRateLimitingTests`, `HibpRateLimitingHandlerOrderingFilterTests`, `RateLimitingPipelineIntegrationTests`, `CacheResilienceIntegrationTests` |
| Cache configuration, compression, metrics, keys, limits | `HibpRangeCacheConfigurationTests`, `HibpRangeCacheOptionsValidatorTests`, `HibpRangeCacheCompressionTests`, `HibpRangeCacheMetricsTests`, `CachingHibpPrefixRangeHandlerMetricsTests`, `ResponseSizeLimitContractTests` |
| Cache revalidation, stale fallback, retention, L2, concurrency | `CachingHibpPrefixRangeHandlerTests`, `CachingHibpPrefixRangeHandlerRaceTests`, `HibpRangeCacheIntegrationTests`, `HibpRangeCachePipelineIntegrationTests`, `CacheDistributedIntegrationTests`, `CacheConcurrencyIntegrationTests`, `CacheFaultInjectionIntegrationTests`, `HibpRangeCacheContractTests` |
| Identity policies and `UserManager` flows | `PasswordScreeningValidatorTests`, `PasswordScreeningValidatorOptionsValidatorTests`, `PasswordScreeningUserStateValidatorTests`, `PasswordScreeningValidatorServiceCollectionExtensionsTests`, `PasswordScreeningIdentityPipelineTests` |
| MVC sample end-to-end flows | `SampleMvcHttpTests` |
| Packed package consumption | `eng/package-smoke/Program.cs` |
| Trim/AOT compatibility | `eng/trim-analysis/Program.cs` and `src/Directory.Build.props` |
