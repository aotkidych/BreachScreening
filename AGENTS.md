# AGENTS.md

## Repo shape

- .NET 10 (`net10.0`) solution `BreachScreening.slnx` contains 5 library packages, 5 xUnit test projects, and the MVC manual sample.
- `src/BreachScreening.Password`: core contracts (`IPasswordScreeningService`, `PasswordScreeningContext`, results/reasons).
- `src/BreachScreening.Password.Hibp`: HIBP provider, options/validation, hashing, rate limiting, metrics.
- `src/BreachScreening.Password.Hibp.Cache`: optional FusionCache caching handler and cache metrics.
- `src/BreachScreening.Password.Blacklist`: embedded HMAC-SHA256 common-password pre-check provider.
- `src/BreachScreening.Password.AspNetCore.Identity`: `IPasswordValidator<TUser>` integration and policies.
- `samples/BreachScreening.Password.AspNetCore.Identity.Mvc`: manual sample only; no tests are expected there (its end-to-end tests live in `tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests`).
- `tests/Fixtures/Hibp/`: recorded real HIBP response fixtures shared (linked `None` items) into the Hibp and Cache test outputs. Keep fixture shapes/content intact; contract tests assert exact counts/line formats.
- `tests/TESTING.md`: test implementation steps and coverage map for all nine test layers/gates.
- Root `README.md` is the repository landing page; each `src/BreachScreening.Password*` package has its own small `README.md` packed as `PackageReadmeFile` for NuGet. Detailed configuration/metrics docs live in `docs/technical.md`. Update the technical docs when options, defaults, metrics, or public behavior change.
- Each `src` project has `PublicAPI.Shipped.txt`/`PublicAPI.Unshipped.txt` enforced by `Microsoft.CodeAnalysis.PublicApiAnalyzers`; add/change declarations in `PublicAPI.Unshipped.txt` (never remove Shipped entries without a deliberate breaking-change release) — `RS0016`/`RS0017`/`RS0018` fail the build.
- `eng/trim-analysis` is a tiny consumer published with `PublishTrimmed` and trim/AOT analyzers (`src/Directory.Build.props` sets `IsTrimmable`/`IsAotCompatible`); it is not part of the main solution.
- Packaging metadata lives in `src/Directory.Build.props` and applies only to `src/` projects (not tests/sample). Package versions come from MinVer git tags (`v*`, e.g. `v1.0.0`); untagged builds before the first tag default to the `1.0` `MinVerMinimumMajorMinor` prerelease range. CI derives the version with `dotnet msbuild ... -t:MinVer -getProperty:Version` before package smoke.
- Package references are direct per-project versions; there is no central package management or lock file.

## Commands and verification

- Full local verification (restore, Release build, tests, vulnerability scan, pack, package smoke):
  `powershell -NoProfile -ExecutionPolicy Bypass -File .\eng\run-local-checks.ps1` (or `pwsh ./eng/run-local-checks.ps1`).
- Manual CI steps:
  ```powershell
  dotnet restore BreachScreening.slnx
  dotnet build BreachScreening.slnx --configuration Release --no-restore
  dotnet test BreachScreening.slnx --configuration Release --no-build
  dotnet pack BreachScreening.slnx --configuration Release --no-build --output artifacts/packages
  ```
- Run `dotnet` build/test/pack invocations sequentially; parallel runs in this workspace can hit locked DLLs/asset-cache errors.
- Focused test filter example: `dotnet test tests\BreachScreening.Password.Hibp.Cache.Tests\BreachScreening.Password.Hibp.Cache.Tests.csproj --filter "FullyQualifiedName~Name"`.
- Keep `eng/package-smoke` as a standalone solution; do not add it to `BreachScreening.slnx`. It intentionally consumes packed `.nupkg` files and is not part of normal PR build/restore.
- Package smoke details: `eng/package-smoke` restores only packed packages from `artifacts/packages` via its own `NuGet.config`; CI derives `BreachScreeningPackageVersion` from the MinVer-calculated MSBuild `Version` (`-t:MinVer -getProperty:Version`). Run `eng/run-local-checks.ps1` after changing package dependencies, DI registrations, or cache behavior.
- Trim/AOT analysis: `dotnet publish eng\trim-analysis\BreachScreening.TrimAnalysis.csproj --configuration Release --runtime win-x64 --self-contained true`; CI also publishes for `linux-x64` in the `Trim and AOT analysis` step. Warnings fail that project (`TreatWarningsAsErrors`).
- Live HIBP test is skipped by default (`[Trait("Category","Live")]`). Opt in with `$env:BREACH_SCREENING_RUN_LIVE_TESTS = '1'` and `--filter "Category=Live"`, or the manual/weekly `Live Tests` workflow. Never make it a default PR dependency.
- Commit messages follow `fix:/feat:/test:/build:/ci:/refactor:` subject ending with `:` followed by `- ` bullets.

## CI and security workflows

- `.github/workflows/build.yml` is the PR/push gate: restore → Release build → Release test → Trim and AOT analysis → NuGet vulnerability JSON check → pack → package smoke; on `v*` tag pushes it verifies the tag matches MinVer and a dependent `publish` job using the protected `production` environment exchanges GitHub OIDC for a short-lived NuGet API key via `NuGet/login` (`NUGET_USER` secret) and pushes `.nupkg` packages to NuGet.org. Actions must stay pinned to full commit SHAs with `# vX.Y.Z` comments.
- `.github/workflows/semgrep.yml`: Semgrep CE scan with digest-pinned `semgrep/semgrep` image; `.github/workflows/live-tests.yml` and `.github/workflows/mutation.yml` (Stryker.NET 5.2.0, solution mode) are manual/weekly only. Do not run mutation testing as a PR gate.
- CodeQL uses GitHub default setup (no repository workflow file); do not add an advanced CodeQL workflow alongside it without disabling default setup.
- `.github/dependabot.yml` configures weekly GitHub Actions + NuGet updates with a 7-day cooldown.
- While a workflow file is in solution items, no repo workflow runs `eng/run-local-checks.ps1` on PRs.

## Key domain and implementation invariants

- Preserve deliberate legacy crypto: SHA-1 for HIBP k-anonymity lookups and NTLM's BouncyCastle MD4 hash implementation (`Org.BouncyCastle.Crypto.Digests.MD4Digest`). Do not "upgrade" these algorithms; password-derived buffers are zeroed in `finally`.
- HTTPS-only HIBP by default: `HibpPasswordScreeningOptions.BaseAddress` must be `https://` unless `AllowInsecureHttp = true` (explicit opt-out for tests/trusted proxies). UserAgent rejects control characters; timeout/rate-limit values are bounded.
- Do not register the mutable `HibpPasswordScreeningOptions` instance as a DI singleton or reintroduce `EnableMetrics` options. Metrics are collected only when the corresponding meter is subscribed. Internal consumers use `IOptionsFactory<T>.Create(...)` so each gets a validated private options instance.
- Metrics meter names: provider `BreachScreening.Password.Hibp`, cache `BreachScreening.Password.Hibp.Cache`. Cache outcome tags are `hit`, `miss`, `revalidated`, `refreshed`, `stale`, `bypass`; `not_cacheable` was removed. `http.client.name` enrichment is registered as the innermost handler via `HibpHttpMetricsEnrichmentFilter` so every retry attempt is tagged.
- HIBP parsing bounds are intentional: `HibpRangeSuffixMatcher.MaxResponseChars = 1024 * 1024` chars and `MaxLineLength = 128` (overlong lines are skipped, invalid response if no valid line); cache handler uses separate `MaxResponseBodyBytes = 1024 * 1024` bytes with cross-reference comments — keep both constants separate/in sync.
- Service catches `HttpRequestException`, `IOException`, and `InvalidDataException` (corrupt compressed bodies) as `Unavailable`; caller cancellation propagates; timeouts map to `Timeout`. Oversized response behavior differs: provider matcher returns `InvalidResponse` with no cache package, cache handler throws `HttpRequestException` → provider reports `Unavailable`.
- Cache policy: `ETag`/`Last-Modified` are optional HTTP headers and HIBP commonly omits them. Fresh entries (with or without conditional metadata `ETag`/`Last-Modified`) are served directly while within `Duration`. Once stale, entries with conditional metadata are conditionally revalidated (`304` re-saves the entry to restart `Duration`/`FailSafeMaxDuration`); entries without conditional metadata are refetched unconditionally. Stale fallback serves the cached body only on transport `HttpRequestException`/`IOException` (including response-body read failures after headers are received) within the total `FailSafeMaxDuration` lifetime from the last write or successful revalidation (`Duration` is logical freshness only, so the stale window is `FailSafeMaxDuration - Duration`; defaults leave ~4 days stale); timeouts, cancellation, non-success statuses, oversized bodies, invalid/corrupt data, and host resilience rejections do not use stale fallback. Compressible response bodies are stored as standard gzip bytes via built-in `GZipStream` and detected by gzip magic; tiny/incompressible and legacy raw entries remain raw, and cached responses are decompressed before matching in the provider. `CompressionEnabled` (default `true`) and `CompressionLevel` (default `Optimal`) affect new writes only; reads always detect gzip magic, mixed-level/raw entries coexist, and `304` revalidation preserves the existing body encoding.
- `CachingHibpPrefixRangeHandlerOrderingFilter` forces the cache handler outermost on the HIBP named client so fresh cache hits skip rate limiting, host resilience/retries, and metrics enrichment. Outbound requests still flow through them. Registration order of `AddHibpRangeCache` vs `AddHibpPasswordScreening` must not change behavior.
- `HibpRateLimitingHandlerOrderingFilter` places the rate-limiting handler inside host resilience/retry handlers so every outbound attempt (including retries) consumes a token regardless of whether resilience is registered before or after `AddHibpPasswordScreening`; fresh cache hits still skip rate limiting.
- Defaults: `HibpRangeCacheOptions.MaxEntries = 1024`, `Duration = 72h`, `FailSafeMaxDuration = 7d`, `CompressionEnabled = true`, `CompressionLevel = Optimal`; cache package owns a dedicated keyed `MemoryCache` + named FusionCache and must not modify host `IMemoryCache`/default `IFusionCache`.
- Identity validator defaults to fail-open `NotVerifiedBehavior.Allow` (host policy decision). `PasswordScreeningContext.MaxPasswordLength = 1024` and `PasswordScreeningValidator`'s `PasswordTooLong` pre-check are deliberately duplicated (context invariant + Identity error instead of throwing); keep both.
- Blacklist provider embeds 1,000 HMAC-SHA256 hashes as generated C# data using a public default domain key (no plaintext) and returns `Breached(1)` on match / `NoDecision` on miss. `IPasswordScreeningProvider.Order` controls invocation priority (default `PasswordScreeningProviderOrders.Default`, lower first, registration order breaks ties); the blacklist provider uses `PasswordScreeningProviderOrders.First`, so `CompositePasswordScreeningService` always runs it first regardless of registration order. `AddBlacklistPasswordScreening(Action<BlacklistPasswordScreeningOptions>)` configures optional additional passwords (up to `BlacklistPasswordScreeningOptions.MaxAdditionalPasswords`, 100,000 entries); entries are plaintext text passwords from open-source/common-password wordlists, not pre-hashed values or HIBP-style `hash:count` lines, and the provider hashes them locally. `BlacklistPasswordScreeningOptionsValidator` is registered via `IValidateOptions` with `ValidateOnStart`, and the provider resolves its options from DI.

## Testing quirks

- Unit, integration, contract, and property tests live in the five test projects; don't add tests to the MVC sample. Identity integration tests use real `UserManager<TUser>`/`InMemoryUserPasswordStore` + `AddDataProtection`/`AddDefaultTokenProviders` rather than EF/MVC.
- Tests using global `MeterListener` (`MetricsCapture`) belong to `[Collection("HibpMetrics")]` or `[Collection("HibpRangeCacheMetrics")]` so metrics assertions do not run in parallel; keep `MetricsCapture` thread-safe.
- `RawHttpServer` in Hibp integration tests is a loopback TCP server for real `SocketsHttpHandler` behavior (gzip/deflate, chunked, TLS, resets, redirects, timeouts). Cache/transport tests often use short `Duration` (50 ms) plus `Task.Delay`; preserve margins when changing timings.
- FsCheck property tests use `[Property(MaxTest = ...)]` from `FsCheck.Xunit`; keep properties deterministic/no-network.
- Allocation guardrail test parses an exact 1 MiB padded body and asserts allocations stay under 16 MiB; keep it in the normal suite.
- Package smoke test project (`eng/package-smoke`) targets `net10.0` and references only packed `BreachScreening.*` packages; it must not gain `ProjectReference`s to `src/` projects.
