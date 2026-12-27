# AGENTS.md

## Repo shape

- .NET 10 (`net10.0`) solution `BreachScreening.slnx`: 5 library packages, 5 xUnit test projects, and the MVC manual sample.
- `src/BreachScreening.Password`: contracts (`IPasswordScreeningService`, `PasswordScreeningContext`, results/reasons).
- `src/BreachScreening.Password.Hibp`: HIBP provider, options/validation, hashing, rate limiting, metrics.
- `src/BreachScreening.Password.Hibp.Cache`: optional FusionCache caching handler and cache metrics.
- `src/BreachScreening.Password.Blacklist`: embedded 128-bit XxHash128 common-password pre-check provider.
- `src/BreachScreening.Password.AspNetCore.Identity`: `IPasswordValidator<TUser>` integration and policies.
- `samples/BreachScreening.Password.AspNetCore.Identity.Mvc`: manual sample only; its end-to-end tests live in `tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests`.
- `tests/Fixtures/Hibp/`: real HIBP response fixtures linked (`None`) into Hibp and Cache test outputs. Keep shapes/content intact; contract tests assert exact counts/formats.
- Root `README.md` is the landing page; each `src/BreachScreening.Password*` package has its own small `README.md` (`PackageReadmeFile` for NuGet). Detailed config/metrics docs live in `docs/technical.md`; update them when options, defaults, metrics, or public behavior change.
- `src` projects enforce `PublicAPI.Shipped.txt`/`PublicAPI.Unshipped.txt` via `Microsoft.CodeAnalysis.PublicApiAnalyzers`; add/change declarations in `Unshipped` (never remove `Shipped` without a deliberate breaking release). `RS0016`/`RS0017`/`RS0018` fail the build.
- `eng/trim-analysis` is a tiny trim/AOT analyzer consumer, not in the main solution.
- Packaging metadata is in `src/Directory.Build.props` (`src/` only). Versions come from MinVer tags (`v*`); untagged builds default to the `1.0` prerelease range. CI computes the version with `dotnet msbuild ... -t:MinVer -getProperty:Version` before package smoke.
- Package references are direct per-project versions; no central package management or lock file.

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
- Run `dotnet` build/test/pack sequentially; parallel runs can hit locked DLLs/asset-cache errors.
- Focused test: `dotnet test tests\BreachScreening.Password.Hibp.Cache.Tests\BreachScreening.Password.Hibp.Cache.Tests.csproj --filter "FullyQualifiedName~Name"`.
- `eng/package-smoke` is a standalone solution; never add it to `BreachScreening.slnx`. It restores only packed packages from `artifacts/packages` via its own `NuGet.config`; CI derives `BreachScreeningPackageVersion` from MinVer `Version`. Rerun `run-local-checks.ps1` after changing package dependencies, DI registrations, or cache behavior.
- Trim/AOT analysis: `dotnet publish eng\trim-analysis\BreachScreening.TrimAnalysis.csproj --configuration Release --runtime win-x64 --self-contained true`; CI also publishes `linux-x64`. Warnings fail (`TreatWarningsAsErrors`).
- Live HIBP test is skipped by default (`[Trait("Category","Live")]`). Opt in with `$env:BREACH_SCREENING_RUN_LIVE_TESTS = '1'` and `--filter "Category=Live"` (or manual/weekly `Live Tests`). Never make it a PR dependency.
- Commit messages use a `fix:/feat:/test:/build:/ci:/refactor:` subject ending with `:` followed by `- ` bullets.

## CI and security workflows

- `.github/workflows/build.yml` is the PR/push gate: restore → Release build → test → trim/AOT analysis → NuGet vulnerability JSON check → pack → package smoke. On `v*` tags it verifies the tag matches MinVer; a dependent `publish` job uses the protected `production` environment with GitHub OIDC and `NuGet/login` (`NUGET_USER` secret) to push `.nupkg` files to NuGet.org. Actions must stay pinned to full commit SHAs with `# vX.Y.Z` comments.
- `.github/workflows/semgrep.yml` uses digest-pinned `semgrep/semgrep`. `live-tests.yml` and `mutation.yml` (Stryker.NET 5.2.0, solution mode) are manual/weekly only. Do not run mutation testing as a PR gate.
- CodeQL uses GitHub default setup (no repo workflow); do not add an advanced workflow without disabling default setup.
- `.github/dependabot.yml` configures weekly GitHub Actions + NuGet updates with a 7-day cooldown.
- While a workflow file is in solution items, no repo workflow runs `eng/run-local-checks.ps1` on PRs.

## Key domain and implementation invariants

- Preserve legacy crypto: SHA-1 for HIBP k-anonymity and NTLM's BouncyCastle MD4 (`Org.BouncyCastle.Crypto.Digests.MD4Digest`). Do not "upgrade" them; zero password-derived buffers in `finally`.
- HTTPS-only HIBP by default: `HibpPasswordScreeningOptions.BaseAddress` must be `https://` unless `AllowInsecureHttp = true` (explicit opt-out for tests/trusted proxies). UserAgent rejects control chars; timeout/rate-limit values are bounded.
- Never register mutable `HibpPasswordScreeningOptions` as a DI singleton or reintroduce `EnableMetrics` options. Metrics are collected only when the meter is subscribed. Internal consumers use `IOptionsFactory<T>.Create(...)` for a validated private options instance.
- Meters: provider `BreachScreening.Password.Hibp`, cache `BreachScreening.Password.Hibp.Cache`. Cache outcomes: `hit`, `miss`, `revalidated`, `refreshed`, `stale`, `bypass` (`not_cacheable` removed). `HibpHttpMetricsEnrichmentFilter` registers the `http.client.name` enrichment innermost so every retry attempt is tagged.
- Parsing bounds are intentional: `HibpRangeSuffixMatcher.MaxResponseChars = 1024 * 1024` chars and `MaxLineLength = 128` (overlong lines skipped; invalid response if no valid line); cache handler uses separate `MaxResponseBodyBytes = 1024 * 1024` bytes with cross-reference comments — keep both in sync.
- Service catches `HttpRequestException`, `IOException`, and `InvalidDataException` (corrupt compressed bodies) as `Unavailable`; caller cancellation propagates; timeouts map to `Timeout`. Oversized response: provider matcher reports `InvalidResponse` without the cache package; cache handler throws `HttpRequestException` → provider reports `Unavailable`.
- Cache policy:
  - `ETag`/`Last-Modified` are optional (HIBP commonly omits them). Fresh entries (with or without them) are served directly within `Duration`.
  - Stale entries with them are conditionally revalidated (`304` re-saves the entry to restart `Duration`/`FailSafeMaxDuration`); stale entries without them are refetched unconditionally.
  - Stale fallback serves the cached body only on transport `HttpRequestException`/`IOException` (including body-read failures after headers) within total `FailSafeMaxDuration` from last write/revalidation (`Duration` is logical freshness only; stale window is `FailSafeMaxDuration - Duration`, ~4 days by default). Timeouts, cancellation, non-success statuses, oversized bodies, invalid/corrupt data, and host resilience rejections never use stale fallback.
  - Compressible bodies are stored as standard gzip bytes via `GZipStream` and detected by gzip magic; tiny/incompressible/legacy entries stay raw; cached responses are decompressed before provider matching.
  - `CompressionEnabled` (default `true`) and `CompressionLevel` (default `Optimal`) affect new writes only; reads detect gzip magic, mixed-level/raw entries coexist, and `304` preserves the existing encoding.
- `CachingHibpPrefixRangeHandlerOrderingFilter` forces the cache handler outermost so fresh hits skip rate limiting, resilience/retries, and metrics enrichment. `HibpRateLimitingHandlerOrderingFilter` places rate limiting inside host resilience/retry handlers so every outbound attempt consumes a token. Neither depends on registration order with `AddHibpPasswordScreening`.
- Defaults: `HibpRangeCacheOptions.MaxEntries = 1024`, `Duration = 72h`, `FailSafeMaxDuration = 7d`, `CompressionEnabled = true`, `CompressionLevel = Optimal`. The cache package owns a dedicated keyed `MemoryCache` + named FusionCache and must not modify host `IMemoryCache`/default `IFusionCache`.
- Identity validator defaults to fail-open `NotVerifiedBehavior.Allow` (host policy). `PasswordScreeningContext.MaxPasswordLength = 128` and the validator's `PasswordTooLong` pre-check are deliberately duplicated (context invariant + Identity error instead of throwing); keep both.
- Blacklist provider embeds 1,000 XxHash128 hashes as a binary resource (16-byte big-endian, no plaintext) and returns `Breached(1)` on match / `NoDecision` on miss.
  - `IPasswordScreeningProvider.Order` controls priority (default `PasswordScreeningProviderOrders.Default`, lower first, registration order breaks ties). Blacklist uses `PasswordScreeningProviderOrders.First`, so the composite always runs it first.
  - `AddBlacklistPasswordScreening(Action<BlacklistPasswordScreeningOptions>)` configures optional additional plaintext passwords (up to `MaxAdditionalPasswords`, 1,000,000 entries) from open-source/common-password wordlists — not pre-hashed or HIBP `hash:count` lines; the provider hashes them locally with XxHash128.
  - `BlacklistPasswordScreeningOptionsValidator` is registered via `IValidateOptions` with `ValidateOnStart`; the provider resolves options from DI.

## Testing quirks

- Unit/integration/contract/property tests live in the five test projects; don't add tests to the MVC sample. Identity integration tests use real `UserManager<TUser>`/`InMemoryUserPasswordStore` + `AddDataProtection`/`AddDefaultTokenProviders`, not EF/MVC.
- Tests using global `MeterListener` (`MetricsCapture`) belong to `[Collection("HibpMetrics")]` or `[Collection("HibpRangeCacheMetrics")]`; keep `MetricsCapture` thread-safe.
- `RawHttpServer` in Hibp integration tests is a loopback TCP server for real `SocketsHttpHandler` behavior (gzip/deflate, chunked, TLS, resets, redirects, timeouts). Cache/transport tests use short `Duration` (50 ms) plus `Task.Delay`; preserve margins when changing timings.
- FsCheck property tests use `[Property(MaxTest = ...)]`; keep them deterministic/no-network.
- Allocation guardrail test parses an exact 1 MiB padded body and asserts allocations stay under 16 MiB; keep it in the normal suite.
- `eng/package-smoke` targets `net10.0` and references only packed `BreachScreening.*` packages; never add `ProjectReference`s to `src/`.
