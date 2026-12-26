# BreachScreening.Password.AspNetCore.Identity.Mvc

Minimal ASP.NET Core MVC sample with Identity cookie authentication, HIBP password screening, and the Identity password validator.

> **Demo only — do not copy the security configuration into production.** This sample deliberately relaxes Identity, transport, account-verification, and abuse-prevention settings so the password-screening flows are easy to try manually. See [Security notes (demo only)](#security-notes-demo-only).

## Run

```powershell
dotnet run --project samples/BreachScreening.Password.AspNetCore.Identity.Mvc
```

Open the URL shown in the console (default `http://localhost:5000`).

The sample references the published `BreachScreening.*` NuGet packages (`BreachScreeningPackageVersion` in the project file) rather than local project references, except `BreachScreening.Password.Blacklist`, which is currently referenced as a local project until its package is published. After publishing a new package version, sync the sample project to the tag on the current commit:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File eng\update-sample-package-version.ps1 -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File eng\update-sample-package-version.ps1
```

Pass `-Tag v1.0.0` to select a specific tag, or `-WhatIf` to preview the change.

The sample registers the local common-password blacklist pre-check (`AddBlacklistPasswordScreening()`) and HIBP; the blacklist provider declares the lowest `Order` and is always invoked first regardless of registration order, so common passwords such as `password` are rejected locally without an outbound HIBP request:

```csharp
builder.Services.AddBlacklistPasswordScreening();
builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Samples.Mvc/1.0";
});
```

Provider call order follows ascending `IPasswordScreeningProvider.Order` with registration order breaking ties; the blacklist provider uses `PasswordScreeningProviderOrders.First`, so a blacklist match returns `Breached(1)` and skips HIBP, while a blacklist miss returns `NoDecision` and continues to HIBP.

The sample configures `Microsoft.Extensions.Http.Resilience` (Polly-based standard resilience handler) on the HIBP `HttpClient`: retries, per-attempt and total timeouts, circuit breaker, and rate limiter. The HIBP service timeout is set higher than the resilience total timeout so the pipeline controls retries and timeouts. It also demonstrates `ExceptionFailureReasonMapper`, mapping Polly rejection exceptions to `NotVerified` results (`timeout` for `TimeoutRejectedException`, `unavailable` for other `ExecutionRejectedException` types such as an open circuit breaker, and `rate_limited` for `RateLimiterRejectedException`).

**Cache stale fallback and resilience:** the range cache serves stale cached bodies when the transport throws `HttpRequestException` or `IOException` (including while reading the response body after headers are received). Polly rejections—including `TimeoutRejectedException`, `RateLimiterRejectedException`, and `ExecutionRejectedException` (such as `BrokenCircuitException` from an open circuit breaker)—are **not** handled as stale fallback; they flow through `ExceptionFailureReasonMapper` and produce `NotVerified` with the mapped reason. Fresh cache hits still bypass the resilience pipeline entirely.

The library's built-in outbound token-bucket rate limiter is enabled and configured from the `Hibp:RateLimiting` section in `appsettings.json`:

```json
"Hibp": {
  "RateLimiting": {
    "Enabled": true,
    "TokenLimit": 10,
    "TokensPerPeriod": 5,
    "ReplenishmentPeriod": "00:00:01",
    "QueueLimit": 20,
    "QueueProcessingOrder": "OldestFirst"
  }
}
```

Requests rejected by the token bucket receive a synthetic `429` and are reported as `NotVerified` with failure reason `rate_limited`.

The sample also enables optional HIBP range caching via `BreachScreening.Password.Hibp.Cache` and FusionCache, configured from `Hibp:RangeCache`:

```json
"Hibp": {
  "RangeCache": {
    "KeyPrefix": "BreachScreening.Password.Hibp:range:",
    "MaxEntries": 1024,
    "Duration": "2.00:00:00",
    "CompressionEnabled": true,
    "CompressionLevel": "Optimal"
  }
}
```

New cached responses are gzip-compressed when smaller by default; set `CompressionEnabled` to `false` (or `CompressionLevel` to `NoCompression`) to store new bodies raw. Existing compressed entries remain readable after changing these options and keep their encoding until replaced or expired.

The cache package emits its `hibp_range_cache.*` counters on the `BreachScreening.Password.Hibp.Cache` meter, which `Program.cs` subscribes to via `HibpRangeCacheDiagnostics.MeterName`. The sample also binds FusionCache-level options from the `FusionCache` section through the returned `IFusionCacheBuilder` (`WithOptions`); in this example `FusionCache:CacheKeyPrefix` sets a cache-level key prefix.

The library creates a dedicated `MemoryCache` and named FusionCache for HIBP ranges, isolated from the host's `IMemoryCache` and default `IFusionCache`. `MaxEntries` targets the retained entry count (default `1024`); the dedicated cache's internal `SizeLimit` is `ceil(MaxEntries / 0.95)` (`1078` by default) to offset `MemoryCache`'s default 5% compaction watermark (`1025` low watermark), with `Size = 1` per cached range. When full, `MemoryCache` rejects the overflowing write and compacts existing entries using its compaction rules; a later request for an evicted range simply misses the cache, performs an unconditional HIBP GET, and repopulates the entry. There is no error, but heavy churn over more than ~1024 distinct prefixes reduces cache effectiveness and increases full range downloads.

The sample binds `Hibp:RangeCache` to `HibpRangeCacheOptions` via `AddHibpRangeCache`; the library registers validation on startup: `KeyPrefix` must be non-empty, `MaxEntries` must be between `1` and `1,000,000`, `Duration` must be positive and no longer than `365` days, `FailSafeMaxDuration` must be at least `Duration` and no longer than `365` days, and `CompressionLevel` must be a defined `CompressionLevel` value. Invalid configuration fails application startup with an `OptionsValidationException`. `FailSafeMaxDuration` is the total cache lifetime from the last write or successful `304` revalidation, not an additional stale TTL after `Duration`; with the defaults, stale fallback is available for roughly 4 days after freshness expires, and setting both values equal leaves no stale-fallback window.

Memory use is entry-count-based, not byte-bounded: each entry stores the response body plus ETag/Last-Modified metadata. With default compression settings, compressible range bodies are stored as gzip bytes (~47% smaller on recorded fixtures); tiny, incompressible, legacy, and compression-disabled entries remain raw. With `Add-Padding` enabled (the default), HIBP range bodies are larger, so actual memory is roughly the internal `SizeLimit` (`~1078` by default) × stored response size. For a strict byte limit, the cache entry sizing/eviction strategy would need to be based on body bytes instead.

## Security notes (demo only)

The following shortcuts are intentional for this manual sample and must be replaced before adapting it to a real application:

- **Password reset:** `AccountController.ForgotPassword` reveals whether an email exists (`"User not found."`) and renders the reset token directly on the page instead of delivering it out-of-band (for example, by email). Production should return a generic response regardless of account existence and send reset links/tokens only through a verified channel.
- **No abuse protection:** login, registration, and password-reset endpoints have no application-level rate limiting. `Login` calls `PasswordSignInAsync(..., lockoutOnFailure: false)`, so failed attempts do not lock out accounts. Production should enable Identity lockout and apply per-IP/per-account rate limiting and bot mitigation.
- **Passwordless registration:** `RegisterWithoutPassword` creates an account and signs it in without any password or email verification. It exists only to exercise the `AddPassword` flow; production should require verified email/account activation and should not sign in unverified accounts.
- **Transport and cookies:** `launchSettings.json` defaults to plain `http://localhost:5000`, `Program.cs` does not call `UseHttpsRedirection()` or `UseHsts()`, and sign-in uses `isPersistent: true`. Production should require HTTPS, enable HSTS and secure cookie policy (`Secure`, `HttpOnly`, appropriate `SameSite`, and an explicit persistence decision).
- **Relaxed Identity rules:** `AddIdentity` deliberately disables password complexity requirements beyond an 8-character minimum so breached-password checks are easy to demonstrate. Configure production password, lockout, and user-verification policies appropriately.
- **OTLP endpoint:** `appsettings.json` exports logs and metrics to plaintext `http://localhost:4317`. Plaintext OTLP is acceptable only for a local collector; use TLS and authentication for remote collectors and avoid exporting sensitive logs or telemetry.
- **Local database:** the sample uses a local SQLite file under `App_Data` created with `EnsureCreated()`. Production should use managed database migrations, protected connection strings, and proper secret management.

## OpenTelemetry

`appsettings.json` configures an OTLP/gRPC exporter:

```json
"Otel": {
  "CollectorEndpoint": "http://localhost:4317"
}
```

When `Otel:CollectorEndpoint` is set, the sample exports both logs and metrics to the collector:

- Logs from `ILogger` (including BreachScreening library logs, filtered by the `Logging` section) with formatted messages and scopes included.
- Metrics from the meter named by `HibpPasswordScreeningDiagnostics.MeterName` (`BreachScreening.Password.Hibp`):
  - `hibp_password_screening.requests` — tags `algorithm`, `outcome`
  - `hibp_password_screening.duration` — tags `algorithm`, `outcome`
  - `hibp_password_screening.not_verified` — tags `algorithm`, `reason`
- Metrics from the meter named by `HibpRangeCacheDiagnostics.MeterName` (`BreachScreening.Password.Hibp.Cache`):
  - `hibp_range_cache.requests` — tags `outcome` (`hit`, `miss`, `revalidated`, `refreshed`, `stale`, `bypass`)
  - `hibp_range_cache.bytes_saved` — response body bytes served from the cache on `hit`, `revalidated`, or `stale`
- Built-in `System.Net.Http` meter (subscribed in `Program.cs`):
  - `http.client.request.duration` — standard HTTP client duration histogram; HIBP attempts carry `http.client.name` = `BreachScreening.Password.Hibp` (`HibpPasswordScreeningDiagnostics.HttpClientNameTag`) so they can be separated from other `HttpClient` instances
- FusionCache metrics from its own meters, subscribed in `Program.cs` via `FusionCacheDiagnostics`:
  - `ZiggyCreatures.Caching.Fusion` (`FusionCacheDiagnostics.MeterName`) — high-level operations per cache: `fusioncache.cache.get_or_default`, `fusioncache.cache.hit`, `fusioncache.cache.miss`, `fusioncache.cache.set`, and others
  - `ZiggyCreatures.Caching.Fusion.Memory` (`FusionCacheDiagnostics.MeterNameMemoryLevel`) — memory-level counters: `fusioncache.memory.hit`, `fusioncache.memory.miss`, `fusioncache.memory.evict`, and others

The `http.client.name` enrichment applies only to `http.client.request.duration`; other `System.Net.Http` instruments (active requests, connection metrics) carry no named-client tag.

The HIBP range cache has the FusionCache name `BreachScreening.Password.Hibp.RangeCache` (`HibpRangeCacheOptions.CacheName`), so filter FusionCache metrics by the `fusioncache.cache.name` tag to isolate its storage hit/miss and eviction counters. FusionCache emits these metrics only when its meter names are added to the OpenTelemetry subscription; unlike the cache package's own counters there is no enable/disable option on the cache. If you later add a distributed cache (L2) or backplane, also add `FusionCacheDiagnostics.MeterNameDistributedLevel` / `FusionCacheDiagnostics.MeterNameBackplane`. Alternatively, reference the `ZiggyCreatures.FusionCache.OpenTelemetry` package and call `.AddFusionCacheInstrumentation(...)` instead of adding the meter names manually.

Run an OpenTelemetry Collector listening for OTLP gRPC on `4317`, start the sample, trigger a registration/password validation, and inspect the emitted logs and metrics. Remove the `Otel` section to disable export.

## Tests

HTTP-level end-to-end tests live in `tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests` and run as part of the normal `dotnet test BreachScreening.slnx` CI gate:

```powershell
dotnet test tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests.csproj --configuration Release
```

They use `WebApplicationFactory<Program>` with AngleSharp to submit the real forms, cookies, and anti-forgery tokens. Each factory instance replaces `AppDbContext` with a fresh temporary SQLite file (`Pooling=False`) that is deleted on dispose, and replaces the named HIBP `HttpClient` primary handler with an in-memory stub, so tests never call the live HIBP API or touch `App_Data/sample.db`. `ConnectionStrings:DefaultConnection` can still be configured to point the manually-run sample at another SQLite database.

## Manual tests

> **Demo-only behavior:** `ForgotPassword` reveals whether an email exists (`"User not found."`) and renders the password reset token directly on the page instead of delivering it out-of-band (for example, by email). This is intentional so the reset flow can be exercised manually without an email sender; do not copy these choices into production.

Use `password` as the breached password. Use any unique 8+ character password as the safe password.

1. **Create**: Register with `password` → rejected.
2. **ChangePassword**: Register/login with a safe password → Change password → new password `password` → rejected.
3. **AddPassword**: Register without password → Add password → `password` → rejected; then a safe password succeeds.
4. **ResetPassword**: Logout → Forgot password → enter email → new password `password` → rejected; safe password succeeds and you can login with it.

Requires network access to `api.pwnedpasswords.com`. The sample uses `AllowAndRequireChange` with an `IPasswordScreeningUserState<ApplicationUser>` adapter and a client-side MVC filter: if HIBP is unavailable, the password is accepted and the signed-in user is redirected to **Change password** until a later screening is verified. To fail closed instead, change the option to `PasswordScreeningNotVerifiedBehavior.Reject`.
