# BreachScreening.Password.AspNetCore.Identity.Mvc

Minimal ASP.NET Core MVC sample with Identity cookie authentication, HIBP password screening, and the Identity password validator.

> **Demo only — do not copy the security configuration into production.** This sample deliberately relaxes Identity, transport, account-verification, and abuse-prevention settings so password-screening flows are easy to try. See [Security notes (demo only)](#security-notes-demo-only).

## Run

```powershell
dotnet run --project samples/BreachScreening.Password.AspNetCore.Identity.Mvc
```

Open the URL shown in the console (default `http://localhost:5000`).

The sample references published `BreachScreening.*` NuGet packages (`BreachScreeningPackageVersion` in the project file), except `BreachScreening.Password.Blacklist`, which is a local project reference until published. After publishing a new version, sync the sample to the current tag:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File eng\update-sample-package-version.ps1 -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File eng\update-sample-package-version.ps1
```

Pass `-Tag v1.0.0` or `-WhatIf` as needed.

## Screening setup

The sample registers the local common-password blacklist pre-check and HIBP:

```csharp
builder.Services.AddBlacklistPasswordScreening();
builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Samples.Mvc/1.0";
});
```

The blacklist provider uses `PasswordScreeningProviderOrders.First`, so it always runs first. A match returns `Breached(1)` without calling HIBP; a miss returns `NoDecision` and HIBP runs. For example, `password` is rejected locally without an outbound request.

The sample configures `Microsoft.Extensions.Http.Resilience` on the HIBP `HttpClient` (retries, per-attempt/total timeouts, circuit breaker, rate limiter). The HIBP service timeout exceeds the resilience total timeout so the pipeline controls retries. `ExceptionFailureReasonMapper` maps Polly rejections to `NotVerified` reasons (`TimeoutRejectedException` → `timeout`, `RateLimiterRejectedException` → `rate_limited`, other `ExecutionRejectedException` → `unavailable`).

**Cache stale fallback and resilience:** the range cache serves stale bodies only on transport `HttpRequestException`/`IOException` (including response-body read failures). Polly rejections — including `TimeoutRejectedException`, `RateLimiterRejectedException`, and `ExecutionRejectedException` (such as `BrokenCircuitException`) — are **not** stale fallback; they map through `ExceptionFailureReasonMapper`. Fresh cache hits bypass resilience entirely.

The built-in outbound token-bucket limiter is bound from `Hibp:RateLimiting` in `appsettings.json`:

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

Rejected requests receive a synthetic `429` and become `NotVerified` / `rate_limited`.

Optional range caching is configured from `Hibp:RangeCache`:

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

New bodies are gzip-compressed when smaller by default; set `CompressionEnabled` to `false` or `CompressionLevel` to `NoCompression` to store raw. Existing compressed entries stay readable after option changes and keep their encoding until replaced or expired.

The library uses a dedicated `MemoryCache` and named FusionCache, isolated from host `IMemoryCache` and default `IFusionCache`. `MaxEntries` targets retained entries (default `1024`), with `Size = 1` per entry.

- Internal `SizeLimit` is `ceil(MaxEntries / 0.95)` (`1078` by default) to offset `MemoryCache`'s 5% compaction watermark (`1025`).
- Overflowing writes are rejected and compacted; later misses refetch and repopulate.
- Heavy churn over ~1024 prefixes reduces cache effectiveness and increases full downloads.

Options are validated at startup: `KeyPrefix` non-empty; `MaxEntries` 1–1,000,000; `Duration` positive and ≤365 days; `FailSafeMaxDuration` ≥ `Duration` and ≤365 days; `CompressionLevel` defined. Invalid configuration throws `OptionsValidationException`. `FailSafeMaxDuration` is total lifetime from the last write or successful `304`, not extra stale TTL (defaults leave ~4 days stale; equal disables it).

Memory is entry-count-based, not byte-bounded: each entry stores the response body plus metadata. With default compression, compressible bodies are gzip (~47% smaller on fixtures); tiny, incompressible, legacy, and compression-disabled entries stay raw. With `Add-Padding` enabled (default), bodies are larger. For a strict byte cap, use byte-based sizing.

## Security notes (demo only)

Intentional shortcuts to replace before adapting to production:

- **Password reset:** `ForgotPassword` reveals whether an email exists (`"User not found."`) and renders the reset token on the page instead of sending it out-of-band. Production should return a generic response and deliver reset links only through a verified channel.
- **No abuse protection:** login, registration, and reset endpoints have no application-level rate limiting. `Login` uses `lockoutOnFailure: false`. Production should enable Identity lockout and per-IP/per-account rate limiting and bot mitigation.
- **Passwordless registration:** `RegisterWithoutPassword` creates and signs in an account without a password or email verification. Production should require verified email/account activation.
- **Transport and cookies:** `launchSettings.json` defaults to `http://localhost:5000`, and `Program.cs` omits `UseHttpsRedirection()`/`UseHsts()`; sign-in uses `isPersistent: true`. Production should require HTTPS, enable HSTS and secure cookies (`Secure`, `HttpOnly`, `SameSite`), and decide persistence explicitly.
- **Relaxed Identity rules:** `AddIdentity` disables complexity beyond an 8-character minimum. Configure production password, lockout, and user-verification policies.
- **OTLP endpoint:** `appsettings.json` exports logs and metrics to plaintext `http://localhost:4317`. Use TLS and authentication for remote collectors and avoid exporting sensitive logs or telemetry.
- **Local database:** the sample creates a local SQLite file under `App_Data` with `EnsureCreated()`. Production should use migrations, protected connection strings, and secret management.

## OpenTelemetry

When `Otel:CollectorEndpoint` is set, the sample exports logs and metrics to the collector:

- Logs from `ILogger`, including BreachScreening library logs filtered by `Logging`.
- Composite screening metrics (`PasswordScreeningDiagnostics.MeterName` = `BreachScreening.Password`):
  - `password_screening.requests` — tag `outcome` (`breached`, `not_breached`, `not_verified`) for the final composite result, including blacklist short-circuits and fallbacks
- Blacklist provider metrics (`BlacklistPasswordScreeningDiagnostics.MeterName` = `BreachScreening.Password.Blacklist`):
  - `blacklist_password_screening.requests` — tag `outcome` (`breached`, `no_decision`); skipped providers emit no metrics
- HIBP metrics (`HibpPasswordScreeningDiagnostics.MeterName` = `BreachScreening.Password.Hibp`):
  - `hibp_password_screening.requests` — tags `algorithm`, `outcome`
  - `hibp_password_screening.duration` — tags `algorithm`, `outcome`
  - `hibp_password_screening.not_verified` — tags `algorithm`, `reason`
- Cache metrics (`HibpRangeCacheDiagnostics.MeterName` = `BreachScreening.Password.Hibp.Cache`):
  - `hibp_range_cache.requests` — tag `outcome` (`hit`, `miss`, `revalidated`, `refreshed`, `stale`, `bypass`)
  - `hibp_range_cache.bytes_saved` — response bytes saved on `hit`, `revalidated`, or `stale`
- Built-in `System.Net.Http` meter:
  - `http.client.request.duration` — HIBP attempts carry `http.client.name` = `BreachScreening.Password.Hibp` (`HibpPasswordScreeningDiagnostics.HttpClientNameTag`)
- FusionCache meters:
  - `ZiggyCreatures.Caching.Fusion` (`FusionCacheDiagnostics.MeterName`) — cache operations (`fusioncache.cache.get_or_default`, `.hit`, `.miss`, `.set`, etc.)
  - `ZiggyCreatures.Caching.Fusion.Memory` (`FusionCacheDiagnostics.MeterNameMemoryLevel`) — memory-level counters (`fusioncache.memory.hit`, `.miss`, `.evict`, etc.)

Enrichment applies only to `http.client.request.duration`; other `System.Net.Http` instruments carry no named-client tag. FusionCache's cache name is `BreachScreening.Password.Hibp.RangeCache` (`HibpRangeCacheOptions.CacheName`), so filter by `fusioncache.cache.name`.

- FusionCache metrics require explicitly adding its meter names; for L2/backplane add `MeterNameDistributedLevel`/`MeterNameBackplane`, or use `ZiggyCreatures.FusionCache.OpenTelemetry`.
- Run an OTLP/gRPC collector on `4317`, start the sample, trigger validation, and inspect logs/metrics. Remove the `Otel` section to disable export.

## Tests

HTTP end-to-end tests live in `tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests` and run in normal `dotnet test BreachScreening.slnx`:

```powershell
dotnet test tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests/BreachScreening.Password.AspNetCore.Identity.Mvc.Tests.csproj --configuration Release
```

They use `WebApplicationFactory<Program>` and AngleSharp to submit real forms, cookies, and anti-forgery tokens. Each factory replaces `AppDbContext` with a fresh temporary SQLite file (`Pooling=False`, deleted on dispose) and replaces the HIBP `HttpClient` primary handler with an in-memory stub, so tests never call live HIBP or touch `App_Data/sample.db`. `ConnectionStrings:DefaultConnection` can point the manually-run sample at another SQLite database.

## Manual tests

Use `password` as the breached password and any unique 8+ character password as the safe password.

1. **Create**: Register with `password` → rejected.
2. **ChangePassword**: Register/login with a safe password → Change password → `password` → rejected.
3. **AddPassword**: Register without password → Add password → `password` → rejected; safe password succeeds.
4. **ResetPassword**: Logout → Forgot password → enter email → `password` → rejected; safe password succeeds and login works.

Requires network access to `api.pwnedpasswords.com`. The sample uses `AllowAndRequireChange` with an `IPasswordScreeningUserState<ApplicationUser>` adapter and a client-side filter: if HIBP is unavailable, the password is accepted and the user is redirected to **Change password** until screening verifies. To fail closed, change the option to `PasswordScreeningNotVerifiedBehavior.Reject`.
