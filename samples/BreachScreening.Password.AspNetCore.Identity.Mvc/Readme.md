# BreachScreening.Password.AspNetCore.Identity.Mvc

Minimal ASP.NET Core MVC sample with Identity cookie authentication, HIBP password screening, and the Identity password validator.

## Run

```powershell
dotnet run --project samples/BreachScreening.Password.AspNetCore.Identity.Mvc
```

Open the URL shown in the console (default `http://localhost:5000`).

The sample configures `Microsoft.Extensions.Http.Resilience` (Polly-based standard resilience handler) on the HIBP `HttpClient`: retries, per-attempt and total timeouts, circuit breaker, and rate limiter. The HIBP service timeout is set higher than the resilience total timeout so the pipeline controls retries and timeouts.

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
    "Duration": "12:00:00"
  }
}
```

The library creates a dedicated `MemoryCache` and named FusionCache for HIBP ranges, isolated from the host's `IMemoryCache` and default `IFusionCache`. The dedicated cache is limited to `1024` entries (`Size = 1` per cached range). When full, `MemoryCache` evicts existing entries using its compaction rules; a later request for an evicted range simply misses the cache, performs an unconditional HIBP GET, and repopulates the entry. There is no error, but heavy churn over more than 1024 distinct prefixes reduces cache effectiveness and increases full range downloads.

The sample binds `Hibp:RangeCache` to `HibpRangeCacheOptions` via `AddHibpRangeCache`; the library registers validation on startup: `KeyPrefix` must be non-empty, `MaxEntries` must be between `1` and `1,000,000`, and `Duration` must be positive and no longer than `365` days. Invalid configuration fails application startup with an `OptionsValidationException`.

Memory use is entry-count-based, not byte-bounded: each entry stores the response body plus ETag/Last-Modified metadata. With `Add-Padding` enabled (the default), HIBP range bodies are larger, so actual memory is roughly `1024 × padded response size`. For a strict byte limit, the cache entry sizing/eviction strategy would need to be based on body bytes instead.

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
  - `password_screening.requests` — tags `algorithm`, `outcome`
  - `password_screening.duration` — tags `algorithm`, `outcome`
  - `password_screening.not_verified` — tags `algorithm`, `reason`

Run an OpenTelemetry Collector listening for OTLP gRPC on `4317`, start the sample, trigger a registration/password validation, and inspect the emitted logs and metrics. Remove the `Otel` section to disable export.

## Manual tests

Use `password` as the breached password. Use any unique 8+ character password as the safe password.

1. **Create**: Register with `password` → rejected.
2. **ChangePassword**: Register/login with a safe password → Change password → new password `password` → rejected.
3. **AddPassword**: Register without password → Add password → `password` → rejected; then a safe password succeeds.
4. **ResetPassword**: Logout → Forgot password → enter email → new password `password` → rejected; safe password succeeds and you can login with it.

Requires network access to `api.pwnedpasswords.com`. The sample uses `AllowAndRequireChange` with an `IPasswordScreeningUserState<ApplicationUser>` adapter and a client-side MVC filter: if HIBP is unavailable, the password is accepted and the signed-in user is redirected to **Change password** until a later screening is verified. To fail closed instead, change the option to `PasswordScreeningNotVerifiedBehavior.Reject`.
