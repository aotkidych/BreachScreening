# BreachScreening.Password.AspNetCore.Identity.Mvc

Minimal ASP.NET Core MVC sample with Identity cookie authentication, HIBP password screening, and the Identity password validator.

## Run

```powershell
dotnet run --project samples/BreachScreening.Password.AspNetCore.Identity.Mvc
```

Open the URL shown in the console (default `http://localhost:5000`).

The sample configures `Microsoft.Extensions.Http.Resilience` (Polly-based standard resilience handler) on the HIBP `HttpClient`: retries, per-attempt and total timeouts, circuit breaker, and rate limiter. The HIBP service timeout is set higher than the resilience total timeout so the pipeline controls retries and timeouts.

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
