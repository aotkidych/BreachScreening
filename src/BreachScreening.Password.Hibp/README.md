# BreachScreening.Password.Hibp

Have I Been Pwned (HIBP) Pwned Passwords provider for `BreachScreening.Password`.

Passwords are hashed locally with k-anonymity: only the configured prefix (five hash characters by default) is sent to HIBP, and returned suffixes are matched locally.

## Install

```powershell
dotnet add package BreachScreening.Password.Hibp
```

## Register

```csharp
using BreachScreening.Password.Hibp;

builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});

var result = await screeningService.ScreenAsync(new PasswordScreeningContext(password));
```

`AddHibpPasswordScreening` registers the provider as an `IPasswordScreeningProvider` and ensures `IPasswordScreeningService` is available. It returns `IHttpClientBuilder` so host HTTP resilience handlers can be chained.

## Options

- `BaseAddress` (required) — HIBP API base address; must use HTTPS unless `AllowInsecureHttp` is enabled for local testing or a trusted proxy, and must not contain user information (`user:pass@`). Redirects and cookies are disabled on the HIBP `HttpClient`.
- `UserAgent` — caller identifier sent to HIBP.
- `HashAlgorithm` — `Sha1` (default) or `Ntlm`.
- `PrefixLength` — `5` by default; must be 1–5. Larger values are rejected to preserve k-anonymity.
- `AddPadding` — `true` by default.
- `Timeout` — per-request timeout; `5` seconds by default.
- `RateLimiting` — enabled by default; each outbound attempt (including retries) consumes a token, fresh cache hits consume none.
- `ExceptionFailureReasonMapper` — optionally maps host HTTP/resilience exceptions to `NotVerified` reasons. Return a small, bounded set of `PasswordScreeningFailureReasons` constants, not exception messages; unrecognized reasons are tagged `other` in the `not_verified` metric. Mapped exceptions are logged verbatim, so keep sensitive request details such as the HIBP request URI or hash prefix out of host exception text.

## Features

- Bounded range response parsing and decompression
- Built-in outbound rate limiting; retries/timeouts via the returned `IHttpClientBuilder`
- Provider metrics on meter `BreachScreening.Password.Hibp`
- Optional response caching with `BreachScreening.Password.Hibp.Cache`

## More documentation

- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Password breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/); this project is not affiliated with or endorsed by Have I Been Pwned. Licensed under the MIT License.
