# BreachScreening.Password.Hibp

Have I Been Pwned (HIBP) Pwned Passwords provider for `BreachScreening.Password`.

Passwords are hashed locally using k-anonymity; only the configured hash prefix (five characters by default) is sent to HIBP, and returned suffixes are compared locally.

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

var result = await screeningService.ScreenAsync(
    new PasswordScreeningContext(password));
```

`AddHibpPasswordScreening` registers the HIBP implementation as an `IPasswordScreeningProvider` and ensures `IPasswordScreeningService` is available. It returns `IHttpClientBuilder`, so host-configured HTTP resilience handlers can be chained.

## Options

- `BaseAddress` (required) — HIBP API base address; must use HTTPS unless `AllowInsecureHttp` is enabled for local testing or a trusted proxy. Automatic redirects and cookies are disabled on the HIBP `HttpClient`.
- `UserAgent` — caller identifier sent to HIBP; set it to identify your application.
- `HashAlgorithm` — `Sha1` by default; `Ntlm` is also supported.
- `PrefixLength` — `5` by default; must be between `1` and `5` (larger values are rejected to preserve k-anonymity).
- `AddPadding` — `true` by default.
- `Timeout` — per-request timeout, `5` seconds by default.
- `RateLimiting` — enabled by default with a token bucket; each outbound attempt (including retries) consumes a token, while fresh cache hits consume none.
- `ExceptionFailureReasonMapper` — optionally map host HTTP resilience exceptions to `NotVerified` reasons. Return a small bounded set of reasons (prefer `PasswordScreeningFailureReasons` constants), not exception messages; unrecognized reasons are tagged `other` in the `not_verified` metric.

## Features

- Bounded range response parsing and decompression
- Built-in outbound rate limiting and configurable retries/timeouts through the returned `IHttpClientBuilder`
- Provider metrics on meter `BreachScreening.Password.Hibp`
- Optional response caching with `BreachScreening.Password.Hibp.Cache`

## More documentation

- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Password breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/); this project is not affiliated with or endorsed by Have I Been Pwned. Licensed under the MIT License.
