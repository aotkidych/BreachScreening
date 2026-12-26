# BreachScreening.Password.Blacklist

Local common-password blacklist pre-check provider for `BreachScreening.Password`.

The package embeds 1,000 XxHash128 (128-bit) common-password hashes as an embedded binary resource (no plaintext). A match returns `Breached(1)` without calling later providers; a miss returns `NoDecision` so the composite continues.

## Install

```powershell
dotnet add package BreachScreening.Password.Blacklist
```

## Register

```csharp
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;

builder.Services.AddBlacklistPasswordScreening(
    options => options.AdditionalPasswords = new[] { "Your-Company-Name-2026!" });
builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
```

Register it before HIBP for clarity; the blacklist provider uses `PasswordScreeningProviderOrders.First`, so the composite always runs it first regardless of registration order, and blocked common passwords skip HIBP, the cache, and outbound rate limiting.

## Blacklist as first-level provider

`BlacklistPasswordScreeningProvider` sets `IPasswordScreeningProvider.Order` to `PasswordScreeningProviderOrders.First`. `CompositePasswordScreeningService` orders providers by ascending `Order` with registration order breaking ties, so the blacklist is always the first-level provider even if HIBP was registered first:

```csharp
using BreachScreening.Password;
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;

builder.Services.AddBlacklistPasswordScreening(options =>
{
    options.AdditionalPasswords = new[] { "Your-Company-Name-2026!" };
});
builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
```

- Blacklist match: returns `Breached(1)` immediately; HIBP, the HIBP cache handler, and HIBP rate limiting are not called.
- Blacklist miss: returns `NoDecision`; the next registered provider (here HIBP) runs.
- Other providers keep their relative registration order; only the blacklist provider uses `PasswordScreeningProviderOrders.First` to run first.

`BlacklistPasswordScreeningOptions.AdditionalPasswords` adds extra plaintext passwords to block alongside the embedded 1,000-entry list. Provide plaintext text passwords—for example, entries from open-source common-password wordlists; do not pre-hash them or pass HIBP-style `hash:count` lines, because the provider validates and hashes them locally with XxHash128 (128-bit). Options are validated at startup and when the provider is resolved; each entry must be non-null and at most `PasswordScreeningContext.MaxPasswordLength` characters, and up to `BlacklistPasswordScreeningOptions.MaxAdditionalPasswords` (`1,000,000`) entries are allowed. Only hashes are retained by the provider, though the configured options object holds the supplied plaintext strings. Empty entries are ignored. Call `AddBlacklistPasswordScreening()` when no additional passwords are needed.

Approximate lookup-set memory for `FrozenSet<UInt128>` (excluding plaintext strings held by the caller/options):

| Additional passwords | Hash set memory |
|---:|---:|
| 10,000 | ~0.33 MiB |
| 100,000 | ~3.4 MiB |
| 1,000,000 | ~30–40 MiB |

Large lists are hashed once when the provider resolves its options, adding one-time startup work.

## Embedded list

Generated from the first 1,000 entries of SecLists `Pwdb_top-1000.txt`, XxHash128 hashed, sorted, and stored as an embedded binary resource of 16-byte big-endian records, loaded once into a `FrozenSet<UInt128>`. See `THIRD-PARTY-NOTICES.md` for source and license details.

## More documentation

- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
