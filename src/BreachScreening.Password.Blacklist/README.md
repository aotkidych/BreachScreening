# BreachScreening.Password.Blacklist

Local common-password blacklist pre-check provider for `BreachScreening.Password`.

The package embeds 1,000 HMAC-SHA256 common-password hashes as generated C# data (no plaintext). A match returns `Breached(1)` without calling later providers; a miss returns `NoDecision` so the composite continues.

## Install

```powershell
dotnet add package BreachScreening.Password.Blacklist
```

## Register

```csharp
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;

builder.Services.AddBlacklistPasswordScreening();
builder.Services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
```

Register it before HIBP so blocked common passwords short-circuit other providers; blocked passwords skip HIBP, the cache, and outbound rate limiting.

## Embedded list

Generated from the first 1,000 entries of SecLists `Pwdb_top-1000.txt` and HMAC-SHA256 hashed with the package's public default domain key. See `THIRD-PARTY-NOTICES.md` for source and license details.

## More documentation

- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
