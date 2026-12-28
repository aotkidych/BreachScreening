# BreachScreening.Password.Blacklist

Local common-password blacklist pre-check provider for `BreachScreening.Password`.

The package embeds 1,000 XxHash128 (128-bit) common-password hashes as a binary resource (no plaintext). A match returns `Breached(1)` without calling later providers; a miss returns `NoDecision` so composition continues.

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

The provider uses `PasswordScreeningProviderOrders.First`, so the composite always runs it first regardless of registration order. Blocked passwords skip HIBP, the cache, and outbound rate limiting.

## Behavior

- **Match:** returns `Breached(1)` immediately. `Occurrences` is a local presence indicator, not a breach count.
- **Miss:** returns `NoDecision`; the next provider runs.
- Exact UTF-8, case-sensitive match without trimming or normalization; temporary password bytes are zeroed after hashing.
- Other providers keep their relative order; ties break by registration order.
- Emits `blacklist_password_screening.requests` on the `BreachScreening.Password.Blacklist` meter with an `outcome` tag (`breached` or `no_decision`); metrics are recorded only when the meter is subscribed.

`AdditionalPasswords` adds extra plaintext passwords alongside the embedded list. Supply plaintext text passwords (e.g. from open-source wordlists); do not pre-hash them or pass HIBP-style `hash:count` lines — the provider validates and hashes them locally with XxHash128.

Options are validated at startup and on provider resolution:

- Each entry is non-null and at most `PasswordScreeningContext.MaxPasswordLength` characters.
- Empty entries are ignored; at most `MaxAdditionalPasswords` (`1,000,000`) entries.
- Only hashes are retained by the provider; the options object still holds the supplied strings.

Approximate lookup-set memory for `FrozenSet<UInt128>` (excluding plaintext strings):

| Additional passwords | Hash set memory |
|---:|---:|
| 10,000 | ~0.33 MiB |
| 100,000 | ~3.4 MiB |
| 1,000,000 | ~30–40 MiB |

Large lists are hashed once when the provider resolves its options.

If used alone, a miss returns `NotBreached`, meaning "not in the configured blacklist," not "checked against all known breaches."

## Embedded list

Generated from the first 1,000 entries of SecLists `Pwdb_top-1000.txt`: UTF-8 encoded, XxHash128 hashed, sorted, and stored as 16-byte big-endian records loaded once into a `FrozenSet<UInt128>`. See `THIRD-PARTY-NOTICES.md` for source and license details.

## More documentation

- [Technical documentation](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
