# BreachScreening.Password.Storage

Storage-backed password screening provider for `BreachScreening.Password`.

Looks up password hashes and optional metadata from a configured `IPasswordDataSource` such as a file, database, embedded resource, or object store. The provider does not include a specific storage backend or bundled password list; implement `IPasswordDataSource` and configure the hash algorithm shared with your loader.

## Install

```powershell
dotnet add package BreachScreening.Password.Storage
```

## Register

```csharp
using BreachScreening.Password;
using BreachScreening.Password.Storage;

services.AddStoragePasswordScreening(
    myDataSource,
    options => options.HashAlgorithm = PasswordHashAlgorithm.Sha256);

// Register HIBP first and Storage second to use Storage as a fallback when
// HIBP returns NotVerified. The first Breached or NotBreached result is terminal.
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.Password.Hibp/1.0.0";
});
```

You can also register the data source separately:

```csharp
services.AddStoragePasswordScreening();
services.AddSingleton<IPasswordDataSource, MyPasswordDataSource>();
```

## Hashing and data sources

- `PasswordHashing.Compute(password, PasswordHashAlgorithm.Sha256)` computes a 32-byte UTF-8 SHA-256 digest; `PasswordHashAlgorithm.Sha1` produces a 20-byte SHA-1 digest for legacy or space-constrained stores. `Sha256` is the default.
- The data source and any importer/loader must store and look up hashes using the same algorithm configured for the provider.
- Implement `IPasswordDataSource.FindMatchAsync` to return `PasswordMatch` on a match or `null` when absent. `PasswordMatch` carries `Occurrences` and optional read-only metadata.
- The provider zeroes the computed password hash after lookup and never logs passwords or hash values.
- Expected data-source exceptions are logged and mapped to `NotVerified` with reason `unavailable`; caller cancellation propagates.
- Do not store plaintext passwords in metadata, and do not retain the supplied hash memory after lookup returns.

Prefer `Sha256` for new stores. SHA-1 is available for compatibility with existing stores; unkeyed fast hashes are not a substitute for protecting a leaked store.

## BreachScreening package family

- [`BreachScreening.Password`](https://www.nuget.org/packages/BreachScreening.Password/) — core contracts, results, failure reasons, and provider composition.
- [`BreachScreening.Password.Hibp`](https://www.nuget.org/packages/BreachScreening.Password.Hibp/) — Have I Been Pwned Pwned Passwords provider.
- [`BreachScreening.Password.Hibp.Cache`](https://www.nuget.org/packages/BreachScreening.Password.Hibp.Cache/) — optional FusionCache response caching.
- [`BreachScreening.Password.AspNetCore.Identity`](https://www.nuget.org/packages/BreachScreening.Password.AspNetCore.Identity/) — `IPasswordValidator<TUser>` integration.

## More documentation

- [Technical documentation — Storage provider](https://github.com/aotkidych/BreachScreening/blob/main/docs/technical.md#storage-provider)
- [Repository README](https://github.com/aotkidych/BreachScreening/blob/main/README.md)
- [Changelog](https://github.com/aotkidych/BreachScreening/blob/main/CHANGELOG.md)

Licensed under the MIT License.
