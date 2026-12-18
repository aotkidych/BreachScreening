# Benchmarks

BenchmarkDotNet project for the HIBP provider and cache handler. Benchmarks are not part of `BreachScreening.slnx` and do not run in the PR CI workflow.

Run all benchmarks locally (Release):

```powershell
dotnet run --project benchmarks\BreachScreening.Benchmarks\BreachScreening.Benchmarks.csproj --configuration Release -- --filter "*"
```

Run a single benchmark class/method:

```powershell
dotnet run --project benchmarks\BreachScreening.Benchmarks\BreachScreening.Benchmarks.csproj --configuration Release -- --filter "*Password*"
```

Covered:
- SHA-1 / NTLM hashing of a 1,024-character password
- `HibpRangeSuffixMatcher` on a ~100 KB padded response
- cache handler fresh hit, stale fallback, and refresh
- outbound token-bucket rate limiter acquisition

Benchmarks run manually or from the scheduled/manual `Benchmarks` workflow (`.github/workflows/benchmarks.yml`), never as a required PR check. Allocation regression guardrails for the parser are part of the normal test suite.
