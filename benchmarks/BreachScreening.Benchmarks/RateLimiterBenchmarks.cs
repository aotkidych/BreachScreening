using System.Threading.RateLimiting;
using BenchmarkDotNet.Attributes;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal.RateLimiting;

namespace BreachScreening.Benchmarks;

[MemoryDiagnoser]
public class RateLimiterBenchmarks
{
    private readonly HibpOutboundRateLimiter _limiter = new(new HibpPasswordScreeningOptions
    {
        BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
        RateLimiting = new HibpRateLimitingOptions
        {
            Enabled = true,
            TokenLimit = 100_000_000,
            TokensPerPeriod = 100_000_000,
            ReplenishmentPeriod = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }
    });

    [GlobalCleanup]
    public void Cleanup() => _limiter.Dispose();

    [Benchmark]
    public async ValueTask<bool> Acquire()
    {
        using RateLimitLease? lease = await _limiter.AcquireAsync(CancellationToken.None);
        return lease is { IsAcquired: true };
    }
}
