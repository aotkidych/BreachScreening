using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.PackageSmoke;

internal static class Program
{
    private const string NtlmSuffix = "7EAEE8FB117AD06BDD830B7586C";

    public static async Task<int> Main()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.PackageSmoke/1.0";
                options.HashAlgorithm = HibpHashAlgorithm.Ntlm;
            })
            .ConfigurePrimaryHttpMessageHandler(
                () => new StubHttpMessageHandler($"{NtlmSuffix}:1"));
        services.AddHibpRangeCache();
        services.AddPasswordScreeningValidator<SmokeUser>();

        await using ServiceProvider provider = services.BuildServiceProvider();

        var screening = provider.GetRequiredService<IPasswordScreeningService>();
        var validator = provider.GetRequiredService<IPasswordValidator<SmokeUser>>();
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult result =
            await screening.ScreenAsync(new PasswordScreeningContext("password"));
        if (!result.IsBreached)
        {
            throw new InvalidOperationException(
                $"Expected Breached for the smoke password, got {result.Status} ({result.FailureReason}).");
        }

        IdentityResult identityResult =
            await validator.ValidateAsync(null!, new SmokeUser(), "password");
        if (identityResult.Succeeded
            || identityResult.Errors.All(error => error.Code != "PasswordBreached"))
        {
            throw new InvalidOperationException(
                $"Expected Identity validator to reject the breached smoke password, " +
                $"got: {string.Join(", ", identityResult.Errors.Select(error => error.Code))}");
        }

        if (cache.DefaultEntryOptions.Duration <= TimeSpan.Zero)
        {
            throw new InvalidOperationException(
                "HIBP range cache default duration was not configured.");
        }

        Console.WriteLine("Package smoke test passed.");
        return 0;
    }

    private sealed class SmokeUser;

    private sealed class StubHttpMessageHandler(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8)
            });
    }
}
