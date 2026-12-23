using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Storage;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddHibpPasswordScreening(options =>
{
    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
    options.UserAgent = "BreachScreening.TrimAnalysis/1.0";
});
services.AddHibpRangeCache();
services.AddStoragePasswordScreening(new TrimDataSource());
services.AddPasswordScreeningValidator<TrimUser>();

using ServiceProvider provider = services.BuildServiceProvider();
_ = provider.GetRequiredService<IPasswordScreeningService>();
_ = provider.GetRequiredService<IPasswordValidator<TrimUser>>();
_ = provider
    .GetRequiredService<ZiggyCreatures.Caching.Fusion.IFusionCacheProvider>()
    .GetCache(HibpRangeCacheOptions.CacheName);
Console.WriteLine(new PasswordScreeningContext("password").Password.Length);

internal sealed class TrimUser
{
    public string? UserName { get; set; }
}

internal sealed class TrimDataSource : IPasswordDataSource
{
    public ValueTask<PasswordMatch?> FindMatchAsync(
        ReadOnlyMemory<byte> passwordHash,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<PasswordMatch?>(null);
}
