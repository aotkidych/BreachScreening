using BreachScreening.Password.Storage.Internal;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Storage.Tests;

public sealed class StoragePasswordScreeningServiceCollectionExtensionsTests
{
    [Fact]
    public async Task AddStoragePasswordScreening_RegistersProviderAndComposite()
    {
        var dataSource = new StubDataSource(new PasswordMatch(2));
        var services = new ServiceCollection();

        services.AddStoragePasswordScreening(dataSource);
        services.AddStoragePasswordScreening(dataSource);

        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(provider.GetServices<IPasswordScreeningProvider>());
        IPasswordScreeningService screening = provider.GetRequiredService<IPasswordScreeningService>();
        PasswordScreeningResult result = await screening.ScreenAsync(
            new PasswordScreeningContext("password"));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(2, result.Occurrences);
        Assert.Equal(1, dataSource.CallCount);
    }

    [Fact]
    public async Task AddStoragePasswordScreening_WithOptions_UsesConfiguredHashAlgorithm()
    {
        var dataSource = new StubDataSource(
            new PasswordMatch(),
            expectedHash: PasswordHashUtility.ComputeSha1("password"));
        var services = new ServiceCollection();
        services.AddStoragePasswordScreening(
            dataSource,
            options => options.HashAlgorithm = PasswordHashAlgorithm.Sha1);

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService screening = provider.GetRequiredService<IPasswordScreeningService>();
        PasswordScreeningResult result = await screening.ScreenAsync(
            new PasswordScreeningContext("password"));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, dataSource.CallCount);
    }

    [Fact]
    public void AddStoragePasswordScreening_WithOptions_ReplacesPreviouslyConfiguredOptions()
    {
        var services = new ServiceCollection();
        services.AddStoragePasswordScreening();
        services.AddStoragePasswordScreening(options =>
            options.HashAlgorithm = PasswordHashAlgorithm.Sha1);

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Equal(
            PasswordHashAlgorithm.Sha1,
            provider.GetRequiredService<StoragePasswordScreeningOptions>().HashAlgorithm);
    }

    [Fact]
    public void AddStoragePasswordScreening_WithInvalidOptions_ThrowsArgumentOutOfRangeException()
    {
        var services = new ServiceCollection();

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            services.AddStoragePasswordScreening(options =>
                options.HashAlgorithm = (PasswordHashAlgorithm)999));
    }

    [Fact]
    public void AddStoragePasswordScreening_WithDataSourceAndOptions_ThrowsArgumentNullException_WhenArgumentsAreNull()
    {
        var services = new ServiceCollection();
        var dataSource = new StubDataSource(null);

        Assert.Throws<ArgumentNullException>(() =>
            services.AddStoragePasswordScreening(null!, _ => { }));
        Assert.Throws<ArgumentNullException>(() =>
            services.AddStoragePasswordScreening(dataSource, null!));
    }

    [Fact]
    public void AddStoragePasswordScreening_WithoutDataSource_AllowsLaterRegistration()
    {
        var services = new ServiceCollection();
        services.AddStoragePasswordScreening();
        services.AddSingleton<IPasswordDataSource>(new StubDataSource(new PasswordMatch()));

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(provider.GetServices<IPasswordScreeningProvider>());
        Assert.NotNull(provider.GetRequiredService<IPasswordScreeningService>());
    }

    [Fact]
    public void AddStoragePasswordScreening_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        Assert.Throws<ArgumentNullException>(() => services!.AddStoragePasswordScreening());
        Assert.Throws<ArgumentNullException>(
            () => services!.AddStoragePasswordScreening(new StubDataSource(null)));
    }

    [Fact]
    public void AddStoragePasswordScreening_ThrowsArgumentNullException_WhenDataSourceIsNull()
    {
        var services = new ServiceCollection();

        Assert.Throws<ArgumentNullException>(
            () => services.AddStoragePasswordScreening((IPasswordDataSource)null!));
    }

    [Fact]
    public void AddStoragePasswordScreening_ThrowsInvalidOperationException_WhenNoDataSourceIsRegistered()
    {
        var services = new ServiceCollection();
        services.AddStoragePasswordScreening();
        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Throws<InvalidOperationException>(
            () => provider.GetRequiredService<IPasswordScreeningService>());
    }

    private sealed class StubDataSource(PasswordMatch? match, byte[]? expectedHash = null) : IPasswordDataSource
    {
        private readonly byte[]? _expectedHash = expectedHash;

        public int CallCount { get; private set; }

        public ValueTask<PasswordMatch?> FindMatchAsync(
            ReadOnlyMemory<byte> passwordHash,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            if (_expectedHash is not null && !passwordHash.Span.SequenceEqual(_expectedHash))
            {
                return ValueTask.FromResult<PasswordMatch?>(null);
            }

            return ValueTask.FromResult(match);
        }
    }
}
