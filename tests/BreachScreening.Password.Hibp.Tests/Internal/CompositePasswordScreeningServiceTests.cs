using System.Net;
using System.Reflection;
using System.Text;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Internal;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class CompositePasswordScreeningServiceTests
{
    private const string Password = "password";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task ScreenAsync_ReturnsFirstBreachedResult_AndShortCircuitsLaterProviders()
    {
        var first = new StubProvider(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var second = new StubProvider(PasswordScreeningResult.Breached(42));
        var third = new StubProvider(PasswordScreeningResult.Breached(7));
        var service = new CompositePasswordScreeningService([first, second, third]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(42, result.Occurrences);
        Assert.Equal(1, first.CallCount);
        Assert.Equal(1, second.CallCount);
        Assert.Equal(0, third.CallCount);
        Assert.Equal(Password, first.LastPassword);
        Assert.Equal(Password, second.LastPassword);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsFirstNotBreached_AndShortCircuitsLaterProviders()
    {
        var first = new StubProvider(PasswordScreeningResult.NotBreached);
        var second = new StubProvider(PasswordScreeningResult.Breached(42));
        var third = new StubProvider(PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var service = new CompositePasswordScreeningService([first, second, third]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Same(PasswordScreeningResult.NotBreached, result);
        Assert.Equal(1, first.CallCount);
        Assert.Equal(0, second.CallCount);
        Assert.Equal(0, third.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_InvokesProvidersByAscendingOrder_ThenRegistrationOrder()
    {
        var calls = new List<string>();
        var equalFirst = new OrderedStubProvider("equal-first", 5, PasswordScreeningResult.NoDecision, calls);
        var higher = new OrderedStubProvider("higher", 10, PasswordScreeningResult.Breached(2), calls);
        var lowest = new OrderedStubProvider("lowest", -1, PasswordScreeningResult.NoDecision, calls);
        var equalSecond = new OrderedStubProvider("equal-second", 5, PasswordScreeningResult.Breached(7), calls);
        var service = new CompositePasswordScreeningService(
            [equalFirst, higher, lowest, equalSecond]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(7, result.Occurrences);
        Assert.Equal(["lowest", "equal-first", "equal-second"], calls);
    }

    [Fact]
    public void Order_DefaultsToDefaultConstant()
    {
        IPasswordScreeningProvider provider = new StubProvider(PasswordScreeningResult.NotBreached);

        Assert.Equal(PasswordScreeningProviderOrders.Default, provider.Order);
    }

    [Fact]
    public async Task ScreenAsync_ContinuesAfterNoDecision_AndReturnsLaterResult()
    {
        var first = new StubProvider(PasswordScreeningResult.NoDecision);
        var second = new StubProvider(PasswordScreeningResult.Breached(42));
        var service = new CompositePasswordScreeningService([first, second]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(42, result.Occurrences);
        Assert.Equal(1, first.CallCount);
        Assert.Equal(1, second.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_DoesNotRecordNoDecisionAsFirstNotVerified_WhenLaterProviderFails()
    {
        PasswordScreeningResult unavailable =
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable);
        var first = new StubProvider(PasswordScreeningResult.NoDecision);
        var second = new StubProvider(unavailable);
        var service = new CompositePasswordScreeningService([first, second]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Same(unavailable, result);
        Assert.Equal(1, first.CallCount);
        Assert.Equal(1, second.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotBreached_WhenAllProvidersReturnNoDecision()
    {
        var first = new StubProvider(PasswordScreeningResult.NoDecision);
        var second = new StubProvider(PasswordScreeningResult.NoDecision);
        var service = new CompositePasswordScreeningService([first, second]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Same(PasswordScreeningResult.NotBreached, result);
        Assert.Equal(1, first.CallCount);
        Assert.Equal(1, second.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsFirstNotVerified_WhenAllProvidersAreNotVerified()
    {
        PasswordScreeningResult unavailable =
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable);
        PasswordScreeningResult timeout =
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Timeout);
        var first = new StubProvider(unavailable);
        var second = new StubProvider(timeout);
        var service = new CompositePasswordScreeningService([first, second]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Same(unavailable, result);
        Assert.Equal(1, first.CallCount);
        Assert.Equal(1, second.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsBreached_WhenProviderAfterNotVerifiedReportsBreach()
    {
        var first = new StubProvider(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var second = new StubProvider(PasswordScreeningResult.Breached(3));
        var service = new CompositePasswordScreeningService([first, second]);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
        Assert.Equal(1, first.CallCount);
        Assert.Equal(1, second.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsOperationCanceledException_WithoutCallingProviders_WhenCanceled()
    {
        var provider = new StubProvider(PasswordScreeningResult.NotBreached);
        var service = new CompositePasswordScreeningService([provider]);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => service.ScreenAsync(new PasswordScreeningContext(Password), cts.Token));

        Assert.Equal(0, provider.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsArgumentNullException_WhenContextIsNull()
    {
        var service = new CompositePasswordScreeningService(
            [new StubProvider(PasswordScreeningResult.NotBreached)]);

        await Assert.ThrowsAsync<ArgumentNullException>(
            () => service.ScreenAsync(null!));
    }

    [Fact]
    public async Task ScreenAsync_ThrowsInvalidOperationException_WhenProviderReturnsNullResult()
    {
        var service = new CompositePasswordScreeningService(
            [new NullResultProvider()]);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.ScreenAsync(new PasswordScreeningContext(Password)));

        Assert.Contains(nameof(NullResultProvider), exception.Message);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsInvalidOperationException_WhenProviderReturnsUnsupportedStatus()
    {
        PasswordScreeningResult result = CreateResultWithUnsupportedStatus();
        var service = new CompositePasswordScreeningService([new StubProvider(result)]);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.ScreenAsync(new PasswordScreeningContext(Password)));

        Assert.Contains("999", exception.Message);
        Assert.Contains("unsupported status", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ScreenAsync_PropagatesProviderException()
    {
        var provider = new ThrowingProvider();
        var service = new CompositePasswordScreeningService([provider]);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.ScreenAsync(new PasswordScreeningContext(Password)));
    }

    [Fact]
    public void Constructor_ThrowsArgumentNullException_WhenProvidersIsNull()
    {
        IEnumerable<IPasswordScreeningProvider>? providers = null;

        Assert.Throws<ArgumentNullException>(
            () => new CompositePasswordScreeningService(providers!));
    }

    [Fact]
    public void Constructor_ThrowsArgumentException_WhenProvidersIsEmpty()
    {
        var exception = Assert.Throws<ArgumentException>(
            () => new CompositePasswordScreeningService([]));

        Assert.Equal("providers", exception.ParamName);
        Assert.Contains("At least one password screening provider", exception.Message);
    }

    [Fact]
    public void Constructor_ThrowsArgumentException_WhenProvidersContainsNull()
    {
        IPasswordScreeningProvider[] providers = [new StubProvider(PasswordScreeningResult.NotBreached), null!];

        var exception = Assert.Throws<ArgumentException>(
            () => new CompositePasswordScreeningService(providers));

        Assert.Equal("providers", exception.ParamName);
        Assert.Contains("must not be null", exception.Message);
    }

    [Fact]
    public void AddPasswordScreening_RegistersCompositeServiceIdempotently()
    {
        var services = new ServiceCollection();

        Assert.Same(services, services.AddPasswordScreening());
        Assert.Same(services, services.AddPasswordScreening());

        Assert.Single(
            services,
            descriptor => descriptor.ServiceType == typeof(IPasswordScreeningService));
    }

    [Fact]
    public void AddPasswordScreening_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        var exception = Assert.Throws<ArgumentNullException>(
            () => services!.AddPasswordScreening());

        Assert.Equal("services", exception.ParamName);
    }

    [Fact]
    public void AddPasswordScreening_PreservesExistingServiceRegistration()
    {
        var existing = new StubPasswordScreeningService();
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(existing);

        Assert.Same(services, services.AddPasswordScreening());
        Assert.Same(services, services.AddPasswordScreening());

        Assert.Single(
            services,
            descriptor => descriptor.ServiceType == typeof(IPasswordScreeningService));
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Same(existing, provider.GetRequiredService<IPasswordScreeningService>());
    }

    [Fact]
    public void AddPasswordScreening_ResolvesNewCompositeForEachResolutionWhenNotOverridden()
    {
        var services = new ServiceCollection();
        services.AddPasswordScreening();
        services.AddPasswordScreening();
        services.AddSingleton<IPasswordScreeningProvider>(
            new StubProvider(PasswordScreeningResult.NotBreached));

        using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService first = provider.GetRequiredService<IPasswordScreeningService>();
        IPasswordScreeningService second = provider.GetRequiredService<IPasswordScreeningService>();

        Assert.IsType<CompositePasswordScreeningService>(first);
        Assert.IsType<CompositePasswordScreeningService>(second);
        Assert.NotSame(first, second);
    }

    [Fact]
    public void AddPasswordScreening_ResolvesComposite_WhenProviderIsRegistered()
    {
        var services = new ServiceCollection();
        var provider = new StubProvider(PasswordScreeningResult.NotBreached);
        services.AddSingleton<IPasswordScreeningProvider>(provider);
        services.AddPasswordScreening();

        using ServiceProvider serviceProvider = services.BuildServiceProvider();
        IPasswordScreeningService service =
            serviceProvider.GetRequiredService<IPasswordScreeningService>();

        Assert.IsType<CompositePasswordScreeningService>(service);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_RegistersHibpProviderAndCompositeService()
    {
        var handler = new StubHttpMessageHandler(
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{Sha1Suffix}:1", Encoding.UTF8)
            });
        var services = new ServiceCollection();
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "MyApp/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.IsType<CompositePasswordScreeningService>(
            provider.GetRequiredService<IPasswordScreeningService>());
        Assert.Single(provider.GetServices<IPasswordScreeningProvider>());

        PasswordScreeningResult result = await provider
            .GetRequiredService<IPasswordScreeningService>()
            .ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_ComposesWithPreviouslyRegisteredProvider()
    {
        var handler = new StubHttpMessageHandler(
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{Sha1Suffix}:1", Encoding.UTF8)
            });
        var localProvider = new StubProvider(PasswordScreeningResult.Breached(5));
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningProvider>(localProvider);
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "MyApp/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        PasswordScreeningResult result = await provider
            .GetRequiredService<IPasswordScreeningService>()
            .ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(5, result.Occurrences);
        Assert.Equal(1, localProvider.CallCount);
        Assert.Equal(0, handler.CallCount);
    }

    [Fact]
    public void AddHibpPasswordScreening_DoesNotOverrideExistingPasswordScreeningService()
    {
        var existing = new StubProvider(PasswordScreeningResult.NotBreached);
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(existing);
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Same(existing, provider.GetRequiredService<IPasswordScreeningService>());
    }

    private sealed class StubPasswordScreeningService : IPasswordScreeningService
    {
        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(PasswordScreeningResult.NotBreached);
    }

    private static PasswordScreeningResult CreateResultWithUnsupportedStatus()
    {
        ConstructorInfo constructor = typeof(PasswordScreeningResult).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic,
            binder: null,
            types: [typeof(PasswordScreeningStatus), typeof(int), typeof(string)],
            modifiers: null)
            ?? throw new InvalidOperationException("PasswordScreeningResult constructor was not found.");

        return (PasswordScreeningResult)constructor.Invoke(
            [(PasswordScreeningStatus)999, 0, null]);
    }

    private sealed class NullResultProvider : IPasswordScreeningProvider
    {
        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<PasswordScreeningResult>(null!);
    }

    private sealed class StubProvider(PasswordScreeningResult result) : IPasswordScreeningProvider
    {
        public int CallCount { get; private set; }

        public string? LastPassword { get; private set; }

        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            LastPassword = context.Password;
            return Task.FromResult(result);
        }
    }

    private sealed class OrderedStubProvider(
        string name,
        int order,
        PasswordScreeningResult result,
        List<string> calls) : IPasswordScreeningProvider
    {
        public int Order => order;

        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default)
        {
            calls.Add(name);
            return Task.FromResult(result);
        }
    }

    private sealed class ThrowingProvider : IPasswordScreeningProvider
    {
        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Provider failed.");
    }

    private sealed class StubHttpMessageHandler(
        Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(respond(request));
        }
    }
}
