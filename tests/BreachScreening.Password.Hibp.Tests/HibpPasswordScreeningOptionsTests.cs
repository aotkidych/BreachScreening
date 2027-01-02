using BreachScreening.Password.Hibp;

namespace BreachScreening.Password.Hibp.Tests;

public sealed class HibpPasswordScreeningOptionsTests
{
    [Fact]
    public void DefaultUserAgent_CombinesAssemblyNameAndVersion()
    {
        var options = CreateOptions();
        var assemblyName = typeof(HibpPasswordScreeningOptions).Assembly.GetName();
        Version version = Assert.IsType<Version>(assemblyName.Version);
        string expectedVersion = version is { Build: >= 0 }
            ? version.ToString(3)
            : version.ToString(2);

        Assert.Equal($"{assemblyName.Name}/{expectedVersion}", options.UserAgent);
        Assert.Matches(@"^BreachScreening\.Password\.Hibp/\d+\.\d+(\.\d+)?$", options.UserAgent);
    }

    [Fact]
    public void DefaultUserAgent_IsSameForEveryNewInstance()
    {
        var first = CreateOptions();
        var second = CreateOptions();

        Assert.Equal(first.UserAgent, second.UserAgent);
    }

    [Fact]
    public void UserAgent_CanBeOverriddenWithoutChangingDefaultForOtherInstances()
    {
        var overridden = CreateOptions();
        overridden.UserAgent = "MyApp/2.0";

        var fresh = CreateOptions();

        Assert.Equal("MyApp/2.0", overridden.UserAgent);
        Assert.StartsWith("BreachScreening.Password.Hibp/", fresh.UserAgent);
        Assert.NotEqual(overridden.UserAgent, fresh.UserAgent);
    }

    [Theory]
    [InlineData("MyApp", 2, 3, 4, "MyApp/2.3.4")]
    [InlineData("MyApp", 2, 3, 0, "MyApp/2.3.0")]
    [InlineData("MyApp", 2, 3, -1, "MyApp/2.3")]
    [InlineData(null, 2, 3, 4, "BreachScreening.Password.Hibp/2.3.4")]
    [InlineData(null, 2, 3, -1, "BreachScreening.Password.Hibp/2.3")]
    public void FormatUserAgent_FormatsNameAndVersion(
        string? name,
        int major,
        int minor,
        int build,
        string expected)
    {
        Version version = build < 0 ? new Version(major, minor) : new Version(major, minor, build);

        string actual = HibpPasswordScreeningOptions.FormatUserAgent(name, version);

        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("MyApp", "MyApp/1.0")]
    [InlineData(null, "BreachScreening.Password.Hibp/1.0")]
    public void FormatUserAgent_UsesFallbackVersion_WhenVersionIsNull(
        string? name,
        string expected)
    {
        Assert.Equal(expected, HibpPasswordScreeningOptions.FormatUserAgent(name, null));
    }

    [Fact]
    public void Defaults_AreConfigured()
    {
        var options = CreateOptions();

        Assert.Equal(new Uri("https://api.pwnedpasswords.com/"), options.BaseAddress);
        Assert.False(options.AllowInsecureHttp);
        Assert.Equal(HibpHashAlgorithm.Sha1, options.HashAlgorithm);
        Assert.Equal(5, options.PrefixLength);
        Assert.True(options.AddPadding);
        Assert.Equal(TimeSpan.FromSeconds(5), options.Timeout);
        Assert.Null(options.ExceptionFailureReasonMapper);
        Assert.NotNull(options.RateLimiting);
        Assert.True(options.RateLimiting.Enabled);
        Assert.Equal(10, options.RateLimiting.TokenLimit);
        Assert.Equal(5, options.RateLimiting.TokensPerPeriod);
        Assert.Equal(TimeSpan.FromSeconds(1), options.RateLimiting.ReplenishmentPeriod);
        Assert.Equal(20, options.RateLimiting.QueueLimit);
        Assert.Equal(
            System.Threading.RateLimiting.QueueProcessingOrder.OldestFirst,
            options.RateLimiting.QueueProcessingOrder);
    }

    [Fact]
    public void DefaultRateLimitingOptions_AreNotSharedBetweenInstances()
    {
        var first = CreateOptions();
        var second = CreateOptions();

        Assert.NotSame(first.RateLimiting, second.RateLimiting);

        first.RateLimiting.TokenLimit = 99;

        Assert.Equal(10, second.RateLimiting.TokenLimit);
    }

    [Fact]
    public void ConfiguredValues_AreExposedByEverySettableProperty()
    {
        var options = CreateOptions();
        Func<Exception, string?> mapper = static _ => PasswordScreeningFailureReasons.Unavailable;

        options.BaseAddress = new Uri("http://localhost:8080/");
        options.AllowInsecureHttp = true;
        options.UserAgent = "CustomApp/2.0";
        options.HashAlgorithm = HibpHashAlgorithm.Ntlm;
        options.PrefixLength = 4;
        options.AddPadding = false;
        options.Timeout = TimeSpan.FromSeconds(7);
        options.ExceptionFailureReasonMapper = mapper;
        options.RateLimiting = new HibpRateLimitingOptions
        {
            Enabled = false,
            TokenLimit = 3,
            TokensPerPeriod = 2,
            ReplenishmentPeriod = TimeSpan.FromSeconds(4),
            QueueLimit = 6,
            QueueProcessingOrder = System.Threading.RateLimiting.QueueProcessingOrder.NewestFirst
        };

        Assert.Equal(new Uri("http://localhost:8080/"), options.BaseAddress);
        Assert.True(options.AllowInsecureHttp);
        Assert.Equal("CustomApp/2.0", options.UserAgent);
        Assert.Equal(HibpHashAlgorithm.Ntlm, options.HashAlgorithm);
        Assert.Equal(4, options.PrefixLength);
        Assert.False(options.AddPadding);
        Assert.Equal(TimeSpan.FromSeconds(7), options.Timeout);
        Assert.Same(mapper, options.ExceptionFailureReasonMapper);
        Assert.False(options.RateLimiting.Enabled);
        Assert.Equal(3, options.RateLimiting.TokenLimit);
        Assert.Equal(2, options.RateLimiting.TokensPerPeriod);
        Assert.Equal(TimeSpan.FromSeconds(4), options.RateLimiting.ReplenishmentPeriod);
        Assert.Equal(6, options.RateLimiting.QueueLimit);
        Assert.Equal(
            System.Threading.RateLimiting.QueueProcessingOrder.NewestFirst,
            options.RateLimiting.QueueProcessingOrder);
    }

    private static HibpPasswordScreeningOptions CreateOptions() => new()
    {
        BaseAddress = new Uri("https://api.pwnedpasswords.com/")
    };
}
