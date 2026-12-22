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

    [Fact]
    public void Defaults_AreConfigured()
    {
        var options = CreateOptions();

        Assert.False(options.AllowInsecureHttp);
        Assert.Equal(HibpHashAlgorithm.Sha1, options.HashAlgorithm);
        Assert.Equal(5, options.PrefixLength);
        Assert.True(options.AddPadding);
        Assert.Equal(TimeSpan.FromSeconds(5), options.Timeout);
        Assert.NotNull(options.RateLimiting);
        Assert.True(options.RateLimiting.Enabled);
    }

    private static HibpPasswordScreeningOptions CreateOptions() => new()
    {
        BaseAddress = new Uri("https://api.pwnedpasswords.com/")
    };
}
