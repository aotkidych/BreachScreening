using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Hibp.Tests.Integration;

public sealed class LiveHibpContractTests
{
    private const string Password = "password";
    private const string UserAgent = "BreachScreening.LiveContractTests/1.0";

    [LiveFact]
    [Trait("Category", "Live")]
    public async Task ScreenAsync_WithRealHibp_MatchesDocumentedRangeResponseContract()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = UserAgent;
            options.Timeout = TimeSpan.FromSeconds(15);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.True(result.Occurrences > 0);

        var client = provider
            .GetRequiredService<IHttpClientFactory>()
            .CreateClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName);
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "https://api.pwnedpasswords.com/range/5BAA6");
        request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        request.Headers.Add("Add-Padding", "true");
        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/plain", response.Content.Headers.ContentType?.MediaType);

        await using Stream stream = await response.Content.ReadAsStreamAsync();
        using var reader = new StreamReader(stream, Encoding.UTF8);
        string body = await reader.ReadToEndAsync();

        Assert.InRange(body.Length, 1, 1024 * 1024);
        string[] lines = body.Split(
            ['\r', '\n'],
            StringSplitOptions.RemoveEmptyEntries);
        Assert.NotEmpty(lines);
        var linePattern = new Regex("^[0-9A-Fa-f]{35}:[0-9]+$", RegexOptions.CultureInvariant);
        Assert.All(lines, line => Assert.Matches(linePattern, line));
    }
}

public sealed class LiveFactAttribute : FactAttribute
{
    public const string EnvironmentVariableName = "BREACH_SCREENING_RUN_LIVE_TESTS";

    public LiveFactAttribute()
    {
        if (!string.Equals(
                Environment.GetEnvironmentVariable(EnvironmentVariableName),
                "1",
                StringComparison.Ordinal))
        {
            Skip = $"Set {EnvironmentVariableName}=1 to run live HIBP contract tests.";
        }
    }
}
