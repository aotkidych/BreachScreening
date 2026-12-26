using System.Net;
using System.Text;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Tests;

/// <summary>
/// Deterministic stand-in for api.pwnedpasswords.com. The SHA-1 range for "password"
/// (prefix 5BAA6) and for the non-blacklisted test password (prefix 56500) report a
/// match; all other prefixes return a non-matching padded line.
/// </summary>
public sealed class StubHibpHandler : HttpMessageHandler
{
    public const string BreachedPrefix = "5BAA6";
    public const string BreachedSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    public const string NonBlacklistedBreachedPrefix = "56500";
    public const string NonBlacklistedBreachedSuffix = "8B345DD4DF6BCD4DE2F6AAD1AE62F203BEA";

    private int _callCount;

    public int CallCount => Volatile.Read(ref _callCount);

    public HttpStatusCode StatusCode { get; set; } = HttpStatusCode.OK;

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _callCount);

        if (StatusCode != HttpStatusCode.OK)
        {
            return Task.FromResult(new HttpResponseMessage(StatusCode));
        }

        string path = request.RequestUri?.AbsolutePath ?? string.Empty;
        string body = path.EndsWith($"/range/{BreachedPrefix}", StringComparison.OrdinalIgnoreCase)
            ? $"{BreachedSuffix}:3\n"
            : path.EndsWith($"/range/{NonBlacklistedBreachedPrefix}", StringComparison.OrdinalIgnoreCase)
                ? $"{NonBlacklistedBreachedSuffix}:7\n"
                : $"{new string('0', 35)}:0\n";

        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8),
        });
    }
}
