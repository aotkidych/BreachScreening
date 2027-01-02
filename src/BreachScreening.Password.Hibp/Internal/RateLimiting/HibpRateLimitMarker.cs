using System.Net;

namespace BreachScreening.Password.Hibp.Internal.RateLimiting;

internal static class HibpRateLimitMarker
{
    internal const string HeaderName = "X-BreachScreening-Rate-Limited";
    private const string HeaderValue = "true";

    public static HttpResponseMessage CreateRejectedResponse()
    {
        var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
        response.Headers.TryAddWithoutValidation(HeaderName, HeaderValue);
        return response;
    }

    public static bool IsRateLimitedRequest(HttpResponseMessage response)
    {
        ArgumentNullException.ThrowIfNull(response);

        return response.StatusCode == HttpStatusCode.TooManyRequests
            && response.Headers.TryGetValues(HeaderName, out IEnumerable<string>? values)
            && values.Contains(HeaderValue, StringComparer.OrdinalIgnoreCase);
    }
}
