using System.Net;
using BreachScreening.Password.Hibp.Internal.RateLimiting;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class HibpRateLimitMarkerTests
{
    [Fact]
    public void CreateRejectedResponse_ReturnsTooManyRequestsWithMarkerHeader()
    {
        using HttpResponseMessage response = HibpRateLimitMarker.CreateRejectedResponse();

        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.True(response.Headers.TryGetValues(HibpRateLimitMarker.HeaderName, out IEnumerable<string>? values));
        Assert.Equal(["true"], values);
        Assert.True(HibpRateLimitMarker.IsRateLimitedRequest(response));
    }

    [Fact]
    public void IsRateLimitedRequest_ThrowsArgumentNullException_WhenResponseIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => HibpRateLimitMarker.IsRateLimitedRequest(null!));
    }

    [Fact]
    public void IsRateLimitedRequest_ReturnsTrue_IgnoringHeaderNameAndValueCase()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
        response.Headers.TryAddWithoutValidation(
            HibpRateLimitMarker.HeaderName.ToLowerInvariant(),
            "TRUE");

        Assert.True(HibpRateLimitMarker.IsRateLimitedRequest(response));
    }

    [Fact]
    public void IsRateLimitedRequest_ReturnsFalse_WhenHeaderIsMissing()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);

        Assert.False(HibpRateLimitMarker.IsRateLimitedRequest(response));
    }

    [Theory]
    [InlineData("false")]
    [InlineData("")]
    public void IsRateLimitedRequest_ReturnsFalse_WhenHeaderValueIsNotTrue(string headerValue)
    {
        using var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
        response.Headers.TryAddWithoutValidation(HibpRateLimitMarker.HeaderName, headerValue);

        Assert.False(HibpRateLimitMarker.IsRateLimitedRequest(response));
    }

    [Fact]
    public void IsRateLimitedRequest_ReturnsFalse_WhenStatusIsNotTooManyRequests()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        response.Headers.TryAddWithoutValidation(HibpRateLimitMarker.HeaderName, "true");

        Assert.False(HibpRateLimitMarker.IsRateLimitedRequest(response));
    }
}
