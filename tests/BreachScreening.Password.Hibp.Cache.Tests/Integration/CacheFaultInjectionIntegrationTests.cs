using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests.Integration;

public sealed class CacheFaultInjectionIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailableAndDoesNotCache_WhenResponseStreamFailsMidBody()
    {
        var stream = new FailingReadStream(
            Encoding.UTF8.GetBytes($"{Sha1Suffix}:1\r\n"),
            new IOException("response stream failed"));
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(stream)
            };
            response.Headers.ETag = new EntityTagHeaderValue("\"etag-v1\"");
            return response;
        });
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.True(stream.IsDisposed);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        Assert.Null(entry);
    }

    private static ServiceProvider CreateProvider(HttpMessageHandler handler)
    {
        var services = new ServiceCollection();
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services.AddHibpRangeCache();

        return services.BuildServiceProvider();
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, HttpResponseMessage> _respond;

        public StubHttpMessageHandler(
            Func<HttpRequestMessage, CancellationToken, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(_respond(request, cancellationToken));
    }

    private sealed class FailingReadStream(byte[] prefix, IOException failure) : Stream
    {
        private int _position;

        public bool IsDisposed { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_position < prefix.Length)
            {
                int copied = Math.Min(count, prefix.Length - _position);
                prefix.AsSpan(_position, copied).CopyTo(buffer.AsSpan(offset, copied));
                _position += copied;
                return copied;
            }

            throw failure;
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_position < prefix.Length)
            {
                int copied = Math.Min(buffer.Length, prefix.Length - _position);
                prefix.AsSpan(_position, copied).CopyTo(buffer.Span[..copied]);
                _position += copied;
                return copied;
            }

            await Task.Yield();
            throw failure;
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            IsDisposed = true;
            base.Dispose(disposing);
        }
    }
}
