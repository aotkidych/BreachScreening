using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Hibp.Tests.Integration;

public sealed class RealHttpTransportIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task ScreenAsync_SendsRequestToRealHttpServerAndMatchesSuffix()
    {
        await using var server = new RawHttpServer();
        server.Handler = (_, stream, _, ct) =>
            WriteResponseAsync(stream, BuildResponse("200 OK", Encoding.UTF8.GetBytes($"{Sha1Suffix}:3")), ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
        Assert.Equal([$"/range/{Sha1Prefix}"], server.RequestPaths);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    public async Task ScreenAsync_HandlesCompressedResponses(string contentEncoding)
    {
        await using var server = new RawHttpServer();
        byte[] compressed = Compress($"{Sha1Suffix}:3", contentEncoding);
        server.Handler = (_, stream, _, ct) => WriteResponseAsync(
            stream,
            BuildResponse("200 OK", compressed, contentEncoding: contentEncoding),
            ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsInvalidResponse_WhenDecompressedBodyExceedsMaximumSize()
    {
        await using var server = new RawHttpServer();
        byte[] compressed = Compress(
            new string('A', HibpRangeSuffixMatcher.MaxResponseChars + 1),
            "gzip");
        server.Handler = (_, stream, _, ct) => WriteResponseAsync(
            stream,
            BuildResponse("200 OK", compressed, contentEncoding: "gzip"),
            ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenCompressedBodyIsCorrupt()
    {
        await using var server = new RawHttpServer();
        byte[] corrupt = Encoding.ASCII.GetBytes("this is not gzip data");
        server.Handler = (_, stream, _, ct) => WriteResponseAsync(
            stream,
            BuildResponse("200 OK", corrupt, contentEncoding: "gzip"),
            ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage\r\n:5\r\n")]
    [InlineData("ABCDE:-1")]
    public async Task ScreenAsync_ReturnsInvalidResponse_ForMalformedRealResponses(string body)
    {
        await using var server = new RawHttpServer();
        server.Handler = (_, stream, _, ct) =>
            WriteResponseAsync(stream, BuildResponse("200 OK", Encoding.UTF8.GetBytes(body)), ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ParsesMixedLineEndingsAndOverlongLinesFromRealResponse()
    {
        string overlong = new('A', HibpRangeSuffixMatcher.MaxLineLength + 1);
        string body = $"garbage\r\n{overlong}\nFGHIJ:2\r{Sha1Suffix}:4";
        await using var server = new RawHttpServer();
        server.Handler = (_, stream, _, ct) =>
            WriteResponseAsync(stream, BuildResponse("200 OK", Encoding.UTF8.GetBytes(body)), ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(4, result.Occurrences);
    }

    [Fact]
    public async Task ScreenAsync_AcceptsResponseAtExactMaximumSize()
    {
        string line = $"{Sha1Suffix}:1\n";
        string body = line + new string('A', HibpRangeSuffixMatcher.MaxResponseChars - line.Length);
        Assert.Equal(HibpRangeSuffixMatcher.MaxResponseChars, body.Length);
        await using var server = new RawHttpServer();
        server.Handler = (_, stream, _, ct) =>
            WriteResponseAsync(stream, BuildResponse("200 OK", Encoding.UTF8.GetBytes(body)), ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
    }

    [Fact]
    public async Task ScreenAsync_RejectsResponseOneByteOverMaximum_WithContentLength()
    {
        string body = new('A', HibpRangeSuffixMatcher.MaxResponseChars + 1);
        await using var server = new RawHttpServer();
        server.Handler = (_, stream, _, ct) =>
            WriteResponseAsync(stream, BuildResponse("200 OK", Encoding.UTF8.GetBytes(body)), ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_RejectsResponseOneByteOverMaximum_WhenChunked()
    {
        string body = new('A', HibpRangeSuffixMatcher.MaxResponseChars + 1);
        byte[] response = BuildChunkedResponse(Encoding.UTF8.GetBytes(body));
        await using var server = new RawHttpServer();
        server.Handler = (_, stream, _, ct) => WriteResponseAsync(stream, response, ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsTimeout_WhenServerDelaysHeaders()
    {
        await using var server = new RawHttpServer();
        server.Handler = async (_, _, _, ct) =>
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
        await using ServiceProvider provider = CreateProvider(
            server.BaseAddress,
            options => options.Timeout = TimeSpan.FromMilliseconds(100));
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsTimeout_WhenServerStallsMidBody()
    {
        await using var server = new RawHttpServer();
        server.Handler = async (_, stream, _, ct) =>
        {
            byte[] headers = Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\nConnection: close\r\n\r\nABC");
            await stream.WriteAsync(headers, ct);
            await stream.FlushAsync(ct);
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
        };
        await using ServiceProvider provider = CreateProvider(
            server.BaseAddress,
            options => options.Timeout = TimeSpan.FromMilliseconds(100));
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenConnectionResetsMidBody()
    {
        await using var server = new RawHttpServer();
        server.Handler = async (client, stream, _, ct) =>
        {
            byte[] headers = Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\nConnection: close\r\n\r\nABC");
            await stream.WriteAsync(headers, ct);
            await stream.FlushAsync(ct);
            client.Client.LingerState = new LingerOption(true, 0);
            client.Close();
        };
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenServerClosesBeforeHeaders()
    {
        await using var server = new RawHttpServer();
        server.Handler = (client, _, _, _) =>
        {
            client.Close();
            return Task.CompletedTask;
        };
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenConnectionIsRefused()
    {
        int port;
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        try
        {
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        finally
        {
            probe.Stop();
        }

        var baseAddress = new Uri($"http://127.0.0.1:{port}/");
        await using ServiceProvider provider = CreateProvider(baseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenTlsCertificateIsUntrusted()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=localhost",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        byte[] pfx;
        using (X509Certificate2 ephemeral = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)))
        {
            pfx = ephemeral.Export(X509ContentType.Pfx);
        }

        using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(pfx, password: null);
        await using var server = new RawHttpServer(certificate);
        server.Handler = (_, stream, _, ct) => WriteResponseAsync(
            stream,
            BuildResponse("200 OK", Encoding.UTF8.GetBytes($"{Sha1Suffix}:3")),
            ct);
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Empty(server.RequestPaths);
    }

    [Fact]
    public async Task ScreenAsync_DoesNotFollowRedirectResponses()
    {
        await using var server = new RawHttpServer();
        server.Handler = (_, stream, request, ct) =>
        {
            if (request.StartsWith($"GET /range/{Sha1Prefix} ", StringComparison.Ordinal))
            {
                return WriteResponseAsync(
                    stream,
                    BuildResponse(
                        "302 Found",
                        [],
                        extraHeaders: "Location: /range/redirected\r\n"),
                    ct);
            }

            return WriteResponseAsync(
                stream,
                BuildResponse("200 OK", Encoding.UTF8.GetBytes($"{Sha1Suffix}:3")),
                ct);
        };
        await using ServiceProvider provider = CreateProvider(server.BaseAddress);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal([$"/range/{Sha1Prefix}"], server.RequestPaths);
    }

    private static ServiceProvider CreateProvider(
        Uri baseAddress,
        Action<HibpPasswordScreeningOptions>? configureOptions = null)
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = baseAddress;
            options.UserAgent = "BreachScreening.Tests/1.0";
            if (baseAddress.Scheme == Uri.UriSchemeHttp)
            {
                options.AllowInsecureHttp = true;
            }

            configureOptions?.Invoke(options);
        });

        return services.BuildServiceProvider();
    }

    private static byte[] Compress(string body, string contentEncoding)
    {
        using var output = new MemoryStream();
        using (Stream compressor = contentEncoding switch
        {
            "gzip" => new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true),
            "deflate" => new ZLibStream(output, CompressionLevel.Fastest, leaveOpen: true),
            _ => throw new ArgumentOutOfRangeException(nameof(contentEncoding))
        })
        {
            compressor.Write(Encoding.UTF8.GetBytes(body));
        }

        return output.ToArray();
    }

    private static byte[] BuildResponse(
        string statusLine,
        byte[] body,
        string? contentEncoding = null,
        string? extraHeaders = null)
    {
        var headers = new StringBuilder();
        headers.Append("HTTP/1.1 ").Append(statusLine).Append("\r\n");
        headers.Append("Content-Type: text/plain; charset=utf-8\r\n");
        if (contentEncoding is not null)
        {
            headers.Append("Content-Encoding: ").Append(contentEncoding).Append("\r\n");
        }

        if (extraHeaders is not null)
        {
            headers.Append(extraHeaders);
        }

        headers.Append("Content-Length: ").Append(body.Length).Append("\r\n");
        headers.Append("Connection: close\r\n\r\n");

        byte[] headerBytes = Encoding.ASCII.GetBytes(headers.ToString());
        byte[] response = new byte[headerBytes.Length + body.Length];
        headerBytes.CopyTo(response, 0);
        body.CopyTo(response, headerBytes.Length);
        return response;
    }

    private static byte[] BuildChunkedResponse(byte[] body)
    {
        using var output = new MemoryStream();
        output.Write(Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n" +
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"));

        const int chunkSize = 64 * 1024;
        int offset = 0;
        while (offset < body.Length)
        {
            int count = Math.Min(chunkSize, body.Length - offset);
            output.Write(Encoding.ASCII.GetBytes($"{count:X}\r\n"));
            output.Write(body, offset, count);
            output.Write("\r\n"u8);
            offset += count;
        }

        output.Write("0\r\n\r\n"u8);
        return output.ToArray();
    }

    private static async Task WriteResponseAsync(
        Stream stream,
        byte[] response,
        CancellationToken cancellationToken)
    {
        await stream.WriteAsync(response, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }
}
