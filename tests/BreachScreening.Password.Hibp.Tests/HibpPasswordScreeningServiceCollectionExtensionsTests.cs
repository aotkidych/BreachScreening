using System.Diagnostics.Metrics;
using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Tests;

public sealed class HibpPasswordScreeningServiceCollectionExtensionsTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public void AddHibpPasswordScreening_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            services!.AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "MyApp/1.0";
            }));

        Assert.Equal("services", exception.ParamName);
    }

    [Fact]
    public void AddHibpPasswordScreening_ThrowsArgumentNullException_WhenConfigureOptionsIsNull()
    {
        var services = new ServiceCollection();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            services.AddHibpPasswordScreening(null!));

        Assert.Equal("configureOptions", exception.ParamName);
        Assert.Empty(services);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_RegistersWorkingService_UsingReadmeConfiguration()
    {
        var handler = new StubHttpMessageHandler(
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{Sha1Suffix}:1", Encoding.UTF8)
            });
        var services = new ServiceCollection();

        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        }).ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal(
            $"https://api.pwnedpasswords.com/range/{Sha1Prefix}",
            handler.RequestUri!.AbsoluteUri);
        Assert.Equal("MyApp/1.0", handler.UserAgent);
    }

    [Fact]
    public void AddHibpPasswordScreening_ConfiguresOptions()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();

        var configured = provider.GetRequiredService<IOptions<HibpPasswordScreeningOptions>>().Value;

        Assert.Equal(new Uri("https://api.pwnedpasswords.com/"), configured.BaseAddress);
        Assert.Equal("MyApp/1.0", configured.UserAgent);
        Assert.Equal(HibpHashAlgorithm.Sha1, configured.HashAlgorithm);
        Assert.Equal(5, configured.PrefixLength);
        Assert.True(configured.AddPadding);
        Assert.Equal(TimeSpan.FromSeconds(5), configured.Timeout);
        Assert.NotNull(configured.RateLimiting);
        Assert.True(configured.RateLimiting.Enabled);
        Assert.Null(provider.GetService<HibpPasswordScreeningOptions>());
    }

    [Fact]
    public async Task AddHibpPasswordScreening_DefersHibpConstructionUntilScreened()
    {
        var handler = new StubHttpMessageHandler(
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{Sha1Suffix}:1", Encoding.UTF8)
            });
        int configureCalls = 0;
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            configureCalls++;
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        }).ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        Assert.Equal(0, configureCalls);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.True(configureCalls > 0);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_SnapshotsOptionsForServiceInstances()
    {
        var handler = new StubHttpMessageHandler(
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{Sha1Suffix}:1", Encoding.UTF8)
            });
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "Original/1.0";
            options.AddPadding = true;
        }).ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var configured = provider.GetRequiredService<IOptions<HibpPasswordScreeningOptions>>().Value;

        configured.UserAgent = "Mutated/1.0";
        configured.AddPadding = false;

        await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal("Original/1.0", handler.UserAgent);
        Assert.Equal("true", handler.AddPadding);
    }

    [Fact]
    public void AddHibpPasswordScreening_ConfiguresNamedHttpClientWithInfiniteTimeout()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        HttpClient client = provider
            .GetRequiredService<IHttpClientFactory>()
            .CreateClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName);

        Assert.Equal(Timeout.InfiniteTimeSpan, client.Timeout);
    }

    [Fact]
    public void AddHibpPasswordScreening_ReturnsHttpClientBuilderForTypedClient()
    {
        var services = new ServiceCollection();

        IHttpClientBuilder builder = services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        Assert.NotNull(builder);
        Assert.NotNull(builder.Services);
        Assert.Equal(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName, builder.Name);
    }

    [Fact]
    public void AddHibpPasswordScreening_RegistersOptionsValidator()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Contains(
            provider.GetServices<IValidateOptions<HibpPasswordScreeningOptions>>(),
            validator => validator is HibpPasswordScreeningOptionsValidator);
    }

    [Fact]
    public void AddHibpPasswordScreening_ValidatesOptionsOnStart_WhenOptionsAreValid()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        startupValidator.Validate();
    }

    [Fact]
    public void AddHibpPasswordScreening_ValidatesOptionsOnStart_WhenOptionsAreInvalid()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = " ";
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains("UserAgent", exception.Message);
    }

    [Fact]
    public void AddHibpPasswordScreening_ValidatesOptionsOnStart_WhenBaseAddressIsInsecureHttp()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("http://api.pwnedpasswords.com/");
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains("AllowInsecureHttp", exception.Message);
    }

    [Fact]
    public void AddHibpPasswordScreening_UsesDefaultUserAgent_WhenNotConfigured()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        var configured = provider.GetRequiredService<IOptions<HibpPasswordScreeningOptions>>().Value;

        Assert.StartsWith("BreachScreening.Password.Hibp/", configured.UserAgent);

        var startupValidator = provider.GetRequiredService<IStartupValidator>();
        startupValidator.Validate();
    }

    [Fact]
    public void AddHibpPasswordScreening_ConfiguresGzipAndDeflateDecompressionByDefault()
    {
        var filter = new CapturePrimaryHandlerFilter();
        var services = new ServiceCollection();
        services.AddSingleton<IHttpMessageHandlerBuilderFilter>(filter);
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        _ = provider.GetRequiredService<IHttpClientFactory>()
            .CreateClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName);

        var handler = Assert.IsType<SocketsHttpHandler>(filter.PrimaryHandler);
        Assert.Equal(
            DecompressionMethods.GZip | DecompressionMethods.Deflate,
            handler.AutomaticDecompression);
    }

    [Fact]
    public void AddHibpPasswordScreening_DisablesAutomaticRedirectsAndCookiesByDefault()
    {
        var filter = new CapturePrimaryHandlerFilter();
        var services = new ServiceCollection();
        services.AddSingleton<IHttpMessageHandlerBuilderFilter>(filter);
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        _ = provider.GetRequiredService<IHttpClientFactory>()
            .CreateClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName);

        var handler = Assert.IsType<SocketsHttpHandler>(filter.PrimaryHandler);
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
    }

    [Fact]
    public void AddHibpPasswordScreening_RegistersMetricsAsSingleton()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();

        HibpPasswordScreeningMetrics first = provider.GetRequiredService<HibpPasswordScreeningMetrics>();
        HibpPasswordScreeningMetrics second = provider.GetRequiredService<HibpPasswordScreeningMetrics>();

        Assert.Same(first, second);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_TagsHttpClientRequestDurationWithHibpClientName()
    {
        var responses = new Queue<byte[]>(
        [
            BuildHttpResponse("200 OK", $"{Sha1Suffix}:3\r\n"),
        ]);
        using var meterFactory = new TestMeterFactory();
        using var capture = new HttpMetricsCapture(meterFactory.InstrumentMeter);

        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("http://api.pwnedpasswords.com/");
            options.AllowInsecureHttp = true;
            options.UserAgent = "BreachScreening.Tests/1.0";
        }).ConfigurePrimaryHttpMessageHandler(() => CreateSocketsHttpHandler(meterFactory, responses));

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);

        var measurement = Assert.Single(
            capture.DoubleMeasurements,
            m => m.Name == "http.client.request.duration");
        Assert.True(
            measurement.Tags.TryGetValue(HibpPasswordScreeningDiagnostics.HttpClientNameTag, out object? clientName));
        Assert.Equal(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName, clientName);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_TagsEveryHttpClientAttemptWhenRetried()
    {
        var responses = new Queue<byte[]>(
        [
            BuildHttpResponse("503 Service Unavailable", string.Empty),
            BuildHttpResponse("200 OK", $"{Sha1Suffix}:3\r\n"),
        ]);
        using var meterFactory = new TestMeterFactory();
        using var capture = new HttpMetricsCapture(meterFactory.InstrumentMeter);

        var services = new ServiceCollection();
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("http://api.pwnedpasswords.com/");
                options.AllowInsecureHttp = true;
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => CreateSocketsHttpHandler(meterFactory, responses))
            .AddHttpMessageHandler(static () => new RetryOnServiceUnavailableHandler());

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);

        List<(string Name, double Value, IReadOnlyDictionary<string, object?> Tags)> measurements =
            capture.DoubleMeasurements
                .Where(m => m.Name == "http.client.request.duration")
                .ToList();
        Assert.Equal(2, measurements.Count);
        Assert.All(measurements, measurement =>
        {
            Assert.True(
                measurement.Tags.TryGetValue(HibpPasswordScreeningDiagnostics.HttpClientNameTag, out object? clientName));
            Assert.Equal(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName, clientName);
        });
        Assert.Contains(
            measurements,
            m => m.Tags.TryGetValue("http.response.status_code", out object? statusCode)
                && statusCode is int value
                && value == (int)HttpStatusCode.ServiceUnavailable);
        Assert.Contains(
            measurements,
            m => m.Tags.TryGetValue("http.response.status_code", out object? statusCode)
                && statusCode is int value
                && value == (int)HttpStatusCode.OK);
    }

    private static SocketsHttpHandler CreateSocketsHttpHandler(
        TestMeterFactory meterFactory,
        Queue<byte[]> responses) => new()
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            MeterFactory = meterFactory,
            ConnectCallback = (_, _) => ValueTask.FromResult<Stream>(
                new FakeHttpResponseStream(responses.Dequeue()))
        };

    private static byte[] BuildHttpResponse(string statusLine, string body)
    {
        string response =
            $"HTTP/1.1 {statusLine}\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n" +
            $"Content-Length: {Encoding.UTF8.GetByteCount(body)}\r\n" +
            "Connection: close\r\n" +
            "\r\n" +
            body;
        return Encoding.UTF8.GetBytes(response);
    }

    private sealed class TestMeterFactory : IMeterFactory
    {
        public Meter InstrumentMeter { get; } = new($"BreachScreening.Tests.Http.{Guid.NewGuid():N}");

        public Meter Create(MeterOptions options) => InstrumentMeter;

        public void Dispose() => InstrumentMeter.Dispose();
    }

    private sealed class HttpMetricsCapture : IDisposable
    {
        private readonly MeterListener _listener = new();

        public List<(string Name, double Value, IReadOnlyDictionary<string, object?> Tags)> DoubleMeasurements { get; } = [];

        public HttpMetricsCapture(Meter meter)
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (ReferenceEquals(instrument.Meter, meter)
                    && instrument.Name == "http.client.request.duration")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) =>
                DoubleMeasurements.Add((instrument.Name, value, ToDictionary(tags))));
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();

        private static IReadOnlyDictionary<string, object?> ToDictionary(
            ReadOnlySpan<KeyValuePair<string, object?>> tags)
        {
            var dictionary = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, object?> tag in tags)
            {
                dictionary[tag.Key] = tag.Value;
            }

            return dictionary;
        }
    }

    private sealed class RetryOnServiceUnavailableHandler : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            HttpResponseMessage response = await base
                .SendAsync(request, cancellationToken)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.ServiceUnavailable)
            {
                return response;
            }

            response.Dispose();
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class FakeHttpResponseStream : Stream
    {
        private readonly byte[] _response;
        private int _position;

        public FakeHttpResponseStream(byte[] response) => _response = response;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override int Read(byte[] buffer, int offset, int count)
        {
            int remaining = _response.Length - _position;
            if (remaining <= 0)
            {
                return 0;
            }

            int length = Math.Min(remaining, count);
            Buffer.BlockCopy(_response, _position, buffer, offset, length);
            _position += length;
            return length;
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            int remaining = _response.Length - _position;
            if (remaining <= 0)
            {
                return ValueTask.FromResult(0);
            }

            int length = Math.Min(remaining, buffer.Length);
            _response.AsSpan(_position, length).CopyTo(buffer.Span);
            _position += length;
            return ValueTask.FromResult(length);
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer, offset, count));

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default) =>
            ValueTask.CompletedTask;

        public override Task WriteAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private sealed class CapturePrimaryHandlerFilter : IHttpMessageHandlerBuilderFilter
    {
        public HttpMessageHandler? PrimaryHandler { get; private set; }

        public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next) =>
            builder =>
            {
                next(builder);
                PrimaryHandler = builder.PrimaryHandler;
            };
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;

        public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount { get; private set; }

        public Uri? RequestUri { get; private set; }

        public string? UserAgent { get; private set; }

        public string? AddPadding { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            RequestUri = request.RequestUri;
            UserAgent = request.Headers.TryGetValues(HibpHeaderNames.UserAgent, out IEnumerable<string>? values)
                ? string.Join(",", values)
                : null;
            AddPadding = request.Headers.TryGetValues(HibpHeaderNames.AddPadding, out IEnumerable<string>? paddingValues)
                ? string.Join(",", paddingValues)
                : null;

            return Task.FromResult(_respond(request));
        }
    }
}
