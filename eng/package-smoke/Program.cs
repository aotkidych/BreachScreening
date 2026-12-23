using System.Net;
using System.Net.Sockets;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Storage;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.PackageSmoke;

internal static class Program
{
    private const string NtlmSuffix = "7EAEE8FB117AD06BDD830B7586C";

    public static async Task<int> Main()
    {
        await using var server = new LocalRangeServer();
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = server.BaseAddress;
            options.AllowInsecureHttp = true;
            options.UserAgent = "BreachScreening.PackageSmoke/1.0";
            options.HashAlgorithm = HibpHashAlgorithm.Ntlm;
        });
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(100);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        services.AddPasswordScreeningValidator<SmokeUser>();

        await using ServiceProvider provider = services.BuildServiceProvider();

        var screening = provider.GetRequiredService<IPasswordScreeningService>();
        var validator = provider.GetRequiredService<IPasswordValidator<SmokeUser>>();
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult first = await screening.ScreenAsync(
            new PasswordScreeningContext("password"));
        PasswordScreeningResult second = await screening.ScreenAsync(
            new PasswordScreeningContext("password"));

        if (!first.IsBreached || !second.IsBreached)
        {
            throw new InvalidOperationException(
                "Expected breached results for initial and fresh-cache-hit screenings.");
        }

        if (server.RequestCount != 1)
        {
            throw new InvalidOperationException(
                $"Expected 1 HTTP request after the fresh cache hit, got {server.RequestCount}.");
        }

        IdentityResult identityResult =
            await validator.ValidateAsync(null!, new SmokeUser(), "password");
        if (identityResult.Succeeded
            || identityResult.Errors.All(error => error.Code != "PasswordBreached"))
        {
            throw new InvalidOperationException(
                $"Expected Identity validator to reject the breached smoke password, " +
                $"got: {string.Join(", ", identityResult.Errors.Select(error => error.Code))}");
        }

        await Task.Delay(TimeSpan.FromMilliseconds(300));
        PasswordScreeningResult third = await screening.ScreenAsync(
            new PasswordScreeningContext("password"));
        if (!third.IsBreached)
        {
            throw new InvalidOperationException(
                "Expected a breached result from the conditional revalidation.");
        }

        if (!server.ReceivedIfNoneMatchOnRevalidationRequest)
        {
            throw new InvalidOperationException(
                "Expected the cache handler to send If-None-Match during revalidation.");
        }

        await Task.Delay(TimeSpan.FromMilliseconds(300));
        PasswordScreeningResult fourth = await screening.ScreenAsync(
            new PasswordScreeningContext("password"));
        if (!fourth.IsBreached)
        {
            throw new InvalidOperationException(
                "Expected a breached result from the stale cache fallback.");
        }

        if (cache.DefaultEntryOptions.Duration <= TimeSpan.Zero)
        {
            throw new InvalidOperationException(
                "HIBP range cache default duration was not configured.");
        }

        if (server.RequestCount != 2)
        {
            throw new InvalidOperationException(
                $"Expected 2 HTTP requests before the transport failure, got {server.RequestCount}.");
        }

        var selfContainedServices = new ServiceCollection();
        selfContainedServices.AddStoragePasswordScreening(new SmokePasswordDataSource());
        await using ServiceProvider selfContainedProvider =
            selfContainedServices.BuildServiceProvider();
        IPasswordScreeningService selfContainedScreening =
            selfContainedProvider.GetRequiredService<IPasswordScreeningService>();
        PasswordScreeningResult selfContainedResult = await selfContainedScreening.ScreenAsync(
            new PasswordScreeningContext("password"));
        if (selfContainedResult.Status != PasswordScreeningStatus.Breached
            || selfContainedResult.Occurrences != 1)
        {
            throw new InvalidOperationException(
                "Expected storage screening to find the smoke password.");
        }

        Console.WriteLine("Package smoke test passed.");
        return 0;
    }

    private sealed class SmokeUser;

    private sealed class SmokePasswordDataSource : IPasswordDataSource
    {
        private readonly byte[] _hash = PasswordHashUtility.ComputeSha256("password");

        public ValueTask<PasswordMatch?> FindMatchAsync(
            ReadOnlyMemory<byte> passwordHash,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<PasswordMatch?>(
                passwordHash.Span.SequenceEqual(_hash) ? new PasswordMatch() : null);
    }

    private sealed class LocalRangeServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;
        private int _requestCount;
        private volatile bool _receivedIfNoneMatchOnRevalidationRequest;

        public LocalRangeServer()
        {
            _listener.Start();
            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            BaseAddress = new Uri($"http://127.0.0.1:{port}/");
            _acceptLoop = AcceptLoopAsync(_cts.Token);
        }

        public Uri BaseAddress { get; }

        public int RequestCount => Volatile.Read(ref _requestCount);

        public bool ReceivedIfNoneMatchOnRevalidationRequest =>
            _receivedIfNoneMatchOnRevalidationRequest;

        private async Task AcceptLoopAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }

                await HandleAsync(client, cancellationToken);
            }
        }

        private async Task HandleAsync(TcpClient client, CancellationToken cancellationToken)
        {
            using (client)
            {
                try
                {
                    NetworkStream stream = client.GetStream();
                    string request = await ReadRequestHeadersAsync(stream, cancellationToken);
                    int index = Interlocked.Increment(ref _requestCount) - 1;

                    if (index == 1
                        && request.Contains(
                            "If-None-Match: \"smoke-etag\"",
                            StringComparison.OrdinalIgnoreCase))
                    {
                        _receivedIfNoneMatchOnRevalidationRequest = true;
                    }

                    byte[] response = index == 0
                        ? BuildOkResponse()
                        : Encoding.ASCII.GetBytes(
                            "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n" +
                            "Connection: close\r\n\r\n");
                    await stream.WriteAsync(response, cancellationToken);
                    await stream.FlushAsync(cancellationToken);

                    if (index == 1)
                    {
                        // Stop listening after revalidation so later calls exercise stale fallback
                        // on a transport failure (connection refused).
                        _listener.Stop();
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        private static byte[] BuildOkResponse()
        {
            string body = $"{NtlmSuffix}:1";
            string headers =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "ETag: \"smoke-etag\"\r\n" +
                $"Content-Length: {Encoding.UTF8.GetByteCount(body)}\r\n" +
                "Connection: close\r\n\r\n";
            return Encoding.ASCII.GetBytes(headers + body);
        }

        private static async Task<string> ReadRequestHeadersAsync(
            Stream stream,
            CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[4096];
            var builder = new StringBuilder();
            while (true)
            {
                int read = await stream.ReadAsync(buffer, cancellationToken);
                if (read == 0)
                {
                    break;
                }

                builder.Append(Encoding.ASCII.GetString(buffer, 0, read));
                if (builder.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    break;
                }
            }

            return builder.ToString();
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            _listener.Stop();
            try
            {
                await _acceptLoop;
            }
            catch
            {
            }

            _cts.Dispose();
        }
    }
}
