using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace BreachScreening.Password.Hibp.Tests.Integration;

internal sealed class RawHttpServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly X509Certificate2? _certificate;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly object _connectionsGate = new();
    private readonly List<Task> _connections = [];
    private readonly object _pathsGate = new();
    private readonly List<string> _requestPaths = [];

    public RawHttpServer(X509Certificate2? certificate = null)
    {
        _certificate = certificate;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = AcceptLoopAsync(_cts.Token);
    }

    public int Port { get; }

    public Uri BaseAddress => new(
        $"{(_certificate is null ? "http" : "https")}://127.0.0.1:{Port}/");

    public IReadOnlyList<string> RequestPaths
    {
        get
        {
            lock (_pathsGate)
            {
                return _requestPaths.ToArray();
            }
        }
    }

    public Func<TcpClient, Stream, string, CancellationToken, Task>? Handler { get; set; }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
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

            Task connectionTask = Task.Run(
                () => HandleConnectionAsync(client, cancellationToken),
                CancellationToken.None);
            lock (_connectionsGate)
            {
                _connections.Add(connectionTask);
            }
        }
    }

    private async Task HandleConnectionAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        {
            try
            {
                Stream stream = client.GetStream();
                if (_certificate is not null)
                {
                    var sslStream = new SslStream(stream, leaveInnerStreamOpen: false);
                    await sslStream
                        .AuthenticateAsServerAsync(
                            _certificate,
                            clientCertificateRequired: false,
                            enabledSslProtocols: SslProtocols.None,
                            checkCertificateRevocation: false)
                        .ConfigureAwait(false);
                    stream = sslStream;
                }

                await using (stream)
                {
                    string requestText = await ReadRequestHeadersAsync(stream, cancellationToken)
                        .ConfigureAwait(false);
                    string? path = TryGetPath(requestText);
                    if (path is not null)
                    {
                        lock (_pathsGate)
                        {
                            _requestPaths.Add(path);
                        }
                    }

                    if (Handler is not null)
                    {
                        await Handler(client, stream, requestText, cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (AuthenticationException)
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

    private static async Task<string> ReadRequestHeadersAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[4096];
        var builder = new StringBuilder();
        while (true)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken)
                .ConfigureAwait(false);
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

    private static string? TryGetPath(string request)
    {
        int lineEnd = request.IndexOf("\r\n", StringComparison.Ordinal);
        string firstLine = lineEnd >= 0 ? request[..lineEnd] : request;
        string[] parts = firstLine.Split(' ');
        return parts.Length >= 2 ? parts[1] : null;
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _listener.Stop();
        try
        {
            await _acceptLoop.ConfigureAwait(false);
        }
        catch
        {
        }

        Task[] connections;
        lock (_connectionsGate)
        {
            connections = _connections.ToArray();
        }

        try
        {
            await Task.WhenAll(connections)
                .WaitAsync(TimeSpan.FromSeconds(5))
                .ConfigureAwait(false);
        }
        catch
        {
        }

        _cts.Dispose();
    }
}
