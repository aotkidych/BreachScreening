using System.Text;

namespace BreachScreening.Password.Hibp.Cache.Tests;

/// <summary>
/// Streams a short prefix and then throws, simulating a transport failure mid-response.
/// </summary>
internal sealed class FailingReadStream(Exception exception, byte[]? prefix = null) : Stream
{
    private static readonly byte[] DefaultPrefix = Encoding.UTF8.GetBytes("Alpha:0\r\n");
    private readonly byte[] _prefix = prefix ?? DefaultPrefix;
    private int _offset;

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

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadCore(buffer.AsSpan(offset, count));

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_offset < _prefix.Length)
        {
            int count = Math.Min(buffer.Length, _prefix.Length - _offset);
            _prefix.AsSpan(_offset, count).CopyTo(buffer.Span);
            _offset += count;
            return count;
        }

        await Task.Yield();
        throw exception;
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        IsDisposed = true;
        base.Dispose(disposing);
    }

    private int ReadCore(Span<byte> buffer)
    {
        if (_offset < _prefix.Length)
        {
            int count = Math.Min(buffer.Length, _prefix.Length - _offset);
            _prefix.AsSpan(_offset, count).CopyTo(buffer);
            _offset += count;
            return count;
        }

        throw exception;
    }
}
