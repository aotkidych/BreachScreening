using System.Text;

namespace BreachScreening.Password.Hibp.Cache.Tests;

/// <summary>
/// Streams a short prefix and then throws, simulating a transport failure mid-response.
/// </summary>
internal sealed class FailingReadStream(Exception exception) : Stream
{
    private static readonly byte[] Prefix = Encoding.UTF8.GetBytes("Alpha:0\r\n");
    private int _offset;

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

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(ReadCore(buffer.Span));
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(ReadCore(buffer.AsSpan(offset, count)));
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException();

    private int ReadCore(Span<byte> buffer)
    {
        if (_offset < Prefix.Length)
        {
            int count = Math.Min(buffer.Length, Prefix.Length - _offset);
            Prefix.AsSpan(_offset, count).CopyTo(buffer);
            _offset += count;
            return count;
        }

        throw exception;
    }
}
