using Microsoft.IO;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Owns a pooled stream until ownership is transferred with <see cref="Take"/> or released on dispose.
/// </summary>
internal sealed class RecyclableStreamLease(RecyclableMemoryStream? stream) : IDisposable
{
    private RecyclableMemoryStream? _stream = stream;

    public RecyclableMemoryStream? Take()
    {
        RecyclableMemoryStream? stream = _stream;
        _stream = null;
        return stream;
    }

    public void Dispose()
    {
        _stream?.Dispose();
        _stream = null;
    }
}
