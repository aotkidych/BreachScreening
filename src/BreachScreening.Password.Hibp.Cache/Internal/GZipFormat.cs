namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// GZip format constants from RFC 1952.
/// </summary>
internal static class GZipFormat
{
    /// <summary>Gzip header ID1 magic byte: first byte of every gzip stream (RFC 1952).</summary>
    internal const byte HeaderMagicFirstByte = 0x1F;

    /// <summary>Gzip header ID2 magic byte: second byte of every gzip stream (RFC 1952).</summary>
    internal const byte HeaderMagicSecondByte = 0x8B;

    /// <summary>Length of the gzip trailer: 4-byte CRC32 followed by 4-byte ISIZE.</summary>
    internal const int TrailerLength = 8;

    /// <summary>Length of ISIZE, the uncompressed size modulo 2^32, in bytes.</summary>
    internal const int OriginalSizeFieldLength = 4;

    /// <summary>Offset of ISIZE from the end of the gzip stream.</summary>
    internal const int OriginalSizeOffsetFromEnd = TrailerLength - OriginalSizeFieldLength;
}
