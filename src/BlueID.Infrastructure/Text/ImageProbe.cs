using System.Buffers.Binary;

namespace BlueID.Infrastructure.Text;

/// <summary>
/// Type and pixel size of an uploaded image, read from its header only (PNG IHDR, JPEG SOFn). Nothing is decoded or
/// re-encoded: anything that is not a well-formed PNG or baseline/progressive JPEG header is refused.
/// </summary>
public static class ImageProbe
{
    private static readonly byte[] PngSignature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    public static (string ContentType, int Width, int Height)? Probe(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 24 && data[..8].SequenceEqual(PngSignature) && data.Slice(12, 4).SequenceEqual("IHDR"u8))
        {
            return ("image/png", (int)BinaryPrimitives.ReadUInt32BigEndian(data.Slice(16, 4)), (int)BinaryPrimitives.ReadUInt32BigEndian(data.Slice(20, 4)));
        }

        if (data.Length >= 4 && data[0] == 0xFF && data[1] == 0xD8)
        {
            var pos = 2;
            while (pos + 4 <= data.Length)
            {
                if (data[pos] != 0xFF)
                {
                    return null;
                }

                var marker = data[pos + 1];
                if (marker is 0xD8 or 0x01 || marker is >= 0xD0 and <= 0xD7)
                {
                    pos += 2;
                    continue;
                }

                var length = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 2, 2));
                if (length < 2 || pos + 2 + length > data.Length)
                {
                    return null;
                }

                // SOF0..SOF15 except DHT (C4), JPG (C8), DAC (CC).
                if (marker is >= 0xC0 and <= 0xCF and not (0xC4 or 0xC8 or 0xCC) && length >= 7)
                {
                    var h = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 5, 2));
                    var w = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 7, 2));
                    return ("image/jpeg", w, h);
                }

                pos += 2 + length;
            }
        }

        return null;
    }
}
