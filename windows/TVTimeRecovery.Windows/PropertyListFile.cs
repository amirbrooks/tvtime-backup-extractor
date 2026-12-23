using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Xml;

namespace TVTimeRecovery.Windows;

// Reads a few named values from the top level of one property list, in either format that Apple's
// backup tools write. Everything here is only a hint for the screen: the recovery engine makes its
// own checks. An odd or damaged file gives no values.
internal static class PropertyListFile
{
    private const long MaximumBytes = 64L * 1024 * 1024;
    private const int MaximumEntries = 100_000;
    private const int MaximumTextLength = 1024;

    // Values are bool, string, DateTimeOffset, or a list of strings.
    internal static IReadOnlyDictionary<string, object> Read(string path, params string[] names)
    {
        var wanted = names.ToHashSet(StringComparer.Ordinal);
        var values = new Dictionary<string, object>(StringComparer.Ordinal);
        try
        {
            var information = new FileInfo(path);
            if (!information.Exists || information.Length is <= 0 or > MaximumBytes ||
                (information.Attributes & FileAttributes.ReparsePoint) != 0)
                return values;
            var payload = File.ReadAllBytes(path);
            if (payload.AsSpan().StartsWith("bplist00"u8))
            {
                new BinaryPropertyList(payload).Read(wanted, values);
            }
            else
            {
                ReadXml(payload, wanted, values);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            XmlException or FormatException or ArgumentException or InvalidDataException or
            InvalidOperationException or OverflowException)
        {
            values.Clear();
        }
        return values;
    }

    private static void ReadXml(
        byte[] payload, HashSet<string> wanted, Dictionary<string, object> values)
    {
        // The document type names an address. It is ignored, and nothing is ever fetched.
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Ignore,
            XmlResolver = null,
            IgnoreComments = true,
            IgnoreWhitespace = true,
        };
        using var stream = new MemoryStream(payload, writable: false);
        using var reader = XmlReader.Create(stream, settings);
        if (!reader.ReadToFollowing("dict")) return;
        var depth = reader.Depth;
        reader.Read();
        while (!reader.EOF && reader.Depth > depth)
        {
            if (reader.NodeType != XmlNodeType.Element || reader.Name != "key")
                throw new InvalidDataException();
            var key = reader.ReadElementContentAsString();
            if (!wanted.Contains(key)) reader.Skip();
            else if (ReadXmlValue(reader) is { } value) values[key] = value;
        }
    }

    private static object? ReadXmlValue(XmlReader reader)
    {
        switch (reader.Name)
        {
            case "true":
                reader.Skip();
                return true;
            case "false":
                reader.Skip();
                return false;
            case "string":
                return reader.ReadElementContentAsString();
            case "date":
                return DateTimeOffset.TryParse(
                    reader.ReadElementContentAsString(),
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal,
                    out var parsedDate)
                    ? parsedDate
                    : null;
            case "array":
                return ReadXmlStrings(reader);
            default:
                reader.Skip();
                return null;
        }
    }

    private static List<string> ReadXmlStrings(XmlReader reader)
    {
        var strings = new List<string>();
        if (reader.IsEmptyElement)
        {
            reader.Read();
            return strings;
        }
        reader.Read();
        while (reader.NodeType == XmlNodeType.Element)
        {
            if (strings.Count >= MaximumEntries) throw new InvalidDataException();
            if (reader.Name == "string") strings.Add(reader.ReadElementContentAsString());
            else reader.Skip();
        }
        reader.ReadEndElement();
        return strings;
    }

    private sealed class BinaryPropertyList
    {
        private static readonly DateTimeOffset Epoch = new(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);
        private readonly byte[] _data;
        private readonly int _offsetSize;
        private readonly int _referenceSize;
        private readonly long _objectCount;
        private readonly long _topObject;
        private readonly long _offsetTable;

        internal BinaryPropertyList(byte[] data)
        {
            if (data.Length < 40) throw new InvalidDataException();
            _data = data;
            var trailer = data.AsSpan(data.Length - 32);
            _offsetSize = trailer[6];
            _referenceSize = trailer[7];
            _objectCount = BinaryPrimitives.ReadInt64BigEndian(trailer[8..]);
            _topObject = BinaryPrimitives.ReadInt64BigEndian(trailer[16..]);
            _offsetTable = BinaryPrimitives.ReadInt64BigEndian(trailer[24..]);
            if (_offsetSize is < 1 or > 8 || _referenceSize is < 1 or > 8 ||
                _objectCount is <= 0 or > int.MaxValue || _offsetTable < 8 ||
                _offsetTable > data.Length - 32)
                throw new InvalidDataException();
        }

        internal void Read(HashSet<string> wanted, Dictionary<string, object> values)
        {
            var (kind, count, start) = Header(_topObject);
            if (kind != 0xD) throw new InvalidDataException();
            for (var index = 0; index < count; index++)
            {
                if (Text(Reference(start + (long)index * _referenceSize)) is not { } key ||
                    !wanted.Contains(key))
                    continue;
                var value = Reference(start + ((long)count + index) * _referenceSize);
                if (Value(value) is { } found) values[key] = found;
            }
        }

        private object? Value(long reference)
        {
            var (kind, count, start) = Header(reference);
            switch (kind)
            {
                case 0x0 when count is 8 or 9:
                    return count == 9;
                case 0x3:
                    var seconds = BinaryPrimitives.ReadDoubleBigEndian(Bytes(start, 8));
                    if (!double.IsFinite(seconds)) return null;
                    try
                    {
                        return Epoch.AddSeconds(seconds);
                    }
                    catch (ArgumentOutOfRangeException)
                    {
                        return null;
                    }
                case 0x5 or 0x6:
                    return Text(reference);
                case 0xA:
                    var strings = new List<string>();
                    for (var index = 0; index < count; index++)
                    {
                        // Only strings are read here, so an array can never lead back to itself.
                        if (Text(Reference(start + (long)index * _referenceSize)) is { } text)
                            strings.Add(text);
                    }
                    return strings;
                default:
                    return null;
            }
        }

        // Nothing this app looks for is long. A small file can point at one huge text many times, so
        // long ones are left out.
        private string? Text(long reference)
        {
            var (kind, count, start) = Header(reference);
            if (count > MaximumTextLength) return null;
            return kind switch
            {
                0x5 => Encoding.ASCII.GetString(Bytes(start, count)),
                0x6 => Encoding.BigEndianUnicode.GetString(Bytes(start, count * 2)),
                _ => null,
            };
        }

        private (int Kind, int Count, long Start) Header(long reference)
        {
            if (reference < 0 || reference >= _objectCount) throw new InvalidDataException();
            var position = Number(_offsetTable + reference * _offsetSize, _offsetSize);
            var marker = Bytes(position, 1)[0];
            var kind = marker >> 4;
            var count = marker & 0xF;
            var start = position + 1;
            if (count == 0xF && (kind is 0x4 or 0x5 or 0x6 or 0xA or 0xD))
            {
                var lengthMarker = Bytes(start, 1)[0];
                if ((lengthMarker >> 4) != 0x1) throw new InvalidDataException();
                var size = 1 << (lengthMarker & 0xF);
                if (size > 8) throw new InvalidDataException();
                count = checked((int)Number(start + 1, size));
                if (count < 0) throw new InvalidDataException();
                start += 1 + size;
            }
            if ((kind is 0xA or 0xD) && count > MaximumEntries) throw new InvalidDataException();
            return (kind, count, start);
        }

        private long Reference(long position) => Number(position, _referenceSize);

        private long Number(long position, int size)
        {
            ulong value = 0;
            foreach (var part in Bytes(position, size)) value = (value << 8) | part;
            if (value > long.MaxValue) throw new InvalidDataException();
            return (long)value;
        }

        private ReadOnlySpan<byte> Bytes(long position, int count)
        {
            if (position < 0 || count < 0 || position > _data.Length - count)
                throw new InvalidDataException();
            return _data.AsSpan((int)position, count);
        }
    }
}
