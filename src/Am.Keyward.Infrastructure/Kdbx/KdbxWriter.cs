using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace Am.Keyward.Infrastructure.Kdbx;

/// <summary>
/// Writes a KDBX 4.0 database (decision T2352 A+): AES-256-CBC payload, AES-KDF key derivation (decision T2420),
/// GZip, HMAC-SHA-256 block stream, password-only key. KeePass 2.35+ and KeePassXC 2.7+ open it. Values are written
/// as plain XML inside the encrypted payload (no «protected» in-memory stream): the whole payload is encrypted and
/// authenticated, and nothing but the passphrase opens it.
/// </summary>
internal static class KdbxWriter
{
    /// <summary>Default AES-KDF rounds: roughly a second on a current server CPU.</summary>
    public const ulong DefaultAesKdfRounds = 2_000_000;

    public static byte[] Write(KdbxDocument document, string passphrase, ulong aesKdfRounds, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentException.ThrowIfNullOrEmpty(passphrase);
        ArgumentOutOfRangeException.ThrowIfZero(aesKdfRounds);

        var masterSeed = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(16);
        var kdfSeed = RandomNumberGenerator.GetBytes(32);

        var header = Header(masterSeed, iv, kdfSeed, aesKdfRounds);

        var composite = KdbxFormat.CompositeKey(passphrase);
        var transformed = KdbxFormat.AesKdf(composite, kdfSeed, aesKdfRounds);
        var cipherKey = KdbxFormat.CipherKey(masterSeed, transformed);
        var hmacBase = KdbxFormat.HmacBaseKey(masterSeed, transformed);
        byte[]? plain = null;
        byte[]? compressed = null;
        try
        {
            plain = Payload(document, now);
            compressed = Gzip(plain);
            byte[] encrypted;
            using (var aes = Aes.Create())
            {
                aes.Key = cipherKey;
                encrypted = aes.EncryptCbc(compressed, iv, PaddingMode.PKCS7);
            }

            using var file = new MemoryStream();
            file.Write(header);
            file.Write(SHA256.HashData(header));
            var headerKey = KdbxFormat.BlockKey(hmacBase, ulong.MaxValue);
            file.Write(HMACSHA256.HashData(headerKey, header));
            CryptographicOperations.ZeroMemory(headerKey);

            ulong index = 0;
            for (var offset = 0; offset < encrypted.Length; offset += KdbxFormat.BlockSize, index++)
            {
                var block = encrypted.AsSpan(offset, Math.Min(KdbxFormat.BlockSize, encrypted.Length - offset));
                WriteBlock(file, hmacBase, index, block);
            }

            WriteBlock(file, hmacBase, index, []);
            return file.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(composite);
            CryptographicOperations.ZeroMemory(transformed);
            CryptographicOperations.ZeroMemory(cipherKey);
            CryptographicOperations.ZeroMemory(hmacBase);
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
            if (compressed is not null) CryptographicOperations.ZeroMemory(compressed);
        }
    }

    private static byte[] Header(byte[] masterSeed, byte[] iv, byte[] kdfSeed, ulong rounds)
    {
        using var stream = new MemoryStream();
        using var w = new BinaryWriter(stream);
        w.Write(KdbxFormat.Signature1);
        w.Write(KdbxFormat.Signature2);
        w.Write(KdbxFormat.Version40);
        Field(w, KdbxFormat.FieldCipherId, KdbxFormat.CipherAes256);
        Field(w, KdbxFormat.FieldCompression, BitConverter.GetBytes(KdbxFormat.CompressionGzip));
        Field(w, KdbxFormat.FieldMasterSeed, masterSeed);
        Field(w, KdbxFormat.FieldEncryptionIv, iv);
        Field(w, KdbxFormat.FieldKdfParameters, KdfParameters(kdfSeed, rounds));
        Field(w, KdbxFormat.FieldEnd, "\r\n\r\n"u8);
        w.Flush();
        return stream.ToArray();
    }

    private static void Field(BinaryWriter w, byte id, ReadOnlySpan<byte> data)
    {
        w.Write(id);
        w.Write(data.Length);
        w.Write(data);
    }

    // The KDF parameters as a VariantDictionary: $UUID (AES-KDF), R (rounds, UInt64), S (seed, 32 bytes).
    private static byte[] KdfParameters(byte[] seed, ulong rounds)
    {
        using var stream = new MemoryStream();
        using var w = new BinaryWriter(stream);
        w.Write(KdbxFormat.VariantDictionaryVersion);
        Variant(w, KdbxFormat.VariantBytes, "$UUID", KdbxFormat.KdfAes);
        Variant(w, KdbxFormat.VariantUInt64, "R", BitConverter.GetBytes(rounds));
        Variant(w, KdbxFormat.VariantBytes, "S", seed);
        w.Write((byte)0);
        w.Flush();
        return stream.ToArray();
    }

    private static void Variant(BinaryWriter w, byte type, string name, ReadOnlySpan<byte> value)
    {
        var nameBytes = Encoding.UTF8.GetBytes(name);
        w.Write(type);
        w.Write(nameBytes.Length);
        w.Write(nameBytes);
        w.Write(value.Length);
        w.Write(value);
    }

    private static void WriteBlock(Stream file, byte[] hmacBase, ulong index, ReadOnlySpan<byte> data)
    {
        file.Write(KdbxFormat.BlockHmac(hmacBase, index, data));
        file.Write(BitConverter.GetBytes(data.Length));
        file.Write(data);
    }

    private static byte[] Gzip(byte[] data)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            gzip.Write(data);
        }

        return output.ToArray();
    }

    // Inner header (stream id + key, then end) followed by the XML document.
    private static byte[] Payload(KdbxDocument document, DateTimeOffset now)
    {
        using var stream = new MemoryStream();
        using (var w = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true))
        {
            Field(w, KdbxFormat.InnerFieldStreamId, BitConverter.GetBytes(KdbxFormat.InnerStreamChaCha20));
            var streamKey = RandomNumberGenerator.GetBytes(64);
            Field(w, KdbxFormat.InnerFieldStreamKey, streamKey);
            Field(w, KdbxFormat.InnerFieldEnd, []);
        }

        var settings = new XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = true, CloseOutput = false };
        using (var xml = XmlWriter.Create(stream, settings))
        {
            WriteXml(xml, document, now);
        }

        return stream.ToArray();
    }

    private static void WriteXml(XmlWriter x, KdbxDocument document, DateTimeOffset now)
    {
        var time = KdbxFormat.Time(now);
        x.WriteStartDocument(standalone: true);
        x.WriteStartElement("KeePassFile");

        x.WriteStartElement("Meta");
        x.WriteElementString("Generator", "AM KEYWARD");
        x.WriteElementString("DatabaseName", Clean(document.DatabaseName));
        x.WriteElementString("DatabaseNameChanged", time);
        x.WriteElementString("DatabaseDescription", Clean(document.Description));
        x.WriteElementString("DatabaseDescriptionChanged", time);
        x.WriteElementString("MaintenanceHistoryDays", "365");
        x.WriteStartElement("MemoryProtection");
        x.WriteElementString("ProtectTitle", "False");
        x.WriteElementString("ProtectUserName", "False");
        x.WriteElementString("ProtectPassword", "True");
        x.WriteElementString("ProtectURL", "False");
        x.WriteElementString("ProtectNotes", "False");
        x.WriteEndElement();
        x.WriteElementString("RecycleBinEnabled", "False");
        x.WriteElementString("HistoryMaxItems", "10");
        x.WriteElementString("HistoryMaxSize", "6291456");
        x.WriteEndElement(); // Meta

        x.WriteStartElement("Root");
        WriteGroup(x, document.Root, time);
        x.WriteElementString("DeletedObjects", string.Empty);
        x.WriteEndElement(); // Root

        x.WriteEndElement(); // KeePassFile
        x.WriteEndDocument();
    }

    private static void WriteGroup(XmlWriter x, KdbxGroup group, string time)
    {
        x.WriteStartElement("Group");
        x.WriteElementString("UUID", NewUuid());
        x.WriteElementString("Name", Clean(group.Name));
        x.WriteElementString("Notes", string.Empty);
        x.WriteElementString("IconID", "48");
        WriteTimes(x, time);
        x.WriteElementString("IsExpanded", "True");
        foreach (var entry in group.Entries)
        {
            WriteEntry(x, entry, time);
        }

        foreach (var child in group.Groups)
        {
            WriteGroup(x, child, time);
        }

        x.WriteEndElement();
    }

    private static void WriteEntry(XmlWriter x, KdbxEntry entry, string exportTime)
    {
        x.WriteStartElement("Entry");
        x.WriteElementString("UUID", NewUuid());
        x.WriteElementString("IconID", "0");
        x.WriteElementString("Tags", Clean(entry.Tags ?? string.Empty));
        WriteTimes(x, entry.Modified is { } modified ? KdbxFormat.Time(modified) : exportTime);
        String(x, "Title", entry.Title);
        String(x, "UserName", entry.UserName);
        String(x, "Password", entry.Password);
        String(x, "URL", entry.Url);
        String(x, "Notes", entry.Notes);
        if (!string.IsNullOrEmpty(entry.Otp))
        {
            String(x, "otp", entry.Otp);
        }

        x.WriteEndElement();
    }

    private static void String(XmlWriter x, string key, string value)
    {
        x.WriteStartElement("String");
        x.WriteElementString("Key", key);
        x.WriteElementString("Value", Clean(value));
        x.WriteEndElement();
    }

    private static void WriteTimes(XmlWriter x, string time)
    {
        x.WriteStartElement("Times");
        x.WriteElementString("CreationTime", time);
        x.WriteElementString("LastModificationTime", time);
        x.WriteElementString("LastAccessTime", time);
        x.WriteElementString("ExpiryTime", time);
        x.WriteElementString("Expires", "False");
        x.WriteElementString("UsageCount", "0");
        x.WriteElementString("LocationChanged", time);
        x.WriteEndElement();
    }

    private static string NewUuid() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));

    // XML 1.0 cannot carry every character a stored value may hold (control characters); those few are dropped
    // rather than failing the whole copy.
    internal static string Clean(string value)
    {
        if (string.IsNullOrEmpty(value) || value.All(XmlConvert.IsXmlChar))
        {
            return value ?? string.Empty;
        }

        var builder = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            if (XmlConvert.IsXmlChar(value[i]))
            {
                builder.Append(value[i]);
            }
            else if (i + 1 < value.Length && XmlConvert.IsXmlSurrogatePair(value[i + 1], value[i]))
            {
                builder.Append(value[i]).Append(value[i + 1]);
                i++;
            }
        }

        return builder.ToString();
    }
}
