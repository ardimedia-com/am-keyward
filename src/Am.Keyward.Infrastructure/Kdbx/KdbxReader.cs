using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Am.Keyward.Infrastructure.Kdbx;

/// <summary>
/// Reads a KDBX 4.0 database as Keyward writes it (AES-256, AES-KDF, password-only key, no protected values). It
/// exists to VERIFY every emergency copy right after writing it — the file is opened with the passphrase and its
/// entries counted before it counts as written — and for the restore probe. It is not a general KeePass reader.
/// </summary>
internal static class KdbxReader
{
    /// <summary>Thrown when the passphrase does not open the file, or the file is damaged.</summary>
    public sealed class KdbxAuthenticationException(string message) : CryptographicException(message);

    public static KdbxDocument Read(byte[] file, string passphrase)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentException.ThrowIfNullOrEmpty(passphrase);

        var position = 0;
        uint ReadUInt32()
        {
            var value = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(position, 4));
            position += 4;
            return value;
        }

        if (file.Length < 12 || ReadUInt32() != KdbxFormat.Signature1 || ReadUInt32() != KdbxFormat.Signature2)
        {
            throw new InvalidDataException("Not a KeePass database.");
        }

        var version = ReadUInt32();
        if (version >> 16 != 4)
        {
            throw new InvalidDataException($"Only KDBX 4 is supported (found major version {version >> 16}).");
        }

        byte[]? cipher = null, masterSeed = null, iv = null, kdf = null;
        var compression = KdbxFormat.CompressionNone;
        while (true)
        {
            var id = file[position++];
            var size = (int)ReadUInt32();
            var data = file.AsSpan(position, size).ToArray();
            position += size;
            if (id == KdbxFormat.FieldEnd)
            {
                break;
            }

            switch (id)
            {
                case KdbxFormat.FieldCipherId: cipher = data; break;
                case KdbxFormat.FieldCompression: compression = BinaryPrimitives.ReadInt32LittleEndian(data); break;
                case KdbxFormat.FieldMasterSeed: masterSeed = data; break;
                case KdbxFormat.FieldEncryptionIv: iv = data; break;
                case KdbxFormat.FieldKdfParameters: kdf = data; break;
            }
        }

        var header = file.AsSpan(0, position).ToArray();
        if (cipher is null || !cipher.AsSpan().SequenceEqual(KdbxFormat.CipherAes256) || masterSeed is null || iv is null || kdf is null)
        {
            throw new InvalidDataException("Unsupported cipher or incomplete header.");
        }

        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(header), file.AsSpan(position, 32)))
        {
            throw new InvalidDataException("The header is damaged.");
        }

        position += 32;
        var headerMac = file.AsSpan(position, 32).ToArray();
        position += 32;

        var (kdfUuid, rounds, seed) = KdfParameters(kdf);
        if (!kdfUuid.AsSpan().SequenceEqual(KdbxFormat.KdfAes))
        {
            throw new InvalidDataException("Only AES-KDF is supported.");
        }

        var composite = KdbxFormat.CompositeKey(passphrase);
        var transformed = KdbxFormat.AesKdf(composite, seed, rounds);
        var cipherKey = KdbxFormat.CipherKey(masterSeed, transformed);
        var hmacBase = KdbxFormat.HmacBaseKey(masterSeed, transformed);
        try
        {
            var headerKey = KdbxFormat.BlockKey(hmacBase, ulong.MaxValue);
            var expected = HMACSHA256.HashData(headerKey, header);
            CryptographicOperations.ZeroMemory(headerKey);
            if (!CryptographicOperations.FixedTimeEquals(expected, headerMac))
            {
                throw new KdbxAuthenticationException("The passphrase does not open this file, or the file is damaged.");
            }

            using var encrypted = new MemoryStream();
            for (ulong index = 0; ; index++)
            {
                var mac = file.AsSpan(position, 32).ToArray();
                position += 32;
                var size = (int)ReadUInt32();
                var block = file.AsSpan(position, size);
                position += size;
                if (!CryptographicOperations.FixedTimeEquals(KdbxFormat.BlockHmac(hmacBase, index, block), mac))
                {
                    throw new KdbxAuthenticationException($"Block {index} is damaged.");
                }

                if (size == 0)
                {
                    break;
                }

                encrypted.Write(block);
            }

            byte[] decrypted;
            using (var aes = Aes.Create())
            {
                aes.Key = cipherKey;
                decrypted = aes.DecryptCbc(encrypted.ToArray(), iv, PaddingMode.PKCS7);
            }

            var payload = compression == KdbxFormat.CompressionGzip ? Gunzip(decrypted) : decrypted;
            return Parse(payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(composite);
            CryptographicOperations.ZeroMemory(transformed);
            CryptographicOperations.ZeroMemory(cipherKey);
            CryptographicOperations.ZeroMemory(hmacBase);
        }
    }

    private static (byte[] Uuid, ulong Rounds, byte[] Seed) KdfParameters(byte[] dictionary)
    {
        var position = 2; // version
        byte[] uuid = [], seed = [];
        ulong rounds = 0;
        while (true)
        {
            var type = dictionary[position++];
            if (type == 0)
            {
                break;
            }

            var nameLength = BinaryPrimitives.ReadInt32LittleEndian(dictionary.AsSpan(position));
            position += 4;
            var name = Encoding.UTF8.GetString(dictionary, position, nameLength);
            position += nameLength;
            var valueLength = BinaryPrimitives.ReadInt32LittleEndian(dictionary.AsSpan(position));
            position += 4;
            var value = dictionary.AsSpan(position, valueLength).ToArray();
            position += valueLength;
            switch (name)
            {
                case "$UUID": uuid = value; break;
                case "R": rounds = BinaryPrimitives.ReadUInt64LittleEndian(value); break;
                case "S": seed = value; break;
            }
        }

        return (uuid, rounds, seed);
    }

    private static byte[] Gunzip(byte[] data)
    {
        using var input = new MemoryStream(data);
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        gzip.CopyTo(output);
        return output.ToArray();
    }

    private static KdbxDocument Parse(byte[] payload)
    {
        var position = 0;
        while (true)
        {
            var id = payload[position++];
            var size = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(position));
            position += 4 + size;
            if (id == KdbxFormat.InnerFieldEnd)
            {
                break;
            }
        }

        using var xml = new MemoryStream(payload, position, payload.Length - position);
        var document = XDocument.Load(xml);
        var file = document.Root ?? throw new InvalidDataException("Empty database.");
        var meta = file.Element("Meta");
        var root = file.Element("Root")?.Element("Group") ?? throw new InvalidDataException("The database has no root group.");
        return new KdbxDocument(
            meta?.Element("DatabaseName")?.Value ?? string.Empty,
            meta?.Element("DatabaseDescription")?.Value ?? string.Empty,
            ParseGroup(root));
    }

    private static KdbxGroup ParseGroup(XElement element)
    {
        var group = new KdbxGroup(element.Element("Name")?.Value ?? string.Empty);
        foreach (var entry in element.Elements("Entry"))
        {
            var strings = entry.Elements("String").ToDictionary(
                s => s.Element("Key")?.Value ?? string.Empty,
                s => s.Element("Value") is { } value
                    ? (string?)value.Attribute("Protected") == "True"
                        ? throw new NotSupportedException("Protected values are not supported by this reader.")
                        : value.Value
                    : string.Empty);
            var modified = entry.Element("Times")?.Element("LastModificationTime")?.Value;
            group.Entries.Add(new KdbxEntry(
                strings.GetValueOrDefault("Title", string.Empty),
                strings.GetValueOrDefault("UserName", string.Empty),
                strings.GetValueOrDefault("Password", string.Empty),
                strings.GetValueOrDefault("URL", string.Empty),
                strings.GetValueOrDefault("Notes", string.Empty),
                strings.GetValueOrDefault("otp"),
                entry.Element("Tags")?.Value is { Length: > 0 } tags ? tags : null,
                modified is null ? null : KdbxFormat.ParseTime(modified)));
        }

        foreach (var child in element.Elements("Group"))
        {
            group.Groups.Add(ParseGroup(child));
        }

        return group;
    }
}
