using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Am.Keyward.Infrastructure.Kdbx;

/// <summary>
/// The parts of the KDBX 4.0 format (KeePass 2.35+, KeePassXC 2.7+) that writer and reader share: signatures,
/// header field ids, the AES-256 cipher and AES-KDF identifiers, the key schedule and the HMAC block keys.
/// Only what Keyward writes is supported: AES-256-CBC, AES-KDF, GZip or no compression, a password-only key.
/// </summary>
internal static class KdbxFormat
{
    public const uint Signature1 = 0x9AA2D903;
    public const uint Signature2 = 0xB54BFB67;

    /// <summary>KDBX 4.0: minor version 0 in the low, major version 4 in the high 16 bits.</summary>
    public const uint Version40 = 0x00040000;

    public const byte FieldEnd = 0;
    public const byte FieldCipherId = 2;
    public const byte FieldCompression = 3;
    public const byte FieldMasterSeed = 4;
    public const byte FieldEncryptionIv = 7;
    public const byte FieldKdfParameters = 11;

    public const byte InnerFieldEnd = 0;
    public const byte InnerFieldStreamId = 1;
    public const byte InnerFieldStreamKey = 2;

    /// <summary>ChaCha20 — the inner random stream of KDBX 4 (unused: Keyward stores no value as «protected»).</summary>
    public const int InnerStreamChaCha20 = 3;

    public const int CompressionNone = 0;
    public const int CompressionGzip = 1;

    /// <summary>AES-256 cipher UUID 31c1f2e6-bf71-4350-be58-05216afc5aff, byte order as in the file.</summary>
    public static ReadOnlySpan<byte> CipherAes256 =>
        [0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF];

    /// <summary>AES-KDF UUID c9d9f39a-628a-4460-bf74-0d08c18a4fea, byte order as in the file.</summary>
    public static ReadOnlySpan<byte> KdfAes =>
        [0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA];

    public const ushort VariantDictionaryVersion = 0x0100;
    public const byte VariantUInt64 = 0x05;
    public const byte VariantBytes = 0x42;

    /// <summary>Block size of the HMAC-protected payload stream (KeePass uses 1 MiB).</summary>
    public const int BlockSize = 1024 * 1024;

    /// <summary>The composite key of a password-only database: SHA-256(SHA-256(UTF-8 password)).</summary>
    public static byte[] CompositeKey(string passphrase)
    {
        var utf8 = System.Text.Encoding.UTF8.GetBytes(passphrase);
        try
        {
            var inner = SHA256.HashData(utf8);
            var composite = SHA256.HashData(inner);
            CryptographicOperations.ZeroMemory(inner);
            return composite;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    /// <summary>AES-KDF: <paramref name="rounds"/> AES-256-ECB encryptions of the 32-byte key under
    /// <paramref name="seed"/>, then SHA-256.</summary>
    public static byte[] AesKdf(byte[] compositeKey, byte[] seed, ulong rounds)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor(seed, null);
        var current = (byte[])compositeKey.Clone();
        var next = new byte[32];
        try
        {
            for (ulong round = 0; round < rounds; round++)
            {
                encryptor.TransformBlock(current, 0, 32, next, 0);
                (current, next) = (next, current);
            }

            return SHA256.HashData(current);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(current);
            CryptographicOperations.ZeroMemory(next);
        }
    }

    /// <summary>The payload key: SHA-256(master seed ‖ transformed key).</summary>
    public static byte[] CipherKey(byte[] masterSeed, byte[] transformedKey)
    {
        var buffer = new byte[64];
        try
        {
            masterSeed.CopyTo(buffer, 0);
            transformedKey.CopyTo(buffer, 32);
            return SHA256.HashData(buffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>The HMAC base key: SHA-512(master seed ‖ transformed key ‖ 0x01).</summary>
    public static byte[] HmacBaseKey(byte[] masterSeed, byte[] transformedKey)
    {
        var buffer = new byte[65];
        try
        {
            masterSeed.CopyTo(buffer, 0);
            transformedKey.CopyTo(buffer, 32);
            buffer[64] = 1;
            return SHA512.HashData(buffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>The HMAC key of block <paramref name="index"/>: SHA-512(index LE ‖ HMAC base key); the header uses
    /// index <see cref="ulong.MaxValue"/>.</summary>
    public static byte[] BlockKey(byte[] hmacBaseKey, ulong index)
    {
        var buffer = new byte[8 + 64];
        try
        {
            BinaryPrimitives.WriteUInt64LittleEndian(buffer, index);
            hmacBaseKey.CopyTo(buffer, 8);
            return SHA512.HashData(buffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>The HMAC of one payload block: over index LE ‖ size LE ‖ data.</summary>
    public static byte[] BlockHmac(byte[] hmacBaseKey, ulong index, ReadOnlySpan<byte> data)
    {
        var key = BlockKey(hmacBaseKey, index);
        var message = new byte[12 + data.Length];
        try
        {
            BinaryPrimitives.WriteUInt64LittleEndian(message, index);
            BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(8), data.Length);
            data.CopyTo(message.AsSpan(12));
            return HMACSHA256.HashData(key, message);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(message);
        }
    }

    /// <summary>A KDBX 4 time: seconds since 0001-01-01 00:00 UTC as a little-endian Int64, Base64-encoded.</summary>
    public static string Time(DateTimeOffset value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value.UtcTicks / TimeSpan.TicksPerSecond);
        return Convert.ToBase64String(bytes);
    }

    /// <summary>Reads a KDBX 4 time (see <see cref="Time"/>).</summary>
    public static DateTimeOffset ParseTime(string base64)
    {
        var seconds = BinaryPrimitives.ReadInt64LittleEndian(Convert.FromBase64String(base64));
        return new DateTimeOffset(seconds * TimeSpan.TicksPerSecond, TimeSpan.Zero);
    }
}
