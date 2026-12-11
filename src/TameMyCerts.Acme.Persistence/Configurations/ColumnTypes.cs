using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Persistence.Configurations;

/// <summary>
/// How a value is stored, decided per column rather than left to the provider's default. Text that
/// can only ever be ASCII is stored as such (<c>varchar</c>), one byte a character; text that may
/// carry any character stays Unicode (<c>nvarchar</c>), and its configuration says why. A hash is
/// stored as its bytes, whatever text the domain writes it as: half the size of hex and less than
/// base64url, and compared as the bytes it is.
/// </summary>
/// <remarks>
/// The domain keeps every value as the string it always was. The converters here write a hash as
/// bytes and read it back in the domain's own casing and encoding, so nothing above the persistence
/// layer, no log, Audit Event or ACME response, sees a difference. A lookup by a hash converts the
/// value it is given the same way, and so still seeks the column's index.
/// </remarks>
internal static class ColumnTypes
{
    /// <summary>
    /// The collation every ASCII column compares under on SQL Server: ordinal, so that an identifier,
    /// a nonce or a token in a letter case other than the one the ACME Server issued is a different
    /// value there as it is on SQLite, which compares that way by default. A SQL Server name, which
    /// is why it is applied on that provider only (<see cref="CompareAsciiOrdinally"/>).
    /// </summary>
    public const string OrdinalCollation = "Latin1_General_100_BIN2";

    /// <summary>The length of every hash in the schema: a SHA-256.</summary>
    public const int HashOctets = SHA256.HashSizeInBytes;

    /// <summary>A hash the domain writes as uppercase hex, as the platform prints a thumbprint.</summary>
    private static readonly ValueConverter<string, byte[]> s_uppercaseHex = new(
        text => Convert.FromHexString(text),
        bytes => Convert.ToHexString(bytes));

    /// <summary>A hash the domain writes as lowercase hex.</summary>
    private static readonly ValueConverter<string, byte[]> s_lowercaseHex = new(
        text => Convert.FromHexString(text),
        bytes => Convert.ToHexStringLower(bytes));

    /// <summary>A hash the domain writes as base64url without padding, as RFC 7638 writes a JWK thumbprint.</summary>
    private static readonly ValueConverter<string, byte[]> s_base64Url = new(
        text => FromBase64Url(text),
        bytes => ToBase64Url(bytes));

    /// <summary>Text that is only ever ASCII, of any length (<c>varchar(max)</c>).</summary>
    public static PropertyBuilder<TProperty> IsAscii<TProperty>(this PropertyBuilder<TProperty> property) =>
        property.IsUnicode(false);

    /// <summary>Text that is only ever ASCII, of at most this many characters.</summary>
    public static PropertyBuilder<TProperty> IsAscii<TProperty>(this PropertyBuilder<TProperty> property, int maxLength) =>
        property.IsUnicode(false).HasMaxLength(maxLength);

    /// <summary>
    /// An <see cref="OpaqueIdentifier"/>, or a reference to one: ASCII of its fixed length
    /// (<c>varchar(32)</c>).
    /// </summary>
    public static PropertyBuilder<TProperty> IsOpaqueIdentifier<TProperty>(this PropertyBuilder<TProperty> property) =>
        property.IsAscii(OpaqueIdentifier.Length);

    /// <summary>A SHA-256 the domain writes as uppercase hex, stored as its 32 bytes (<c>binary(32)</c>).</summary>
    public static PropertyBuilder<TProperty> IsUppercaseHexHash<TProperty>(this PropertyBuilder<TProperty> property) =>
        property.HasConversion(s_uppercaseHex).HasMaxLength(HashOctets).IsFixedLength();

    /// <summary>A SHA-256 the domain writes as lowercase hex, stored as its 32 bytes (<c>binary(32)</c>).</summary>
    public static PropertyBuilder<TProperty> IsLowercaseHexHash<TProperty>(this PropertyBuilder<TProperty> property) =>
        property.HasConversion(s_lowercaseHex).HasMaxLength(HashOctets).IsFixedLength();

    /// <summary>A SHA-256 the domain writes as base64url, stored as its 32 bytes (<c>binary(32)</c>).</summary>
    public static PropertyBuilder<TProperty> IsBase64UrlHash<TProperty>(this PropertyBuilder<TProperty> property) =>
        property.HasConversion(s_base64Url).HasMaxLength(HashOctets).IsFixedLength();

    /// <summary>
    /// Bytes the domain writes as uppercase hex, of at most this many octets (<c>varbinary</c>):
    /// a key identifier, which is a hash of a length the Certification Authority chose.
    /// </summary>
    public static PropertyBuilder<TProperty> IsUppercaseHexBytes<TProperty>(this PropertyBuilder<TProperty> property, int maxOctets) =>
        property.HasConversion(s_uppercaseHex).HasMaxLength(maxOctets);

    /// <summary>
    /// Gives every column configured as ASCII the <see cref="OrdinalCollation"/>. Called for SQL
    /// Server only: SQLite has no collation of that name and already compares ordinally.
    /// </summary>
    public static void CompareAsciiOrdinally(IMutableModel model)
    {
        foreach (IMutableProperty property in model.GetEntityTypes().SelectMany(entityType => entityType.GetProperties()))
        {
            if (property.IsUnicode() is false)
            {
                property.SetCollation(OrdinalCollation);
            }
        }
    }

    private static byte[] FromBase64Url(string text) => Base64Url.DecodeFromChars(text);

    private static string ToBase64Url(byte[] bytes) => Base64Url.EncodeToString(bytes);
}
