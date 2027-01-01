//===============================================================================================================
// Name        : CertificateNames.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Compares the names of certificates and requests.
// Description : An authority may write the same name with another type of text, so the values are compared, not the bytes.
//===============================================================================================================

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisESTClient.Certificates;

/// <summary>Comparison of subjects and alternative names.</summary>
internal static class CertificateNames
{
    /// <summary>Object identifier of the alternative names.</summary>
    public const string AlternativeNamesOid = "2.5.29.17";

    private static readonly Asn1Tag DnsName = new(TagClass.ContextSpecific, 2);

    /// <summary>Tells whether two subjects have the same parts in the same order.</summary>
    public static bool AreEqual(X500DistinguishedName first, X500DistinguishedName second) =>
        first.RawData.AsSpan().SequenceEqual(second.RawData) || Parts(first).SequenceEqual(Parts(second));

    /// <summary>Tells whether two lists of extensions have the same alternative names, in any order.</summary>
    public static bool AreAlternativeNamesEqual(IEnumerable<X509Extension> first, IEnumerable<X509Extension> second) =>
        AlternativeNames(first).SequenceEqual(AlternativeNames(second));

    private static List<(string? Type, string Value)> Parts(X500DistinguishedName name) =>
        [.. name.EnumerateRelativeDistinguishedNames(reversed: false).Select(part => part.HasMultipleElements
            ? (null, Convert.ToHexString(part.RawData.Span))
            : (part.GetSingleElementType().Value, part.GetSingleElementValue() ?? Convert.ToHexString(part.RawData.Span)))];

    /// <summary>Returns each name in a form that can be compared. The case of a DNS name has no meaning.</summary>
    private static List<string> AlternativeNames(IEnumerable<X509Extension> extensions)
    {
        var names = new List<string>();
        foreach (var extension in extensions.Where(e => e.Oid?.Value == AlternativeNamesOid))
        {
            try
            {
                var sequence = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
                while (sequence.HasData)
                {
                    names.Add(sequence.PeekTag().HasSameClassAndValue(DnsName)
                        ? "dns:" + sequence.ReadCharacterString(UniversalTagNumber.IA5String, DnsName).ToUpperInvariant()
                        : Convert.ToHexString(sequence.ReadEncodedValue().Span));
                }
            }
            catch (AsnContentException e)
            {
                throw new CryptographicException("The alternative names cannot be read.", e);
            }
        }

        names.Sort(StringComparer.Ordinal);
        return names;
    }
}
