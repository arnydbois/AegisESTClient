//===============================================================================================================
// Name        : CertsOnlyMessage.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads the certificates of an EST answer.
// Description : Message defined by RFC 5272 and RFC 5652: a signed envelope without signer or content, only certificates.
//               BER is accepted because some servers use it.
//===============================================================================================================

using System.Formats.Asn1;

namespace AegisESTClient.Est;

/// <summary>"Certs-only" CMS message (RFC 7030, sections 4.1.3 and 4.2.3).</summary>
public static class CertsOnlyMessage
{
    private const string SignedData = "1.2.840.113549.1.7.2";
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);

    /// <summary>Reads the certificates (DER). A message without any is refused.</summary>
    public static bool TryRead(ReadOnlyMemory<byte> message, out IReadOnlyList<byte[]> certificates)
    {
        certificates = [];
        try
        {
            var envelope = new AsnReader(message, AsnEncodingRules.BER).ReadSequence();
            if (envelope.ReadObjectIdentifier() != SignedData)
            {
                return false;
            }

            var signed = envelope.ReadSequence(Context0).ReadSequence();
            signed.ReadInteger();
            signed.ReadSetOf();
            signed.ReadSequence();
            if (!signed.HasData || !signed.PeekTag().HasSameClassAndValue(Context0))
            {
                return false;
            }

            var list = new List<byte[]>();
            var set = signed.ReadSetOf(Context0);
            while (set.HasData)
            {
                list.Add(set.ReadEncodedValue().ToArray());
            }

            certificates = list;
            return list.Count > 0;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}
