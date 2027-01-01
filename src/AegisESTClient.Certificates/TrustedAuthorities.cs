//===============================================================================================================
// Name        : TrustedAuthorities.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Authorities that the administrator trusts.
// Description : - Used for the gateway and for the certificates received.
//               - The trust store of the machine is never used, and nothing is downloaded.
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;

namespace AegisESTClient.Certificates;

/// <summary>Roots given at the installation, and the rules to build a chain up to one of them.</summary>
public sealed class TrustedAuthorities : IDisposable
{
    private readonly X509Certificate2Collection _roots = [];
    private readonly X509Certificate2Collection _intermediates = [];

    /// <summary>Loads the authorities.</summary>
    /// <param name="certificates">Certificates (DER). Only a root is trusted; the others help to build the chain.</param>
    /// <exception cref="ArgumentException">There is no root.</exception>
    public TrustedAuthorities(IEnumerable<byte[]> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        foreach (var der in certificates)
        {
            var certificate = X509CertificateLoader.LoadCertificate(der);
            (IsRoot(certificate) ? _roots : _intermediates).Add(certificate);
        }

        if (_roots.Count == 0)
        {
            throw new ArgumentException("There is no root certificate among the trusted authorities.", nameof(certificates));
        }
    }

    /// <summary>Tells whether a certificate is a root.</summary>
    public static bool IsRoot(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);
    }

    /// <summary>Tells whether a root is trusted.</summary>
    public bool Contains(X509Certificate2 root)
    {
        ArgumentNullException.ThrowIfNull(root);
        return _roots.Any(r => r.RawDataMemory.Span.SequenceEqual(root.RawDataMemory.Span));
    }

    /// <summary>Creates the rules that lead to one of the trusted roots and to no other.</summary>
    /// <remarks>
    /// The revocation is not checked here. The gateway does it for the certificates of the services, and a client
    /// that could not reach a list would no longer be able to renew.
    /// </remarks>
    public X509ChainPolicy CreatePolicy()
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.AddRange(_roots);
        policy.ExtraStore.AddRange(_intermediates);
        return policy;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (var certificate in _roots.Concat(_intermediates))
        {
            certificate.Dispose();
        }
    }
}
