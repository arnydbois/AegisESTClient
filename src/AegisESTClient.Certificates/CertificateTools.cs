//===============================================================================================================
// Name        : CertificateTools.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Creates the requests and checks the certificates received.
// Description : - Requests are signed with SHA-384 and only contain the names.
//               - A certificate is accepted only if it is what was requested, for the stored key, from a trusted root.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Core;

namespace AegisESTClient.Certificates;

/// <summary>Requests and checks for ECDSA P-384 certificates.</summary>
public sealed class CertificateTools : ICertificateTools, IDisposable
{
    private const string EcdsaWithSha384 = "1.2.840.10045.4.3.3";
    private const string RsaWithSha384 = "1.2.840.113549.1.1.12";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    /// <summary>Accepted difference between the clocks of the authority and of this machine.</summary>
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromMinutes(5);

    private readonly TrustedAuthorities _trusted;
    private readonly TimeProvider _clock;
    private readonly bool _ownsTrusted;

    /// <summary>Uses authorities that the caller keeps.</summary>
    public CertificateTools(TrustedAuthorities trusted, TimeProvider clock)
    {
        _trusted = trusted;
        _clock = clock;
    }

    /// <summary>Uses authorities given as certificates (DER).</summary>
    public CertificateTools(IEnumerable<byte[]> trusted, TimeProvider clock)
        : this(new TrustedAuthorities(trusted), clock) => _ownsTrusted = true;

    /// <inheritdoc/>
    public byte[] CreateRequest(ServiceDefinition service, ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(service);
        var request = new CertificateRequest(service.Subject, key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in service.DnsNames)
        {
            names.AddDnsName(name);
        }

        foreach (var address in service.IpAddresses)
        {
            names.AddIpAddress(address);
        }

        if (service.DnsNames.Count + service.IpAddresses.Count > 0)
        {
            request.CertificateExtensions.Add(names.Build());
        }

        return request.CreateSigningRequest();
    }

    /// <inheritdoc/>
    public byte[] CreateRequest(Generation current, ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(current);

        // The bytes of the names are copied, so that they cannot differ from the current certificate.
        using var certificate = X509CertificateLoader.LoadCertificate(current.Certificate);
        var request = new CertificateRequest(certificate.SubjectName, key, HashAlgorithmName.SHA384);
        if (certificate.Extensions.FirstOrDefault(e => e.Oid?.Value == CertificateNames.AlternativeNamesOid) is { } names)
        {
            request.CertificateExtensions.Add(names);
        }

        return request.CreateSigningRequest();
    }

    /// <inheritdoc/>
    public byte[]? FindIssued(IReadOnlyList<byte[]> certificates, byte[] request)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        var key = Read(request).PublicKey.ExportSubjectPublicKeyInfo();
        foreach (var der in certificates)
        {
            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(der);
                if (certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key))
                {
                    return der;
                }
            }
            catch (CryptographicException)
            {
                // Not the one that is looked for.
            }
        }

        return null;
    }

    /// <inheritdoc/>
    public CertificateVerdict Check(byte[] certificate, byte[] request, ECDsa key, IReadOnlyList<byte[]> authorities)
    {
        try
        {
            using var issued = X509CertificateLoader.LoadCertificate(certificate);
            return FindDifference(issued, Read(request), key) is { } problem
                ? new(problem, [])
                : BuildChain(issued, authorities);
        }
        catch (CryptographicException)
        {
            return new("encoding", []);
        }
    }

    /// <inheritdoc/>
    public IReadOnlyList<string> FindUnknownRoots(IReadOnlyList<byte[]> authorities)
    {
        ArgumentNullException.ThrowIfNull(authorities);
        var unknown = new List<string>();
        foreach (var der in authorities)
        {
            try
            {
                using var authority = X509CertificateLoader.LoadCertificate(der);
                if (TrustedAuthorities.IsRoot(authority) && !_trusted.Contains(authority))
                {
                    unknown.Add(authority.Subject);
                }
            }
            catch (CryptographicException)
            {
                // An unreadable certificate cannot be trusted by anyone.
            }
        }

        return unknown;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_ownsTrusted)
        {
            _trusted.Dispose();
        }
    }

    /// <summary>Tells whether two requests ask for the same subject and alternative names.</summary>
    public static bool HaveSameNames(byte[] first, byte[] second)
    {
        var (a, b) = (Read(first), Read(second));
        return CertificateNames.AreEqual(a.SubjectName, b.SubjectName)
            && CertificateNames.AreAlternativeNamesEqual(a.CertificateExtensions, b.CertificateExtensions);
    }

    private static CertificateRequest Read(byte[] request) => CertificateRequest.LoadSigningRequest(
        request, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

    /// <summary>Returns the first difference with what was requested.</summary>
    private string? FindDifference(X509Certificate2 issued, CertificateRequest request, ECDsa key)
    {
        if (!issued.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(request.PublicKey.ExportSubjectPublicKeyInfo()))
        {
            return "public key";
        }

        if (!OwnsPrivateKey(issued, key))
        {
            return "private key";
        }

        if (!CertificateNames.AreEqual(issued.SubjectName, request.SubjectName))
        {
            return "subject";
        }

        if (!CertificateNames.AreAlternativeNamesEqual(issued.Extensions, request.CertificateExtensions))
        {
            return "alternative names";
        }

        if (issued.SignatureAlgorithm.Value is not (EcdsaWithSha384 or RsaWithSha384))
        {
            return "signature algorithm";
        }

        if (issued.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
        {
            return "authority certificate";
        }

        // Without the client usage, the certificate could never renew itself.
        var usages = issued.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(e => e.EnhancedKeyUsages.Cast<Oid>()).Select(u => u.Value).ToHashSet();
        if (!usages.Contains(ServerAuthentication) || !usages.Contains(ClientAuthentication))
        {
            return "extended key usage";
        }

        var now = _clock.GetUtcNow();
        return now >= new DateTimeOffset(issued.NotAfter) || now + ClockTolerance < new DateTimeOffset(issued.NotBefore)
            ? "validity period"
            : null;
    }

    /// <summary>Signs a random text with the stored key, and checks it with the certificate.</summary>
    private static bool OwnsPrivateKey(X509Certificate2 issued, ECDsa key)
    {
        var text = RandomNumberGenerator.GetBytes(32);
        using var publicKey = issued.GetECDsaPublicKey();
        return publicKey is { KeySize: 384 }
            && publicKey.VerifyData(text, key.SignData(text, HashAlgorithmName.SHA384), HashAlgorithmName.SHA384);
    }

    /// <summary>Looks for a path to a trusted root, and returns the intermediates found on the way.</summary>
    private CertificateVerdict BuildChain(X509Certificate2 issued, IReadOnlyList<byte[]> authorities)
    {
        var received = new X509Certificate2Collection();
        using var chain = new X509Chain { ChainPolicy = _trusted.CreatePolicy() };
        try
        {
            // What the gateway sends only helps to build the chain.
            foreach (var der in authorities)
            {
                received.Add(X509CertificateLoader.LoadCertificate(der));
            }

            chain.ChainPolicy.ExtraStore.AddRange(received);

            // With a clock a little ahead, the authority may give a start that is still to come.
            var now = _clock.GetUtcNow();
            var start = new DateTimeOffset(issued.NotBefore);
            chain.ChainPolicy.VerificationTime = (start > now ? start : now).UtcDateTime;
            return chain.Build(issued)
                ? new(null, [.. chain.ChainElements.Skip(1).SkipLast(1).Select(e => e.Certificate.RawData)])
                : new("issuer", []);
        }
        finally
        {
            foreach (var element in chain.ChainElements)
            {
                element.Certificate.Dispose();
            }

            foreach (var certificate in received)
            {
                certificate.Dispose();
            }
        }
    }
}
