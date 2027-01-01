//===============================================================================================================
// Name        : LabAuthority.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Disposable authority for the tests.
// Description : A root and an intermediate authority in P-384, created while the tests run.
//===============================================================================================================

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisESTClient.Tests.Lab;

/// <summary>What the authority does wrong, to check that the client notices.</summary>
public enum Defect
{
    None,
    OtherName,
    OtherAlternativeName,
    OtherKey,
    OtherAuthority,
    Sha256,
    NoClientUsage,
    Expired,
    AuthorityCertificate,
}

/// <summary>A root and an intermediate authority. Nothing is written to the disk.</summary>
public sealed class LabAuthority : IDisposable
{
    private const string ServerUsage = "1.3.6.1.5.5.7.3.1";
    private const string ClientUsage = "1.3.6.1.5.5.7.3.2";
    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    private readonly ECDsa _issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);

    public LabAuthority(string? name = null)
    {
        // Windows may look for an issuer by its name, so two authorities must not have the same one.
        name ??= $"Lab {Guid.NewGuid():N}";
        var start = DateTimeOffset.UtcNow.AddYears(-10);
        var root = AuthorityRequest($"CN={name} Root", _rootKey);
        Root = root.CreateSelfSigned(start, start.AddYears(40));
        using var issuer = AuthorityRequest($"CN={name} Issuer", _issuerKey).Create(Root, start, start.AddYears(39), Serial());
        Issuer = issuer.CopyWithPrivateKey(_issuerKey);
    }

    public X509Certificate2 Root { get; }

    public X509Certificate2 Issuer { get; }

    /// <summary>Both certificates, as the gateway sends them.</summary>
    public IReadOnlyList<byte[]> Certificates => [Issuer.RawData, Root.RawData];

    /// <summary>Signs a request.</summary>
    public byte[] Issue(byte[] request, DateTimeOffset start, TimeSpan validity, Defect defect = Defect.None)
    {
        if (defect == Defect.OtherAuthority)
        {
            using var other = new LabAuthority();
            return other.Issue(request, start, validity);
        }

        var asked = CertificateRequest.LoadSigningRequest(
            request, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var hash = defect == Defect.Sha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
        var subject = defect == Defect.OtherName ? new("CN=other.example.com") : asked.SubjectName;
        var certificate = defect == Defect.OtherKey
            ? new CertificateRequest(subject, otherKey, hash)
            : new CertificateRequest(subject, asked.PublicKey, hash);
        foreach (var extension in asked.CertificateExtensions.Where(_ => defect != Defect.OtherAlternativeName))
        {
            certificate.CertificateExtensions.Add(extension);
        }

        if (defect == Defect.OtherAlternativeName)
        {
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("other.example.com");
            certificate.CertificateExtensions.Add(names.Build());
        }

        OidCollection usages = [new(ServerUsage)];
        if (defect != Defect.NoClientUsage)
        {
            usages.Add(new(ClientUsage));
        }

        certificate.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(defect == Defect.AuthorityCertificate, false, 0, true));
        certificate.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        certificate.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        var end = defect == Defect.Expired ? start.AddSeconds(1) : start + validity;
        using var result = certificate.Create(
            Issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(_issuerKey), start, end, Serial());
        return result.RawData;
    }

    /// <summary>Creates a certificate for an HTTPS server on this machine.</summary>
    public X509Certificate2 CreateServerCertificate(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(name, out var address))
        {
            names.AddIpAddress(address);
        }
        else
        {
            names.AddDnsName(name);
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new(ServerUsage)], false));
        var start = DateTimeOffset.UtcNow.AddYears(-5);
        using var certificate = request.Create(
            Issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(_issuerKey), start, start.AddYears(20), Serial());
        using var identity = certificate.CopyWithPrivateKey(key);

        // Windows cannot use a key that only exists in memory for TLS.
        return X509CertificateLoader.LoadPkcs12(identity.Export(X509ContentType.Pkcs12), null);
    }

    public void Dispose()
    {
        Root.Dispose();
        Issuer.Dispose();
        _rootKey.Dispose();
        _issuerKey.Dispose();
    }

    private static byte[] Serial()
    {
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] = (byte)((serial[0] & 0x3F) | 0x40);
        return serial;
    }

    private static CertificateRequest AuthorityRequest(string name, ECDsa key)
    {
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }
}
