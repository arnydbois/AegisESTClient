//===============================================================================================================
// Name        : CertificateTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the requests and of the checks of certificates.
// Description : Each defect of the simulated authority must be noticed.
// Usage       : dotnet run --project tests/Unit -- -class AegisESTClient.Tests.Unit.CertificateTests
//===============================================================================================================

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Certificates;
using AegisESTClient.Core;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Unit;

public sealed class CertificateTests : IDisposable
{
    private static readonly ServiceDefinition Service = new()
    {
        Id = "syslog",
        Device = "syslog-01",
        Subject = "CN=syslog.example.com, O=Example",
        DnsNames = ["syslog.example.com", "logs.example.com"],
        IpAddresses = [IPAddress.Parse("192.0.2.10"), IPAddress.Parse("2001:db8::10")],
    };

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private readonly LabAuthority _authority = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    private readonly CertificateTools _tools;

    public CertificateTests() => _tools = new([_authority.Root.RawData], TimeProvider.System);

    public void Dispose()
    {
        _tools.Dispose();
        _authority.Dispose();
        _key.Dispose();
    }

    [Fact, Trait("Requirement", "KEY-01")]
    public void Request_has_the_names_of_the_configuration()
    {
        var request = Read(_tools.CreateRequest(Service, _key));
        Assert.Equal("CN=syslog.example.com, O=Example", request.SubjectName.Name);
        var names = new X509SubjectAlternativeNameExtension(Assert.Single(request.CertificateExtensions).RawData);
        Assert.Equal(Service.DnsNames, names.EnumerateDnsNames());
        Assert.Equal(Service.IpAddresses, names.EnumerateIPAddresses());
    }

    [Fact, Trait("Requirement", "EST-03")]
    public void Renewal_request_has_the_exact_names_of_the_current_certificate()
    {
        var current = Issue();
        using var newKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = Read(_tools.CreateRequest(new Generation(Guid.NewGuid(), current, [], Now, Now), newKey));
        using var certificate = X509CertificateLoader.LoadCertificate(current);
        Assert.Equal(certificate.SubjectName.RawData, request.SubjectName.RawData);
        Assert.Equal(
            certificate.Extensions.Single(e => e.Oid!.Value == "2.5.29.17").RawData,
            Assert.Single(request.CertificateExtensions).RawData);
        Assert.Equal(newKey.ExportSubjectPublicKeyInfo(), request.PublicKey.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void Right_certificate_is_accepted_with_its_intermediate()
    {
        var request = _tools.CreateRequest(Service, _key);
        var issued = _authority.Issue(request, Now.AddMinutes(-5), TimeSpan.FromDays(700));
        var verdict = _tools.Check(issued, request, _key, _authority.Certificates);
        Assert.Null(verdict.Problem);
        Assert.Equal(_authority.Issuer.RawData, Assert.Single(verdict.Intermediates));
    }

    [Theory, Trait("Requirement", "INS-01")]
    [InlineData(Defect.OtherName, "subject")]
    [InlineData(Defect.OtherAlternativeName, "alternative names")]
    [InlineData(Defect.OtherKey, "public key")]
    [InlineData(Defect.OtherAuthority, "issuer")]
    [InlineData(Defect.Sha256, "signature algorithm")]
    [InlineData(Defect.NoClientUsage, "extended key usage")]
    [InlineData(Defect.Expired, "validity period")]
    [InlineData(Defect.AuthorityCertificate, "authority certificate")]
    public void S08_wrong_certificate_is_refused(Defect defect, string problem)
    {
        var request = _tools.CreateRequest(Service, _key);
        var issued = _authority.Issue(request, Now.AddMinutes(-5), TimeSpan.FromDays(700), defect);
        Assert.Equal(problem, _tools.Check(issued, request, _key, _authority.Certificates).Problem);
    }

    [Fact]
    public void S08_certificate_that_does_not_match_the_stored_key_is_refused()
    {
        var request = _tools.CreateRequest(Service, _key);
        var issued = _authority.Issue(request, Now.AddMinutes(-5), TimeSpan.FromDays(700));
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Equal("private key", _tools.Check(issued, request, other, _authority.Certificates).Problem);
    }

    [Fact]
    public void Unreadable_certificate_is_refused() =>
        Assert.Equal(
            "encoding", _tools.Check([1, 2, 3], _tools.CreateRequest(Service, _key), _key, []).Problem);

    [Fact, Trait("Requirement", "EST-07")]
    public void S13_root_sent_by_the_gateway_is_reported_and_never_trusted()
    {
        using var other = new LabAuthority("New");
        IReadOnlyList<byte[]> received = [.. _authority.Certificates, .. other.Certificates];
        Assert.Equal("CN=New Root", Assert.Single(_tools.FindUnknownRoots(received)));

        var request = _tools.CreateRequest(Service, _key);
        var issued = other.Issue(request, Now.AddMinutes(-5), TimeSpan.FromDays(700));
        Assert.Equal("issuer", _tools.Check(issued, request, _key, received).Problem);
    }

    [Fact]
    public void Issued_certificate_is_found_by_its_key()
    {
        var request = _tools.CreateRequest(Service, _key);
        var issued = _authority.Issue(request, Now, TimeSpan.FromDays(1));
        Assert.Equal(issued, _tools.FindIssued([.. _authority.Certificates, issued], request));
        Assert.Null(_tools.FindIssued(_authority.Certificates, request));
    }

    private static CertificateRequest Read(byte[] request) => CertificateRequest.LoadSigningRequest(
        request, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

    private byte[] Issue() =>
        _authority.Issue(_tools.CreateRequest(Service, _key), Now.AddMinutes(-5), TimeSpan.FromDays(700));
}
