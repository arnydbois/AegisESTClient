//===============================================================================================================
// Name        : AnswerTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the reading of EST messages.
// Description : Messages written by hand, by this project and by OpenSSL.
// Usage       : dotnet run --project tests/Unit -- -class AegisESTClient.Tests.Unit.AnswerTests
//===============================================================================================================

using System.Diagnostics;
using AegisESTClient.Est;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Unit;

public sealed class AnswerTests
{
    [Fact]
    public void Message_written_by_openssl_is_read()
    {
        using var authority = new LabAuthority();
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var root = Path.Combine(folder.FullName, "root");
            var issuer = Path.Combine(folder.FullName, "issuer");
            File.WriteAllText(root, authority.Root.ExportCertificatePem());
            File.WriteAllText(issuer, authority.Issuer.ExportCertificatePem());
            var output = Path.Combine(folder.FullName, "message");
            var start = new ProcessStartInfo("openssl")
            {
                ArgumentList = { "crl2pkcs7", "-nocrl", "-certfile", root, "-certfile", issuer, "-outform", "DER", "-out", output },
            };
            try
            {
                using var process = Process.Start(start)!;
                process.WaitForExit();
                Assert.Equal(0, process.ExitCode);
            }
            catch (System.ComponentModel.Win32Exception)
            {
                Assert.Skip("openssl is not installed.");
            }

            Assert.True(CertsOnlyMessage.TryRead(File.ReadAllBytes(output), out var certificates));
            Assert.Equal(
                new[] { authority.Root.Thumbprint, authority.Issuer.Thumbprint }.Order(),
                certificates.Select(c => System.Security.Cryptography.X509Certificates.X509CertificateLoader
                    .LoadCertificate(c).Thumbprint).Order());
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("3000")]
    [InlineData("300b06092a864886f70d010701")] // Another type of content.
    [InlineData("30230609")] // Cut.
    public void Other_message_is_refused(string hex) =>
        Assert.False(CertsOnlyMessage.TryRead(Convert.FromHexString(hex), out _));

    [Fact]
    public void Message_without_certificate_is_refused() =>
        Assert.False(CertsOnlyMessage.TryRead(
            Convert.FromHexString("302306092A864886F70D010702A0163014020101310" + "0300B06092A864886F70D0107013100"), out _));
}
