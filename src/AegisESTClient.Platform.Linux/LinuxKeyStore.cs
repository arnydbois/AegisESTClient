//===============================================================================================================
// Name        : LinuxKeyStore.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Keys and certificates in PEM files.
// Description : One folder for each generation, in the folder of the service, with its key and its certificate.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisESTClient.Core;

namespace AegisESTClient.Platform.Linux;

/// <summary>Key files that only root can read.</summary>
public sealed class LinuxKeyStore(IProtectedStorage storage, string dataDirectory) : IKeyStore
{
    private const string KeyFile = "key.pem";
    private const string CertificateFile = "certificate.pem";

    /// <summary>Returns the files that a service reads.</summary>
    public (string Key, string Certificate) GetFiles(string service, Guid generation)
    {
        var folder = Path.GetFullPath(GetFolder(service, generation));
        return (Path.Combine(folder, KeyFile), Path.Combine(folder, CertificateFile));
    }

    /// <inheritdoc/>
    public ECDsa Create(string service, Guid generation)
    {
        var folder = GetFolder(service, generation);
        storage.CreateDirectory(dataDirectory, FolderAccess.Traverse);
        storage.CreateDirectory(Path.Combine(dataDirectory, "services"), FolderAccess.Private);
        storage.CreateDirectory(FileStateStore.ServiceDirectory(dataDirectory, service), FolderAccess.Private);
        storage.CreateDirectory(folder, FolderAccess.Private);
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        byte[] der = [], pem = [];
        try
        {
            der = key.ExportPkcs8PrivateKey();
            pem = PemEncoding.WriteUtf8("PRIVATE KEY"u8, der);
            storage.Write(Path.Combine(folder, KeyFile), pem);
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
            CryptographicOperations.ZeroMemory(pem);
        }
    }

    /// <inheritdoc/>
    public ECDsa Open(string service, Guid generation)
    {
        var path = Path.Combine(GetFolder(service, generation), KeyFile);
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(File.ReadAllText(path));
            return key;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or CryptographicException)
        {
            key.Dispose();
            throw new KeyUnavailableException($"The private key {path} cannot be read.", e);
        }
    }

    /// <inheritdoc/>
    public void Install(string service, Generation generation)
    {
        ArgumentNullException.ThrowIfNull(generation);

        // Services expect their certificate first, then the intermediates up to the root, without it.
        var pem = new StringBuilder();
        foreach (var der in generation.Intermediates.Prepend(generation.Certificate))
        {
            pem.Append(PemEncoding.Write("CERTIFICATE", der)).Append('\n');
        }

        storage.Write(
            Path.Combine(GetFolder(service, generation.Id), CertificateFile), Encoding.ASCII.GetBytes(pem.ToString()));
    }

    /// <inheritdoc/>
    public X509Certificate2 OpenIdentity(string service, Generation generation)
    {
        ArgumentNullException.ThrowIfNull(generation);
        using var key = Open(service, generation.Id);
        using var certificate = X509CertificateLoader.LoadCertificate(generation.Certificate);
        try
        {
            return certificate.CopyWithPrivateKey(key);
        }
        catch (ArgumentException e)
        {
            throw new KeyUnavailableException($"The private key of {service} does not match its certificate.", e);
        }
    }

    /// <inheritdoc/>
    public int RemoveExcept(string service, IReadOnlyCollection<Guid> kept)
    {
        var folder = new DirectoryInfo(FileStateStore.ServiceDirectory(dataDirectory, service));
        if (!folder.Exists)
        {
            return 0;
        }

        // Anything that this program did not name is left alone.
        var unused = folder.GetDirectories()
            .Where(d => Guid.TryParseExact(d.Name, "N", out var id) && !kept.Contains(id)).ToList();
        unused.ForEach(d => d.Delete(recursive: true));
        return unused.Count;
    }

    private string GetFolder(string service, Guid generation) =>
        Path.Combine(FileStateStore.ServiceDirectory(dataDirectory, service), generation.ToString("N"));
}
