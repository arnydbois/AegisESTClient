//===============================================================================================================
// Name        : WindowsKeyStore.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Keys in CNG and certificates in the store of the machine.
// Description : - A key is created for the machine and can never be exported.
//               - A folder for each generation tells which keys belong to this program, so that none is forgotten.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisESTClient.Core;

namespace AegisESTClient.Platform.Windows;

/// <summary>Keys of the machine, in the software provider of Windows.</summary>
public sealed class WindowsKeyStore(IProtectedStorage storage, string dataDirectory) : IKeyStore
{
    private const string CertificateFile = "certificate.pem";
    private static readonly CngProvider Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;

    /// <inheritdoc/>
    public ECDsa Create(string service, Guid generation)
    {
        // The folder comes first: after a stop, it is what lets the key be found and removed.
        storage.CreateDirectory(dataDirectory, FolderAccess.Traverse);
        storage.CreateDirectory(Path.Combine(dataDirectory, "services"), FolderAccess.Private);
        storage.CreateDirectory(FileStateStore.ServiceDirectory(dataDirectory, service), FolderAccess.Private);
        storage.CreateDirectory(GetFolder(service, generation), FolderAccess.Private);
        using var key = CngKey.Create(CngAlgorithm.ECDsaP384, GetName(service, generation), new()
        {
            Provider = Provider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing,
        });
        return new ECDsaCng(key);
    }

    /// <inheritdoc/>
    public ECDsa Open(string service, Guid generation)
    {
        try
        {
            using var key = CngKey.Open(GetName(service, generation), Provider, CngKeyOpenOptions.MachineKey);
            return new ECDsaCng(key);
        }
        catch (CryptographicException e)
        {
            throw new KeyUnavailableException($"The private key {GetName(service, generation)} cannot be opened.", e);
        }
    }

    /// <inheritdoc/>
    public void Install(string service, Generation generation)
    {
        ArgumentNullException.ThrowIfNull(generation);

        // The file tells which certificate to remove later. It contains no secret.
        storage.Write(
            Path.Combine(GetFolder(service, generation.Id), CertificateFile),
            Encoding.ASCII.GetBytes(PemEncoding.Write("CERTIFICATE", generation.Certificate)));
        using var key = Open(service, generation.Id);
        using var certificate = X509CertificateLoader.LoadCertificate(generation.Certificate);
        using var identity = certificate.CopyWithPrivateKey(key);
        identity.FriendlyName = $"AegisESTClient {service}";
        using var store = OpenStore();
        store.Add(identity);

        // Windows completes the certificate that a service presents with what it finds there. They are public and may be
        // used by others, so they are never removed.
        using var authorities = new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine);
        authorities.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        foreach (var der in generation.Intermediates)
        {
            using var intermediate = X509CertificateLoader.LoadCertificate(der);
            authorities.Add(intermediate);
        }
    }

    /// <inheritdoc/>
    public X509Certificate2 OpenIdentity(string service, Generation generation)
    {
        ArgumentNullException.ThrowIfNull(generation);
        using var store = OpenStore();
        var found = Find(store, generation.Certificate);
        if (found is not { HasPrivateKey: true })
        {
            found?.Dispose();
            throw new KeyUnavailableException($"The certificate of {service} or its private key is not in the store.");
        }

        try
        {
            // Opens the key, which a right or a damaged file may prevent.
            using var key = found.GetECDsaPrivateKey();
            _ = key!.SignData([0], HashAlgorithmName.SHA384);
            return found;
        }
        catch (CryptographicException e)
        {
            found.Dispose();
            throw new KeyUnavailableException($"The private key of {service} cannot be used.", e);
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

        var removed = 0;
        foreach (var directory in folder.GetDirectories())
        {
            // Anything that this program did not name is left alone.
            if (!Guid.TryParseExact(directory.Name, "N", out var id) || kept.Contains(id))
            {
                continue;
            }

            // The folder goes last, so that an interrupted removal starts again.
            RemoveCertificate(Path.Combine(directory.FullName, CertificateFile));
            var name = GetName(service, id);
            if (CngKey.Exists(name, Provider, CngKeyOpenOptions.MachineKey))
            {
                using var key = CngKey.Open(name, Provider, CngKeyOpenOptions.MachineKey);
                key.Delete();
            }

            directory.Delete(recursive: true);
            removed++;
        }

        return removed;
    }

    private static string GetName(string service, Guid generation) => $"AegisESTClient-{service}-{generation:N}";

    private static X509Store OpenStore()
    {
        var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        return store;
    }

    private static X509Certificate2? Find(X509Store store, byte[] certificate)
    {
        X509Certificate2? found = null;
        foreach (var candidate in store.Certificates)
        {
            if (found is null && candidate.RawDataMemory.Span.SequenceEqual(certificate))
            {
                found = candidate;
            }
            else
            {
                candidate.Dispose();
            }
        }

        return found;
    }

    private static void RemoveCertificate(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        using var certificate = X509CertificateLoader.LoadCertificateFromFile(path);
        using var store = OpenStore();
        using var found = Find(store, certificate.RawData);
        if (found is not null)
        {
            store.Remove(found);
        }
    }

    private string GetFolder(string service, Guid generation) =>
        Path.Combine(FileStateStore.ServiceDirectory(dataDirectory, service), generation.ToString("N"));
}
