//===============================================================================================================
// Name        : HttpBindings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Certificates of the HTTPS bindings of Windows.
// Description : - IIS keeps the certificate of a binding in the HTTP service of Windows (http.sys), not in its own configuration.
//               - The update replaces the certificate in one step. The other options of the binding are sent back as they were read.
//===============================================================================================================

using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>Where a site listens, as shown by <c>netsh http show sslcert</c>.</summary>
/// <param name="Host">Name sent by the client (SNI), or <see langword="null"/> for a binding of an address.</param>
/// <param name="EndPoint">Address and port. With a name, only the port counts.</param>
public sealed record HttpBinding(string? Host, IPEndPoint EndPoint)
{
    /// <summary>Where this machine can reach the site.</summary>
    public IPEndPoint LocalEndPoint => new(
        EndPoint.Address.Equals(IPAddress.Any) ? IPAddress.Loopback
            : EndPoint.Address.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Loopback : EndPoint.Address,
        EndPoint.Port);

    /// <summary>Reads <c>0.0.0.0:443</c>, <c>[::]:443</c> or <c>www.example.com:443</c>.</summary>
    public static HttpBinding? Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var colon = text.LastIndexOf(':');
        if (colon < 1 || !ushort.TryParse(text[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            || port == 0)
        {
            return null;
        }

        var host = text[..colon];
        return Uri.CheckHostName(host) switch
        {
            UriHostNameType.Dns => new(host, new(IPAddress.Any, port)),
            UriHostNameType.IPv4 or UriHostNameType.IPv6 => new(null, new(IPAddress.Parse(host), port)),
            _ => null,
        };
    }

    /// <inheritdoc/>
    public override string ToString() => Host is null ? EndPoint.ToString() : $"{Host}:{EndPoint.Port}";
}

/// <summary>Certificate of a binding.</summary>
/// <param name="Thumbprint">SHA-1 of the certificate. Windows designates certificates in this way.</param>
/// <param name="Store">Store of the machine that contains it.</param>
public sealed record BoundCertificate(string Thumbprint, string Store);

/// <summary>Reads and replaces the certificates of the bindings.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class HttpBindings
{
    private const uint ConfigurationFlag = 2;
    private const uint Version2 = 2;
    private const int AddressConfiguration = 1;
    private const int NameConfiguration = 5;
    private const int NotFound = 2;
    private const int BufferTooSmall = 122;

    /// <summary>Returns the certificate of a binding, or <see langword="null"/> if the binding does not exist.</summary>
    public static BoundCertificate? Find(HttpBinding binding) => Use(binding, parameters => new BoundCertificate(
        Convert.ToHexString(new ReadOnlySpan<byte>(parameters->Hash, (int)parameters->HashLength)),
        Marshal.PtrToStringUni(parameters->Store) ?? "MY"));

    /// <summary>Replaces the certificate of a binding, which must exist.</summary>
    public static void Replace(HttpBinding binding, BoundCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(binding);
        ArgumentNullException.ThrowIfNull(certificate);
        if (Find(binding) == certificate)
        {
            return;
        }

        var thumbprint = Convert.FromHexString(certificate.Thumbprint);
        _ = Use(binding, parameters =>
        {
            fixed (byte* hash = thumbprint)
            fixed (char* store = certificate.Store)
            {
                parameters->Hash = hash;
                parameters->HashLength = (uint)thumbprint.Length;
                parameters->Store = (nint)store;

                // The key of the binding comes just before its parameters, in the structure that was read.
                var start = (byte*)parameters - (binding.Host is null ? sizeof(nint) : sizeof(NameKey));
                var length = binding.Host is null ? sizeof(AddressSet) : sizeof(NameSet);
                Check(HttpUpdateServiceConfiguration(0, GetKind(binding), start, (uint)length, 0), binding);
            }

            return certificate;
        }) ?? throw new ServiceAdapterException($"The HTTPS binding {binding} does not exist.");
    }

    private static int GetKind(HttpBinding binding) => binding.Host is null ? AddressConfiguration : NameConfiguration;

    private static void Check(int error, HttpBinding binding)
    {
        if (error != 0)
        {
            throw new ServiceAdapterException(
                $"The HTTPS binding {binding} cannot be read or changed: {new Win32Exception(error).Message}");
        }
    }

    private static T? Use<T>(HttpBinding binding, ReadParameters<T> read)
        where T : class
    {
        Check(HttpInitialize(Version2, ConfigurationFlag, 0), binding);
        try
        {
            var address = binding.EndPoint.Serialize().Buffer;
            fixed (byte* socketAddress = address.Span)
            fixed (char* host = binding.Host)
            {
                if (binding.Host is null)
                {
                    var query = new AddressQuery { Key = socketAddress };
                    return Query(binding, &query, sizeof(AddressQuery), sizeof(nint), read);
                }

                var nameQuery = new NameQuery();
                nameQuery.Key.Host = host;
                address.Span.CopyTo(new Span<byte>(nameQuery.Key.Address, 128));
                return Query(binding, &nameQuery, sizeof(NameQuery), sizeof(NameKey), read);
            }
        }
        finally
        {
            _ = HttpTerminate(ConfigurationFlag, 0);
        }
    }

    private static T? Query<T>(HttpBinding binding, void* query, int length, int keyLength, ReadParameters<T> read)
        where T : class
    {
        var error = HttpQueryServiceConfiguration(0, GetKind(binding), query, (uint)length, null, 0, out var needed, 0);
        if (error == NotFound)
        {
            return null;
        }

        if (error != BufferTooSmall)
        {
            Check(error, binding);
        }

        var buffer = NativeMemory.AllocZeroed(needed);
        try
        {
            Check(HttpQueryServiceConfiguration(0, GetKind(binding), query, (uint)length, buffer, needed, out _, 0), binding);
            return read((Parameters*)((byte*)buffer + keyLength));
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    private delegate T ReadParameters<T>(Parameters* parameters);

    [LibraryImport("httpapi.dll")]
    private static partial int HttpInitialize(uint version, uint flags, nint reserved);

    [LibraryImport("httpapi.dll")]
    private static partial int HttpTerminate(uint flags, nint reserved);

    [LibraryImport("httpapi.dll")]
    private static partial int HttpQueryServiceConfiguration(
        nint service, int kind, void* input, uint inputLength, void* output, uint outputLength, out uint returnLength,
        nint overlapped);

    [LibraryImport("httpapi.dll")]
    private static partial int HttpUpdateServiceConfiguration(
        nint service, int kind, void* information, uint informationLength, nint overlapped);

    /// <summary><c>HTTP_SERVICE_CONFIG_SSL_PARAM</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Parameters
    {
        public uint HashLength;
        public byte* Hash;
        public Guid Application;
        public nint Store;
        public uint CertificateCheckMode;
        public uint RevocationFreshnessTime;
        public uint RevocationTimeout;
        public nint ListIdentifier;
        public nint ListStore;
        public uint Flags;
    }

    /// <summary><c>HTTP_SERVICE_CONFIG_SSL_SNI_KEY</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct NameKey
    {
        public fixed byte Address[128];
        public char* Host;
    }

    /// <summary><c>HTTP_SERVICE_CONFIG_SSL_QUERY</c>, for one exact binding.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct AddressQuery
    {
        public int Kind;
        public byte* Key;
        public uint Token;
    }

    /// <summary><c>HTTP_SERVICE_CONFIG_SSL_SNI_QUERY</c>, for one exact binding.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct NameQuery
    {
        public int Kind;
        public NameKey Key;
        public uint Token;
    }

    /// <summary><c>HTTP_SERVICE_CONFIG_SSL_SET</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct AddressSet
    {
        public byte* Key;
        public Parameters Parameters;
    }

    /// <summary><c>HTTP_SERVICE_CONFIG_SSL_SNI_SET</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct NameSet
    {
        public NameKey Key;
        public Parameters Parameters;
    }
}
