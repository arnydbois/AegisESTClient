//===============================================================================================================
// Name        : Interfaces.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What the operations need from the other modules.
// Description : The core knows neither Windows, nor Linux, nor HTTP: it only sees these interfaces.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisESTClient.Core;

/// <summary>Who can use a folder besides the administrators.</summary>
public enum FolderAccess
{
    /// <summary>Nobody.</summary>
    Private,

    /// <summary>Others can go through it to a folder that they can read, but not list it.</summary>
    Traverse,

    /// <summary>A group chosen by the administrator can read it. An existing folder keeps its rights.</summary>
    Group,
}

/// <summary>Files that only the administrators can change, replaced as a whole.</summary>
public interface IProtectedStorage
{
    /// <summary>Creates a folder, and corrects its rights unless a group is concerned.</summary>
    void CreateDirectory(string path, FolderAccess access);

    /// <summary>
    /// Replaces a file. After a stop at any time, either the old content or the new one is there, never a mix.
    /// </summary>
    /// <param name="path">File, in a folder that exists.</param>
    /// <param name="content">New content.</param>
    /// <param name="access">Access of its folder. Only <see cref="FolderAccess.Group"/> lets others read.</param>
    void Write(string path, ReadOnlySpan<byte> content, FolderAccess access = FolderAccess.Private);

    /// <summary>
    /// Explains why an ordinary account could change a file, or returns <see langword="null"/> if none can.
    /// </summary>
    string? FindWeakness(string path);
}

/// <summary>Keys and certificates of the services.</summary>
public interface IKeyStore
{
    /// <summary>Creates a P-384 key that is stored before this method returns.</summary>
    ECDsa Create(string service, Guid generation);

    /// <summary>Opens a key created before.</summary>
    /// <exception cref="KeyUnavailableException">The key is missing or cannot be read.</exception>
    ECDsa Open(string service, Guid generation);

    /// <summary>Stores a certificate next to its key. Can be repeated.</summary>
    void Install(string service, Generation generation);

    /// <summary>Opens a certificate with its key, to authenticate this machine.</summary>
    /// <exception cref="KeyUnavailableException">The key is missing or cannot be read.</exception>
    X509Certificate2 OpenIdentity(string service, Generation generation);

    /// <summary>Removes the keys and certificates of a service, except some.</summary>
    /// <returns>Number of generations removed.</returns>
    int RemoveExcept(string service, IReadOnlyCollection<Guid> kept);
}

/// <summary>A private key is missing or cannot be read.</summary>
public sealed class KeyUnavailableException : Exception
{
    /// <summary>Creates the exception.</summary>
    public KeyUnavailableException()
    {
    }

    /// <summary>Creates the exception.</summary>
    public KeyUnavailableException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception.</summary>
    public KeyUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>State of the services on the disk.</summary>
public interface IStateStore
{
    /// <summary>Reads the state of a service. A service that was never seen has an empty one.</summary>
    ServiceState Load(string service);

    /// <summary>Replaces the state of a service. It is on the disk when this method returns.</summary>
    void Save(string service, ServiceState state);
}

/// <summary>What happened to a request.</summary>
public enum EstOutcome
{
    /// <summary>The gateway answered 200 with certificates.</summary>
    Success,

    /// <summary>The gateway answered with another status.</summary>
    Status,

    /// <summary>No connection: nothing was sent.</summary>
    Unreachable,

    /// <summary>The certificate of the gateway is not trusted: nothing was sent.</summary>
    Untrusted,

    /// <summary>The request was sent, or may have been, and no complete answer came back.</summary>
    Lost,
}

/// <summary>Answer of the gateway.</summary>
/// <param name="Outcome">What happened.</param>
public sealed record EstReply(EstOutcome Outcome)
{
    /// <summary>Status of the HTTP answer.</summary>
    public int? HttpStatus { get; init; }

    /// <summary>Delay that the gateway asks for.</summary>
    public TimeSpan? RetryAfter { get; init; }

    /// <summary>Certificates received (DER), in no particular order.</summary>
    public IReadOnlyList<byte[]> Certificates { get; init; } = [];

    /// <summary>Short explanation for the log, without any secret.</summary>
    public string Message { get; init; } = "";

    /// <summary>Date on the gateway, to compare the clocks.</summary>
    public DateTimeOffset? GatewayDate { get; init; }
}

/// <summary>EST gateway (RFC 7030).</summary>
public interface IEstGateway
{
    /// <summary>Address, without any secret.</summary>
    Uri Address { get; }

    /// <summary>Reads the certificates of the authorities.</summary>
    Task<EstReply> GetAuthoritiesAsync(string label, CancellationToken cancellationToken);

    /// <summary>Asks for the first certificate, with a one-time code.</summary>
    Task<EstReply> EnrollAsync(
        string label, byte[] request, string device, string code, CancellationToken cancellationToken);

    /// <summary>Asks for a new certificate, authenticated by the current one.</summary>
    Task<EstReply> ReenrollAsync(
        string label, byte[] request, X509Certificate2 identity, CancellationToken cancellationToken);
}

/// <summary>Result of the checks of a certificate.</summary>
/// <param name="Problem">First problem found, or <see langword="null"/> if the certificate is accepted.</param>
/// <param name="Intermediates">Intermediate authorities, starting with the issuer (DER).</param>
public sealed record CertificateVerdict(string? Problem, IReadOnlyList<byte[]> Intermediates);

/// <summary>Creates the requests and checks the certificates.</summary>
public interface ICertificateTools
{
    /// <summary>Creates a request with the names of the configuration.</summary>
    byte[] CreateRequest(ServiceDefinition service, ECDsa key);

    /// <summary>Creates a request with the names of the current certificate (RFC 7030, section 4.2.2).</summary>
    byte[] CreateRequest(Generation current, ECDsa key);

    /// <summary>Finds the certificate made for a request among those received.</summary>
    byte[]? FindIssued(IReadOnlyList<byte[]> certificates, byte[] request);

    /// <summary>Checks a certificate against the request and the key, up to a root that is already trusted.</summary>
    CertificateVerdict Check(byte[] certificate, byte[] request, ECDsa key, IReadOnlyList<byte[]> authorities);

    /// <summary>Returns the names of the roots sent by the gateway that are not trusted here.</summary>
    IReadOnlyList<string> FindUnknownRoots(IReadOnlyList<byte[]> authorities);
}

/// <summary>Journal of the client. It never receives a key, a code, an authentication header or a request.</summary>
public interface IClientLog
{
    /// <summary>Ordinary event.</summary>
    void Information(string message);

    /// <summary>Something to watch.</summary>
    void Warning(string message);

    /// <summary>Something failed.</summary>
    void Failure(string message);
}
