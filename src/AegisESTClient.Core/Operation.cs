//===============================================================================================================
// Name        : Operation.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What is stored about a certificate operation.
// Description : An operation lives through stops of the program: everything needed to continue it is here, and nothing
//               secret is.
//===============================================================================================================

namespace AegisESTClient.Core;

/// <summary>Step that an operation reached. The step is stored before the action that it announces.</summary>
public enum OperationState
{
    /// <summary>Nothing in progress.</summary>
    Idle,

    /// <summary>Key and request stored, nothing sent.</summary>
    KeyGenerated,

    /// <summary>The request may have been sent, and its result is unknown.</summary>
    RequestSubmitted,

    /// <summary>The gateway asked to come back later (202).</summary>
    Pending,

    /// <summary>The answer is stored and not checked yet.</summary>
    CertificateReceived,

    /// <summary>The checks succeeded.</summary>
    CertificateValidated,

    /// <summary>The previous configuration is saved and the new certificate is being installed.</summary>
    InstallationPending,

    /// <summary>The certificate is installed and the service must be reloaded.</summary>
    ServiceReloadPending,

    /// <summary>The service was reloaded and must be checked.</summary>
    VerificationPending,

    /// <summary>The installation failed and the previous certificate must be put back.</summary>
    RollbackPending,

    /// <summary>The new certificate is in use.</summary>
    Completed,

    /// <summary>Stopped, with a cause. A person must act.</summary>
    Failed,

    /// <summary>Refused by the gateway. Nothing is sent until a person lifts the block.</summary>
    BlockedByGateway,
}

/// <summary>Kind of operation.</summary>
public enum OperationType
{
    /// <summary>First certificate, or return after a ban, with a one-time code.</summary>
    InitialEnrollment,

    /// <summary>Renewal with a new key, authenticated by the current certificate.</summary>
    Rekey,
}

/// <summary>A request for a certificate and what became of it.</summary>
public sealed record Operation
{
    /// <summary>Identifier, which also names the key created for this operation.</summary>
    public required Guid Id { get; init; }

    /// <summary>Kind of operation.</summary>
    public required OperationType Type { get; init; }

    /// <summary>Step reached.</summary>
    public required OperationState State { get; init; }

    /// <summary>Exact request (PKCS #10, DER). The same bytes are sent again as long as the result is unknown.</summary>
    public required byte[] Request { get; init; }

    /// <summary>SHA-256 of the public key, in hexadecimal.</summary>
    public required string PublicKeyHash { get; init; }

    /// <summary>Address of the gateway when the operation began.</summary>
    public required Uri Gateway { get; init; }

    /// <summary>Date of creation.</summary>
    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Date on which the request was last sent.</summary>
    public DateTimeOffset? LastSentAt { get; init; }

    /// <summary>Number of times the request was sent.</summary>
    public int Attempts { get; init; }

    /// <summary>Status of the last HTTP answer.</summary>
    public int? LastHttpStatus { get; init; }

    /// <summary>Date before which the gateway asked not to come back.</summary>
    public DateTimeOffset? NotBefore { get; init; }

    /// <summary>
    /// Tells that an answer may have been lost, so a certificate may exist for this key. A refusal then has another
    /// possible explanation than a ban.
    /// </summary>
    public bool OutcomeUnknown { get; init; }

    /// <summary>
    /// Tells that this operation replaces one whose result was lost. There is only one replacement: the next refusal
    /// is final.
    /// </summary>
    public bool IsReplacement { get; init; }

    /// <summary>Certificate received (DER).</summary>
    public byte[]? Certificate { get; init; }

    /// <summary>Certificates of the authorities sent by the gateway (DER).</summary>
    public IReadOnlyList<byte[]> Authorities { get; init; } = [];

    /// <summary>Certificate that was checked, and that the service does not use yet.</summary>
    public Generation? Candidate { get; init; }

    /// <summary>What the service used before, as its adapter described it.</summary>
    public string? Backup { get; init; }

    /// <summary>Number of installations that failed.</summary>
    public int FailedInstallations { get; init; }

    /// <summary>
    /// Tells that an administrator asked for the previous certificate. The rollback then goes from the candidate, which
    /// is in use, to the previous certificate.
    /// </summary>
    public bool RequestedByAdministrator { get; init; }

    /// <summary>Tells whether the operation still has steps to do.</summary>
    public bool InProgress => State is not (OperationState.Idle or OperationState.Completed or OperationState.Failed
        or OperationState.BlockedByGateway);

    /// <summary>Tells whether the certificate was received, so that the gateway is no longer needed.</summary>
    public bool HasCertificate => (Certificate ?? Candidate?.Certificate) is not null && InProgress;
}
