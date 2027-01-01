//===============================================================================================================
// Name        : ServiceState.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What is stored about a service.
// Description : One document for each service, replaced as a whole, so that the current certificate and the operation always
//               agree.
//===============================================================================================================

namespace AegisESTClient.Core;

/// <summary>A certificate with its key. Each one has its own key, which no other service uses.</summary>
/// <param name="Id">Identifier, which is the one of the operation that created it.</param>
/// <param name="Certificate">Certificate (DER).</param>
/// <param name="Intermediates">Intermediate authorities, starting with the issuer (DER).</param>
/// <param name="NotBefore">Start of validity.</param>
/// <param name="NotAfter">End of validity.</param>
public sealed record Generation(
    Guid Id, byte[] Certificate, IReadOnlyList<byte[]> Intermediates, DateTimeOffset NotBefore, DateTimeOffset NotAfter);

/// <summary>State of the gateway at the last contact.</summary>
public enum GatewayStatus
{
    /// <summary>Never contacted.</summary>
    Unknown,

    /// <summary>It answered.</summary>
    Ok,

    /// <summary>No connection.</summary>
    Unreachable,

    /// <summary>It answered that it is not available.</summary>
    Unavailable,

    /// <summary>It asked to slow down.</summary>
    Throttled,

    /// <summary>It refused the request.</summary>
    Refused,

    /// <summary>Its certificate is not trusted.</summary>
    Untrusted,
}

/// <summary>State of the service that uses the certificate.</summary>
public enum ServiceHealth
{
    /// <summary>The client does not look at it.</summary>
    Unknown,

    /// <summary>It presents the certificate in use.</summary>
    Ok,

    /// <summary>It works, but with the previous certificate: the new one could not be installed.</summary>
    Degraded,

    /// <summary>It does not answer, or presents another certificate.</summary>
    Down,
}

/// <summary>Stable codes of the errors. They are part of the status file: never change one.</summary>
public static class ErrorCodes
{
    /// <summary>No connection to the gateway.</summary>
    public const string GatewayUnreachable = "gateway_unreachable";

    /// <summary>The certificate of the gateway is not trusted.</summary>
    public const string GatewayUntrusted = "gateway_untrusted";

    /// <summary>The gateway is temporarily unavailable.</summary>
    public const string GatewayUnavailable = "gateway_unavailable";

    /// <summary>The gateway asked to slow down.</summary>
    public const string GatewayThrottled = "gateway_throttled";

    /// <summary>The gateway refused the service.</summary>
    public const string GatewayRefused = "gateway_refused";

    /// <summary>The answer was lost, so the result is unknown.</summary>
    public const string ResponseLost = "response_lost";

    /// <summary>The gateway did not accept the request as it is.</summary>
    public const string RequestRejected = "request_rejected";

    /// <summary>The gateway failed after the request may have been processed.</summary>
    public const string GatewayFailure = "gateway_failure";

    /// <summary>The enrollment code is wrong, used or expired.</summary>
    public const string CodeRejected = "code_rejected";

    /// <summary>The certificate received is not the one requested.</summary>
    public const string CertificateRejected = "certificate_rejected";

    /// <summary>The certificate in use has expired.</summary>
    public const string CertificateExpired = "certificate_expired";

    /// <summary>A private key cannot be used.</summary>
    public const string KeyUnavailable = "key_unavailable";

    /// <summary>The service or its tools are not there, or not as configured.</summary>
    public const string ServiceUnusable = "service_unusable";

    /// <summary>The certificate could not be installed in the service, which went back to the previous one.</summary>
    public const string InstallationFailed = "installation_failed";

    /// <summary>The previous certificate could not be put back.</summary>
    public const string RollbackFailed = "rollback_failed";

    /// <summary>An administrator put the previous certificate back.</summary>
    public const string RolledBack = "rolled_back";

    /// <summary>The service does not present the certificate in use.</summary>
    public const string ServiceCheckFailed = "service_check_failed";

    /// <summary>The disk or its rights prevented a write.</summary>
    public const string StorageFailure = "storage_failure";
}

/// <summary>What a person must do.</summary>
public enum RequiredAction
{
    /// <summary>Nothing.</summary>
    None,

    /// <summary>Open the enrollment again on the gateway and run "enroll" with the new code.</summary>
    NewCode,

    /// <summary>Correct the configuration of the client.</summary>
    CheckConfiguration,

    /// <summary>Look at the service that uses the certificate.</summary>
    CheckService,

    /// <summary>Ask the administrator of the gateway.</summary>
    ContactGatewayAdministrator,
}

/// <summary>Last error met.</summary>
/// <param name="Code">One of <see cref="ErrorCodes"/>.</param>
/// <param name="Message">Explanation in English, without any secret.</param>
/// <param name="At">Date.</param>
/// <param name="HttpStatus">Status of the HTTP answer, if there was one.</param>
/// <param name="Action">What a person must do.</param>
public sealed record ErrorRecord(
    string Code, string Message, DateTimeOffset At, int? HttpStatus = null, RequiredAction Action = RequiredAction.None);

/// <summary>Everything that is stored about a service.</summary>
public sealed record ServiceState
{
    /// <summary>Version of this format, so that a later program can recognize it.</summary>
    public int Format { get; init; } = 1;

    /// <summary>Certificate in use.</summary>
    public Generation? Active { get; init; }

    /// <summary>Certificate used before, kept for a while.</summary>
    public Generation? Previous { get; init; }

    /// <summary>Date on which the previous certificate and its key are removed.</summary>
    public DateTimeOffset? PreviousUntil { get; init; }

    /// <summary>Last operation.</summary>
    public Operation? Operation { get; init; }

    /// <summary>End of the last successful operation.</summary>
    public DateTimeOffset? LastSuccess { get; init; }

    /// <summary>State of the gateway at the last contact.</summary>
    public GatewayStatus Gateway { get; init; }

    /// <summary>State of the service at the last check.</summary>
    public ServiceHealth Health { get; init; }

    /// <summary>Last error, removed by a success.</summary>
    public ErrorRecord? LastError { get; init; }

    /// <summary>Tells whether the gateway refused the service and nobody lifted the block.</summary>
    public bool IsBlocked => Operation?.State == OperationState.BlockedByGateway;
}
