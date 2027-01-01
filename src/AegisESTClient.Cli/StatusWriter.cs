//===============================================================================================================
// Name        : StatusWriter.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Writes the status file of a service.
// Description : Translates the stored state to the contract. Nothing else must write this file.
//===============================================================================================================

using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Contract;
using AegisESTClient.Core;

namespace AegisESTClient.Cli;

/// <summary>Publishes the state of the services for the monitoring tools.</summary>
public sealed class StatusWriter(IProtectedStorage storage, string dataDirectory, TimeProvider clock)
{
    /// <summary>Version of the client.</summary>
    public static string ClientVersion { get; } =
        typeof(StatusWriter).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;

    /// <summary>Replaces the file of a service.</summary>
    /// <param name="service">Identifier.</param>
    /// <param name="state">Stored state.</param>
    /// <param name="error">Error that could not be stored, if any.</param>
    public void Write(string service, ServiceState state, ErrorRecord? error = null)
    {
        var folder = Path.Combine(dataDirectory, "status");
        storage.CreateDirectory(dataDirectory, FolderAccess.Traverse);
        storage.CreateDirectory(folder, FolderAccess.Group);
        storage.Write(
            Path.Combine(folder, service + ".json"), Describe(service, state, clock.GetUtcNow(), error).Write(),
            FolderAccess.Group);
    }

    /// <summary>Translates a state to the contract.</summary>
    public static StatusDocument Describe(
        string service, ServiceState state, DateTimeOffset now, ErrorRecord? error = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        error ??= state.LastError;
        var operation = state.Operation;
        using var certificate = state.Active is { } active
            ? X509CertificateLoader.LoadCertificate(active.Certificate)
            : null;
        return new()
        {
            ClientVersion = ClientVersion,
            WrittenAt = now,
            Os = OperatingSystem.IsWindows() ? "windows" : "linux",
            ServiceId = service,
            CertificateSerial = certificate?.SerialNumber,
            CertificateThumbprint = certificate?.GetCertHashString(HashAlgorithmName.SHA256),
            NotAfter = state.Active?.NotAfter,
            LastSuccess = state.LastSuccess,
            NextRenewal = NextRenewal(state, now),
            OperationId = operation?.Id,
            OperationType = operation?.Type switch
            {
                OperationType.InitialEnrollment => "initial_enrollment",
                OperationType.Rekey => "rekey",
                _ => null,
            },
            OperationState = (operation?.State ?? OperationState.Idle).ToString(),

            ServiceStatus = state.Health switch
            {
                ServiceHealth.Ok => "ok",
                ServiceHealth.Degraded => "degraded",
                ServiceHealth.Down => "down",
                _ => "unknown",
            },
            GatewayStatus = state.Gateway switch
            {
                GatewayStatus.Ok => "ok",
                GatewayStatus.Unreachable => "unreachable",
                GatewayStatus.Unavailable => "unavailable",
                GatewayStatus.Throttled => "throttled",
                GatewayStatus.Refused => "refused",
                GatewayStatus.Untrusted => "untrusted",
                _ => "unknown",
            },
            AlertLevel = Level(state, error, now) switch
            {
                AlertLevel.Warning => "warning",
                AlertLevel.Critical => "critical",
                AlertLevel.Major => "major",
                AlertLevel.Expired => "expired",
                _ => "none",
            },
            LastError = error is null ? null : new(error.Code, error.Message, error.At, error.HttpStatus),
            ActionRequired = error?.Action switch
            {
                RequiredAction.NewCode => "new_code",
                RequiredAction.CheckConfiguration => "check_configuration",
                RequiredAction.CheckService => "check_service",
                RequiredAction.ContactGatewayAdministrator => "contact_gateway_admin",
                _ => null,
            },
        };
    }

    /// <summary>A block or a service that is down is critical at once, and anything that waits for a person deserves a warning.</summary>
    private static AlertLevel Level(ServiceState state, ErrorRecord? error, DateTimeOffset now)
    {
        var level = state.Active is { } active
            ? RenewalSchedule.Level(active.NotBefore, active.NotAfter, now)
            : AlertLevel.None;
        var minimum = state.IsBlocked || state.Health == ServiceHealth.Down ? AlertLevel.Critical
            : error is { Action: not RequiredAction.None } || state.Health == ServiceHealth.Degraded ? AlertLevel.Warning
            : AlertLevel.None;
        return level > minimum ? level : minimum;
    }

    private static DateTimeOffset? NextRenewal(ServiceState state, DateTimeOffset now)
    {
        if (state.Operation is { InProgress: true } operation)
        {
            return operation.NotBefore;
        }

        // The certificate exists, and its installation will be tried again.
        if (state.Operation is { State: OperationState.Failed, Candidate: not null, NotBefore: { } retry })
        {
            return retry;
        }

        var stopped = state.IsBlocked || state.Operation is { State: OperationState.Failed, Type: OperationType.Rekey };
        return state.Active is { } active && !stopped && now < active.NotAfter
            ? RenewalSchedule.RenewalDate(active.NotBefore, active.NotAfter)
            : null;
    }
}
