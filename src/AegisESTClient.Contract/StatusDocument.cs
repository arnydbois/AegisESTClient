//===============================================================================================================
// Name        : StatusDocument.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Status file that monitoring tools read.
// Description : - Contract 1.0, described by contract/status-1.0.schema.json.
//               - Adding a field or a value raises the minor number. Removing one, or changing its meaning, raises the major one.
//               - Contains no secret.
//===============================================================================================================

using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisESTClient.Contract;

/// <summary>Last error of a service.</summary>
/// <param name="Code">Stable code.</param>
/// <param name="Message">Explanation in English.</param>
/// <param name="At">Date, in UTC.</param>
/// <param name="HttpStatus">Status of the HTTP answer, absent if there was none.</param>
public sealed record StatusError(
    string Code,
    string Message,
    DateTimeOffset At,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? HttpStatus);

/// <summary>State of a service. Every field is always present, even null, except the optional ones.</summary>
public sealed record StatusDocument
{
    /// <summary>Version of this contract.</summary>
    public const string CurrentVersion = "1.0";

    /// <summary>Version of the contract, as major.minor.</summary>
    public string ContractVersion { get; init; } = CurrentVersion;

    /// <summary>Version of the client.</summary>
    public required string ClientVersion { get; init; }

    /// <summary>Date of this file. An old one reveals a client that no longer runs.</summary>
    public required DateTimeOffset WrittenAt { get; init; }

    /// <summary>"windows" or "linux".</summary>
    public required string Os { get; init; }

    /// <summary>Identifier of the service.</summary>
    public required string ServiceId { get; init; }

    /// <summary>Serial number, in upper case hexadecimal.</summary>
    public string? CertificateSerial { get; init; }

    /// <summary>SHA-256 of the certificate, in upper case hexadecimal.</summary>
    public string? CertificateThumbprint { get; init; }

    /// <summary>End of validity of the certificate in use.</summary>
    public DateTimeOffset? NotAfter { get; init; }

    /// <summary>End of the last successful operation.</summary>
    public DateTimeOffset? LastSuccess { get; init; }

    /// <summary>Next planned attempt, or null if nothing is planned.</summary>
    public DateTimeOffset? NextRenewal { get; init; }

    /// <summary>Identifier of the last operation.</summary>
    public Guid? OperationId { get; init; }

    /// <summary>"initial_enrollment" or "rekey".</summary>
    public string? OperationType { get; init; }

    /// <summary>State of the last operation, such as "Completed" or "BlockedByGateway".</summary>
    public required string OperationState { get; init; }

    /// <summary>"ok", "degraded", "down" or "unknown".</summary>
    public required string ServiceStatus { get; init; }

    /// <summary>"ok", "unreachable", "unavailable", "throttled", "refused", "untrusted" or "unknown".</summary>
    public required string GatewayStatus { get; init; }

    /// <summary>"none", "warning", "critical", "major" or "expired".</summary>
    public required string AlertLevel { get; init; }

    /// <summary>Last error, or null after a success.</summary>
    public StatusError? LastError { get; init; }

    /// <summary>
    /// "new_code", "check_configuration", "check_service" or "contact_gateway_admin". Absent if nobody has to act.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ActionRequired { get; init; }

    /// <summary>Writes the document in UTF-8.</summary>
    public byte[] Write() => JsonSerializer.SerializeToUtf8Bytes(this, ContractJson.Default.StatusDocument);

    /// <summary>Reads a document. Unknown fields, added by a later version, are ignored.</summary>
    public static StatusDocument? Read(ReadOnlySpan<byte> content) =>
        JsonSerializer.Deserialize(content, ContractJson.Default.StatusDocument);
}

/// <summary>Description of the contract for the JSON serializer, generated at build time.</summary>
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(StatusDocument))]
internal sealed partial class ContractJson : JsonSerializerContext;
