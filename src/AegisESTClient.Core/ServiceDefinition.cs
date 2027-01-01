//===============================================================================================================
// Name        : ServiceDefinition.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What the administrator configures for a service.
// Description : Each service has its own device in the inventory of the gateway, so its own certificate and key.
//===============================================================================================================

using System.Net;

namespace AegisESTClient.Core;

/// <summary>A service that needs a certificate.</summary>
public sealed record ServiceDefinition
{
    /// <summary>Longest identifier.</summary>
    public const int MaximumIdLength = 64;

    /// <summary>Identifier: lower case letters, digits and hyphens.</summary>
    public required string Id { get; init; }

    /// <summary>EST label of the profile, or an empty text.</summary>
    public string Label { get; init; } = "";

    /// <summary>Name of the device in the inventory of the gateway.</summary>
    public required string Device { get; init; }

    /// <summary>Subject, for example "CN=syslog.example.com".</summary>
    public required string Subject { get; init; }

    /// <summary>DNS names.</summary>
    public IReadOnlyList<string> DnsNames { get; init; } = [];

    /// <summary>IP addresses.</summary>
    public IReadOnlyList<IPAddress> IpAddresses { get; init; } = [];

    /// <summary>Time during which the previous certificate is kept.</summary>
    public TimeSpan KeepPrevious { get; init; } = TimeSpan.FromDays(14);

    /// <summary>
    /// Tells whether an identifier is valid. It becomes the name of a folder and of a key, so nothing else is accepted.
    /// </summary>
    public static bool IsValidId(string? id) =>
        id is { Length: > 0 and <= MaximumIdLength } && id.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-');
}
