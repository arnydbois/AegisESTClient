//===============================================================================================================
// Name        : ClientConfiguration.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads and checks the configuration.
// Description : - A field that is not known is refused: a typing error must not pass unnoticed.
//               - No secret is ever expected here.
//===============================================================================================================

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using AegisESTClient.Core;
using AegisESTClient.Services;

namespace AegisESTClient.Cli;

/// <summary>The configuration cannot be used. The message says what to correct.</summary>
public sealed class ConfigurationException : Exception
{
    /// <summary>Creates the exception.</summary>
    public ConfigurationException()
    {
    }

    /// <summary>Creates the exception.</summary>
    public ConfigurationException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception.</summary>
    public ConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Configuration, once checked.</summary>
/// <param name="Gateway">Address of the gateway.</param>
/// <param name="TrustedAuthorities">Trusted certificates (DER).</param>
/// <param name="DataDirectory">Folder of the keys and states.</param>
/// <param name="Services">Services.</param>
public sealed record ClientConfiguration(
    Uri Gateway, IReadOnlyList<byte[]> TrustedAuthorities, string DataDirectory, IReadOnlyList<ServiceDefinition> Services)
{
    /// <summary>Settings of the services that are rsyslog. There is one at most.</summary>
    public IReadOnlyDictionary<string, RsyslogSettings> Rsyslog { get; init; } = new Dictionary<string, RsyslogSettings>();

    /// <summary>Default folder of the configuration.</summary>
    public static string DefaultDirectory => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AegisESTClient")
        : "/etc/aegisest-client";

    /// <summary>Default folder of the keys and states.</summary>
    public static string DefaultDataDirectory => OperatingSystem.IsWindows() ? DefaultDirectory : "/var/lib/aegisest-client";

    /// <summary>Settings of the services that are sites of IIS.</summary>
    public IReadOnlyDictionary<string, IisSettings> Iis { get; init; } = new Dictionary<string, IisSettings>();

    /// <summary>Loads a file, and refuses it if an ordinary account could change it.</summary>
    /// <exception cref="ConfigurationException">Something must be corrected.</exception>
    public static ClientConfiguration Load(string path, IProtectedStorage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        path = Path.GetFullPath(path);
        var file = Parse(Read(path, storage), path);
        if (!Uri.TryCreate(file.Gateway.Url, UriKind.Absolute, out var gateway) || gateway.Scheme != Uri.UriSchemeHttps
            || gateway.PathAndQuery != "/" || gateway.UserInfo.Length > 0 || gateway.Fragment.Length > 0)
        {
            throw new ConfigurationException("gateway.url must be an address such as https://est.example.com:8443.");
        }

        var folder = Path.GetDirectoryName(path)!;
        var authorities = ReadAuthorities(Path.Combine(folder, file.Gateway.TrustedAuthorities), storage);
        if (file.Services.Count == 0)
        {
            throw new ConfigurationException("services must contain at least one service.");
        }

        var services = file.Services.Select(s => CheckService(s.Key, s.Value)).ToList();

        // For the gateway, a new certificate replaces the one that the device had. Two services with the same device
        // would replace each other's.
        if (services.GroupBy(s => (s.Device.ToUpperInvariant(), s.Label)).FirstOrDefault(g => g.Count() > 1) is { } same)
        {
            throw new ConfigurationException(
                $"The services {string.Join(" and ", same.Select(s => s.Id))} use the same device. Each one needs its own.");
        }

        var rsyslog = file.Services.Where(s => s.Value.Rsyslog is not null)
            .ToDictionary(s => s.Key, s => CheckRsyslog(s.Key, s.Value.Rsyslog!));
        if (rsyslog.Count > 1)
        {
            throw new ConfigurationException(
                $"The services {string.Join(" and ", rsyslog.Keys)} are both rsyslog, which has only one certificate.");
        }

        var iis = file.Services.Where(s => s.Value.Iis is not null).ToDictionary(s => s.Key, s => CheckIis(s.Key, s.Value.Iis!));
        if (iis.Values.SelectMany(s => s.Bindings).GroupBy(b => b.ToString(), StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault(g => g.Count() > 1) is { } shared)
        {
            throw new ConfigurationException($"The binding {shared.Key} is used twice. It has only one certificate.");
        }

        return new(
            gateway, authorities,
            file.DataDirectory is null ? DefaultDataDirectory : Path.Combine(folder, file.DataDirectory), services)
        {
            Rsyslog = rsyslog,
            Iis = iis,
        };
    }

    private static IisSettings CheckIis(string id, IisSection section)
    {
        ConfigurationException Error(string message) => new($"services.{id}: {message}");
        if (!OperatingSystem.IsWindows())
        {
            throw Error("iis is only supported on Windows.");
        }

        var bindings = section.Bindings.Select(b => HttpBinding.Parse(b)
            ?? throw Error($"\"{b}\" is not a binding such as 0.0.0.0:443 or www.example.com:443.")).ToList();
        if (bindings.Count == 0)
        {
            throw Error("iis.bindings must contain at least one binding.");
        }

        return section.CheckPath.Length > 0 && (section.CheckPath[0] != '/' || section.CheckPath.Any(c => c is <= ' ' or > '~'))
            ? throw Error("iis.check_path must begin with a slash.")
            : new(bindings, section.RestartServices, section.CheckPath);
    }

    private static RsyslogSettings CheckRsyslog(string id, RsyslogSection section)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new ConfigurationException($"services.{id}: rsyslog is only supported on Linux.");
        }

        return section.Port is < 1 or > 65535 ? throw new ConfigurationException($"services.{id}: rsyslog.port is not valid.")
            : !IPAddress.TryParse(section.Address, out var address) || address.Equals(IPAddress.Any)
                || address.Equals(IPAddress.IPv6Any)
            ? throw new ConfigurationException($"services.{id}: rsyslog.address must be an address of this machine.")
            : new(new(address, section.Port), section.CheckMessage);
    }

    private static byte[] Read(string path, IProtectedStorage storage)
    {
        try
        {
            if (!File.Exists(path))
            {
                throw new ConfigurationException($"The file {path} does not exist.");
            }

            return storage.FindWeakness(path) is { } weakness
                ? throw new ConfigurationException($"The file {path} is refused. {weakness}")
                : File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new ConfigurationException($"The file {path} cannot be read: {e.Message}", e);
        }
    }

    private static ConfigurationFile Parse(byte[] content, string path)
    {
        try
        {
            return JsonSerializer.Deserialize(content, ConfigurationJson.Default.ConfigurationFile)
                ?? throw new ConfigurationException($"The file {path} is empty.");
        }
        catch (JsonException e)
        {
            throw new ConfigurationException($"The file {path} is not valid: {e.Message}", e);
        }
    }

    private static List<byte[]> ReadAuthorities(string path, IProtectedStorage storage)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            certificates.ImportFromPem(System.Text.Encoding.ASCII.GetString(Read(path, storage)));
            if (!certificates.Any(Certificates.TrustedAuthorities.IsRoot))
            {
                throw new ConfigurationException($"The file {path} contains no root certificate in PEM form.");
            }

            return [.. certificates.Select(c => c.RawData)];
        }
        catch (CryptographicException e)
        {
            throw new ConfigurationException($"The file {path} cannot be read: {e.Message}", e);
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    private static ServiceDefinition CheckService(string id, ServiceSection section)
    {
        ConfigurationException Error(string message) => new($"services.{id}: {message}");
        if (!ServiceDefinition.IsValidId(id))
        {
            throw Error("the identifier must have 1 to 64 lower case letters, digits and hyphens.");
        }

        // The name and the code are separated by a colon when they are sent (RFC 7617).
        if (section.Device.Length == 0 || section.Device.Any(c => c == ':' || char.IsControl(c)))
        {
            throw Error("device must be the name of the device in the gateway, without a colon.");
        }

        if (section.Label.Contains('/', StringComparison.Ordinal) || section.Label.Any(char.IsControl))
        {
            throw Error("label must be a single name.");
        }

        try
        {
            if (section.Subject.Length == 0 || new X500DistinguishedName(section.Subject).RawData.Length <= 2)
            {
                throw Error("subject is missing.");
            }
        }
        catch (CryptographicException e)
        {
            throw new ConfigurationException($"services.{id}: subject must look like CN=syslog.example.com.", e);
        }

        foreach (var name in section.DnsNames.Where(n => Uri.CheckHostName(n) != UriHostNameType.Dns))
        {
            throw Error($"\"{name}\" is not a DNS name.");
        }

        var addresses = new List<IPAddress>();
        foreach (var text in section.IpAddresses)
        {
            addresses.Add(IPAddress.TryParse(text, out var address) ? address : throw Error($"\"{text}\" is not an IP address."));
        }

        if (section.KeepPreviousDays is < 0 or > 365)
        {
            throw Error("keep_previous_days must be between 0 and 365.");
        }

        return new()
        {
            Id = id,
            Label = section.Label,
            Device = section.Device,
            Subject = section.Subject,
            DnsNames = section.DnsNames,
            IpAddresses = addresses,
            KeepPrevious = TimeSpan.FromDays(section.KeepPreviousDays),
        };
    }
}

/// <summary>Content of the file.</summary>
internal sealed record ConfigurationFile
{
    public required GatewaySection Gateway { get; init; }

    public string? DataDirectory { get; init; }

    public required Dictionary<string, ServiceSection> Services { get; init; }
}

/// <summary>Part about the gateway.</summary>
internal sealed record GatewaySection
{
    public required string Url { get; init; }

    public required string TrustedAuthorities { get; init; }
}

/// <summary>Part about a service.</summary>
/// <remarks>
/// The optional fields need "set": with "init", the generated code replaces their default values by nothing.
/// </remarks>
internal sealed record ServiceSection
{
    public string Label { get; set; } = "";

    public required string Device { get; init; }

    public required string Subject { get; init; }

    public List<string> DnsNames { get; set; } = [];

    public List<string> IpAddresses { get; set; } = [];

    public int KeepPreviousDays { get; set; } = 14;

    public RsyslogSection? Rsyslog { get; set; }

    public IisSection? Iis { get; set; }
}

/// <summary>Where a site of IIS listens.</summary>
internal sealed record IisSection
{
    public required List<string> Bindings { get; init; }

    public List<string> RestartServices { get; set; } = [];

    public string CheckPath { get; set; } = "/";
}

/// <summary>Where rsyslog listens.</summary>
internal sealed record RsyslogSection
{
    /// <summary>Port of syslog over TLS (RFC 5425).</summary>
    public int Port { get; set; } = 6514;

    public string Address { get; set; } = "127.0.0.1";

    public bool CheckMessage { get; set; } = true;
}

/// <summary>Description of the file for the JSON serializer, generated at build time.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true, RespectNullableAnnotations = true)]
[JsonSerializable(typeof(ConfigurationFile))]
internal sealed partial class ConfigurationJson : JsonSerializerContext;
