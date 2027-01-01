//===============================================================================================================
// Name        : ClientPlatform.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Chooses the modules of the system.
// Description : The only place where the program knows on which system it runs.
//===============================================================================================================

using System.Runtime.Versioning;
using AegisESTClient.Core;
using AegisESTClient.Platform.Linux;
using AegisESTClient.Platform.Windows;
using AegisESTClient.Services;

namespace AegisESTClient.Cli;

/// <summary>Files and keys of the current system.</summary>
public static class ClientPlatform
{
    /// <summary>Returns the protected files.</summary>
    public static IProtectedStorage CreateStorage() =>
        OperatingSystem.IsWindows() ? new WindowsStorage()
        : OperatingSystem.IsLinux() ? new LinuxStorage()
        : throw new PlatformNotSupportedException("Only Windows and Linux are supported.");

    /// <summary>Returns the keys.</summary>
    public static IKeyStore CreateKeyStore(IProtectedStorage storage, string dataDirectory) =>
        OperatingSystem.IsWindows() ? new WindowsKeyStore(storage, dataDirectory)
        : OperatingSystem.IsLinux() ? new LinuxKeyStore(storage, dataDirectory)
        : throw new PlatformNotSupportedException("Only Windows and Linux are supported.");

    /// <summary>Returns what installs the certificate of a service, or <see langword="null"/> if it only needs files.</summary>
    public static IServiceAdapter? CreateAdapter(
        string service, ClientConfiguration configuration, IProtectedStorage storage, IKeyStore keys)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return OperatingSystem.IsLinux() && configuration.Rsyslog.TryGetValue(service, out var rsyslog)
            ? CreateRsyslog(service, rsyslog, storage, keys)
            : OperatingSystem.IsWindows() && configuration.Iis.TryGetValue(service, out var iis)
            ? new IisAdapter(iis, g => keys.OpenIdentity(service, g))
            : null;
    }

    [SupportedOSPlatform("linux")]
    private static RsyslogAdapter CreateRsyslog(
        string service, RsyslogSettings settings, IProtectedStorage storage, IKeyStore keys)
    {
        var files = (LinuxKeyStore)keys;
        return new RsyslogAdapter(
            settings, new(), new SystemdService("rsyslog.service"), storage, g => files.GetFiles(service, g.Id),
            g => files.OpenIdentity(service, g));
    }
}
