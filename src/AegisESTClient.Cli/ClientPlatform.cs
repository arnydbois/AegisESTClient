//===============================================================================================================
// Name        : ClientPlatform.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Chooses the modules of the system.
// Description : The only place where the program knows on which system it runs.
//===============================================================================================================

using AegisESTClient.Core;
using AegisESTClient.Platform.Linux;
using AegisESTClient.Platform.Windows;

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
}
