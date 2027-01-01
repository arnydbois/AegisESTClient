//===============================================================================================================
// Name        : EventLog.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Journal of Windows.
// Description : The scheduled task has no console. The installer declares the source of these events.
//===============================================================================================================

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using AegisESTClient.Core;

namespace AegisESTClient.Cli;

/// <summary>Writes one event for each message, in the application log.</summary>
[SupportedOSPlatform("windows")]
public sealed partial class EventLog : IClientLog
{
    private const string Source = "AegisESTClient";
    private const ushort Error = 1;
    private const ushort WarningKind = 2;
    private const ushort InformationKind = 4;

    /// <inheritdoc/>
    public void Information(string message) => Write(InformationKind, message);

    /// <inheritdoc/>
    public void Warning(string message) => Write(WarningKind, message);

    /// <inheritdoc/>
    public void Failure(string message) => Write(Error, message);

    /// <summary>A journal that cannot be written never stops a renewal: the status file also shows the errors.</summary>
    private static void Write(ushort kind, string message)
    {
        var source = RegisterEventSource(null, Source);
        if (source != 0)
        {
            _ = ReportEvent(source, kind, 0, kind, 0, 1, 0, [message], 0);
            _ = DeregisterEventSource(source);
        }
    }

    [LibraryImport("advapi32.dll", EntryPoint = "RegisterEventSourceW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint RegisterEventSource(string? server, string source);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeregisterEventSource(nint source);

    [LibraryImport("advapi32.dll", EntryPoint = "ReportEventW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReportEvent(
        nint source, ushort kind, ushort category, uint identifier, nint account, ushort count, uint length, string[] texts,
        nint data);
}
