//===============================================================================================================
// Name        : WindowsServices.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Stops and starts services of Windows.
// Description : Waits for the real end of each action, because the next step depends on it.
//===============================================================================================================

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>Services of this machine, designated by their short name.</summary>
[SupportedOSPlatform("windows")]
public static partial class WindowsServices
{
    private const uint Connect = 1;
    private const uint QueryStatus = 4;
    private const uint EnumerateDependents = 8;
    private const uint StartRight = 0x10;
    private const uint StopRight = 0x20;
    private const uint StopControl = 1;
    private const uint Stopped = 1;
    private const uint Running = 4;
    private const uint ActiveOnly = 1;
    private const int AlreadyRunning = 1056;
    private const int NotActive = 1062;

    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);

    /// <summary>Tells whether a service runs.</summary>
    /// <exception cref="ServiceAdapterException">It does not exist.</exception>
    public static bool IsRunning(string name) => Use(name, QueryStatus, service => GetState(name, service) == Running);

    /// <summary>Returns the running services that would stop with this one.</summary>
    public static unsafe IReadOnlyList<string> GetRunningDependents(string name) => Use(name, EnumerateDependents, service =>
    {
        _ = EnumDependentServices(service, ActiveOnly, null, 0, out var needed, out _);
        if (needed == 0)
        {
            return [];
        }

        var buffer = NativeMemory.AllocZeroed(needed);
        try
        {
            if (!EnumDependentServices(service, ActiveOnly, (DependentService*)buffer, needed, out _, out var count))
            {
                throw Failure(name, "read", Marshal.GetLastPInvokeError());
            }

            var names = new List<string>();
            for (var i = 0; i < count; i++)
            {
                names.Add(Marshal.PtrToStringUni(((DependentService*)buffer)[i].Name)!);
            }

            return names;
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    });

    /// <summary>Stops a service and waits. Does nothing if it is stopped.</summary>
    public static Task StopAsync(string name) => ChangeAsync(
        name, "stop", StopRight, Stopped, NotActive, service => ControlService(service, StopControl, out _));

    /// <summary>Starts a service and waits. Does nothing if it runs.</summary>
    public static Task StartAsync(string name) => ChangeAsync(
        name, "start", StartRight, Running, AlreadyRunning, service => StartService(service, 0, 0));

    private static async Task ChangeAsync(
        string name, string action, uint right, uint target, int alreadyDone, Func<nint, bool> change)
    {
        Use(name, right, service => change(service) || Marshal.GetLastPInvokeError() is var error && error == alreadyDone
            ? true
            : throw Failure(name, action, error));
        var watch = Stopwatch.StartNew();
        while (Use(name, QueryStatus, service => GetState(name, service)) is var state && state != target)
        {
            // A service that fails while it starts is stopped again.
            if (watch.Elapsed > Timeout || (target == Running && state == Stopped))
            {
                throw new ServiceAdapterException($"The service {name} did not {action}.");
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
        }
    }

    private static uint GetState(string name, nint service) => QueryServiceStatus(service, out var status)
        ? status.State
        : throw Failure(name, "read", Marshal.GetLastPInvokeError());

    private static ServiceAdapterException Failure(string name, string action, int error) =>
        new($"The service {name} cannot be used ({action}): {new Win32Exception(error).Message}");

    private static T Use<T>(string name, uint rights, Func<nint, T> action)
    {
        var manager = OpenSCManager(null, null, Connect);
        if (manager == 0)
        {
            throw Failure(name, "open", Marshal.GetLastPInvokeError());
        }

        nint service = 0;
        try
        {
            service = OpenService(manager, name, rights);
            return service == 0 ? throw Failure(name, "open", Marshal.GetLastPInvokeError()) : action(service);
        }
        finally
        {
            if (service != 0)
            {
                _ = CloseServiceHandle(service);
            }

            _ = CloseServiceHandle(manager);
        }
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint OpenSCManager(string? machine, string? database, uint rights);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint OpenService(nint manager, string name, uint rights);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(nint handle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatus(nint service, out ServiceStatus status);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ControlService(nint service, uint control, out ServiceStatus status);

    [LibraryImport("advapi32.dll", EntryPoint = "StartServiceW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool StartService(nint service, uint count, nint arguments);

    [LibraryImport("advapi32.dll", EntryPoint = "EnumDependentServicesW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool EnumDependentServices(
        nint service, uint state, DependentService* services, uint length, out uint needed, out uint count);

    /// <summary><c>SERVICE_STATUS</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint Kind;
        public uint State;
        public uint Controls;
        public uint ExitCode;
        public uint SpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    /// <summary><c>ENUM_SERVICE_STATUSW</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct DependentService
    {
        public nint Name;
        public nint DisplayName;
        public ServiceStatus Status;
    }
}
