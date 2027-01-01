//===============================================================================================================
// Name        : LabRsyslog.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : A real rsyslog, without systemd.
// Description : - Has its own folder, and does not touch the one of the system.
//               - Runs a copy of the program: AppArmor would forbid this folder to the original.
//===============================================================================================================

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using AegisESTClient.Cli;
using AegisESTClient.Core;
using AegisESTClient.Platform.Linux;
using AegisESTClient.Services;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Services;

/// <summary>rsyslog of a test.</summary>
[SupportedOSPlatform("linux")]
public sealed class LabRsyslog : IServiceControl, IDisposable
{
    public const string Original = "/usr/sbin/rsyslogd";
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("aegisest-rsyslog-");
    private Process? _process;

    public LabRsyslog(string driver, string listener = "")
    {
        Driver = driver;
        using (var free = new TcpListener(IPAddress.Loopback, 0))
        {
            free.Start();
            Port = ((IPEndPoint)free.LocalEndpoint).Port;
        }

        _folder.CreateSubdirectory("rsyslog.d");
        Paths = new()
        {
            Program = Path.Combine(_folder.FullName, "rsyslogd"),
            Configuration = Path.Combine(_folder.FullName, "rsyslog.conf"),
            Fragment = Path.Combine(_folder.FullName, "rsyslog.d", "00-aegisest-client.conf"),
            CheckLog = Path.Combine(_folder.FullName, "check.log"),
        };
        File.Copy(Original, Paths.Program);
        File.WriteAllText(Paths.Configuration, $"""
            global(workDirectory="{_folder.FullName}")
            include(file="{_folder.FullName}/rsyslog.d/*.conf")

            """);
        WriteListener(listener);
    }

    public int Port { get; }

    public RsyslogPaths Paths { get; }

    private string Driver { get; }

    /// <summary>Writes the part of the administrator.</summary>
    public void WriteListener(string settings = "", string input = "", string extra = "") =>
        File.WriteAllText(Path.Combine(_folder.FullName, "rsyslog.d", "50-listener.conf"), $$"""
            module(load="imtcp" streamDriver.name="{{Driver}}" streamDriver.mode="1" {{(settings.Length == 0 ? "streamDriver.authMode=\"anon\"" : settings)}})
            {{extra}}
            input(type="imtcp" address="127.0.0.1" port="{{Port}}" {{input}})
            action(type="omfile" file="{{_folder.FullName}}/all.log")

            """);

    /// <summary>Gives this service to a machine.</summary>
    public RsyslogAdapter Connect(LabMachine machine, bool checksMessage = true)
    {
        var keys = (LinuxKeyStore)machine.Keys;
        var adapter = new RsyslogAdapter(
            new(new(IPAddress.Loopback, Port), checksMessage), Paths, this, ClientPlatform.CreateStorage(),
            g => keys.GetFiles(machine.Service.Id, g.Id), g => keys.OpenIdentity(machine.Service.Id, g),
            TimeSpan.FromMilliseconds(200));
        machine.Adapter = adapter;
        machine.Restart();
        return adapter;
    }

    public async Task RestartAsync()
    {
        await StopAsync();
        var start = new ProcessStartInfo(
            Paths.Program, ["-n", "-f", Paths.Configuration, "-i", Path.Combine(_folder.FullName, "pid")])
        {
            RedirectStandardError = true,
        };
        _process = Process.Start(start)!;
        _process.ErrorDataReceived += (_, e) => TestContext.Current.SendDiagnosticMessage("{0}", e.Data ?? "");
        _process.BeginErrorReadLine();
    }

    public Task<bool> IsActiveAsync() => Task.FromResult(_process is { HasExited: false });

    public void Dispose()
    {
        _process?.Kill();
        _process?.Dispose();
        _folder.Delete(recursive: true);
    }

    private async Task StopAsync()
    {
        if (_process is { } process)
        {
            process.Kill();
            await process.WaitForExitAsync();
            process.Dispose();
        }
    }
}
