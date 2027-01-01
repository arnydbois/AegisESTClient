//===============================================================================================================
// Name        : RsyslogAdapter.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Installs certificates in rsyslog.
// Description : - Owns one small configuration file, which gives the paths of the key and of the certificate.
//               - The administrator keeps the TLS listener, with its driver, port and rules.
//               - rsyslog reads its certificate only when it starts: SIGHUP would not be enough.
//===============================================================================================================

using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>What the administrator chose for rsyslog.</summary>
/// <param name="EndPoint">Address of the TLS listener on this machine.</param>
/// <param name="ChecksMessage">Sends a test message after each installation, and looks for it.</param>
public sealed record RsyslogSettings(IPEndPoint EndPoint, bool ChecksMessage);

/// <summary>Files of rsyslog.</summary>
public sealed record RsyslogPaths
{
    /// <summary>The program.</summary>
    public string Program { get; init; } = "/usr/sbin/rsyslogd";

    /// <summary>Its main configuration.</summary>
    public string Configuration { get; init; } = "/etc/rsyslog.conf";

    /// <summary>The file of the client. Its name makes it come before the listeners, which need its content.</summary>
    public string Fragment { get; init; } = "/etc/rsyslog.d/00-aegisest-client.conf";

    /// <summary>Receives the test messages.</summary>
    public string CheckLog { get; init; } = "/var/log/aegisest-client-check.log";
}

/// <summary>Service of rsyslog.</summary>
/// <param name="settings">Choices of the administrator.</param>
/// <param name="paths">Files of rsyslog.</param>
/// <param name="control">Service manager.</param>
/// <param name="storage">Writes the configuration file.</param>
/// <param name="getFiles">Returns the key file and the certificate file.</param>
/// <param name="openIdentity">Returns the certificate with its key.</param>
/// <param name="delay">Between two checks, when the service is not ready. One second by default.</param>
[SupportedOSPlatform("linux")]
public sealed class RsyslogAdapter(
    RsyslogSettings settings, RsyslogPaths paths, IServiceControl control, IProtectedStorage storage,
    Func<Generation, (string Key, string Certificate)> getFiles, Func<Generation, X509Certificate2> openIdentity,
    TimeSpan? delay = null)
    : IServiceAdapter
{
    private const string CheckName = "aegisest-client-check";

    /// <summary>The service may need a moment after its start.</summary>
    private const int Attempts = 10;

    private readonly TimeSpan _delay = delay ?? TimeSpan.FromSeconds(1);

    /// <inheritdoc/>
    public async Task InspectAsync()
    {
        await CheckConfigurationAsync().ConfigureAwait(false);
        await CheckActiveAsync().ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task<string> BackUpAsync() =>
        File.Exists(paths.Fragment) ? await File.ReadAllTextAsync(paths.Fragment).ConfigureAwait(false) : "";

    /// <inheritdoc/>
    public Task InstallAsync(Generation generation)
    {
        var files = getFiles(generation);
        var text = new StringBuilder($"""
            # Written by AegisESTClient, and replaced at each renewal. Do not change it.
            global(
              defaultNetstreamDriverKeyFile={Quote(files.Key)}
              defaultNetstreamDriverCertFile={Quote(files.Certificate)}
            )

            """);
        if (settings.ChecksMessage)
        {
            // Only this machine can write there.
            text.Append($$"""

                # Message sent after each installation, to check that rsyslog receives it.
                if $programname == "{{CheckName}}" and $fromhost-ip == "{{settings.EndPoint.Address}}" then {
                  action(type="omfile" file={{Quote(paths.CheckLog)}} fileCreateMode="0640")
                  stop
                }

                """);
        }

        storage.Write(paths.Fragment, Encoding.UTF8.GetBytes(text.ToString()));
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public async Task ReloadAsync()
    {
        // With a wrong configuration, rsyslog could start without some of its rules, or not at all.
        await CheckConfigurationAsync().ConfigureAwait(false);
        await control.RestartAsync().ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task VerifyAsync(Generation? expected, VerificationDepth depth)
    {
        await CheckActiveAsync().ConfigureAwait(false);
        if (expected is null)
        {
            return;
        }

        var mark = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var sends = depth == VerificationDepth.Function && settings.ChecksMessage;
        var message = sends
            ? Encoding.ASCII.GetBytes($"<46>1 {DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ} localhost {CheckName} - - - {mark}\n")
            : [];
        using (var identity = openIdentity(expected))
        {
            await RetryAsync(() => TlsProbe.CheckAsync(settings.EndPoint, expected, identity, message)).ConfigureAwait(false);
        }

        if (sends)
        {
            await RetryAsync(() => FindAsync(mark)).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public Task RestoreAsync(string backup)
    {
        ArgumentNullException.ThrowIfNull(backup);
        if (backup.Length == 0)
        {
            File.Delete(paths.Fragment);
        }
        else
        {
            storage.Write(paths.Fragment, Encoding.UTF8.GetBytes(backup));
        }

        return Task.CompletedTask;
    }

    /// <summary>Writes a path as a constant of the configuration language of rsyslog.</summary>
    private static string Quote(string path) => path.Any(c => c is '"' or '\\' or '$' || char.IsControl(c))
        ? throw new ServiceAdapterException($"rsyslog cannot use the path {path}.")
        : $"\"{path}\"";

    private async Task RetryAsync(Func<Task> check)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await check().ConfigureAwait(false);
                return;
            }
            catch (ServiceAdapterException) when (attempt < Attempts)
            {
                await Task.Delay(_delay).ConfigureAwait(false);
            }
        }
    }

    private async Task FindAsync(string mark)
    {
        if (!File.Exists(paths.CheckLog)
            || !(await File.ReadAllTextAsync(paths.CheckLog).ConfigureAwait(false)).Contains(mark, StringComparison.Ordinal))
        {
            throw new ServiceAdapterException(
                "rsyslog presents the certificate, but the test message did not arrive. If its TLS listener has its own "
                + "rule set, or only accepts some clients, set check_message to false.");
        }
    }

    private async Task CheckConfigurationAsync()
    {
        if (await ProcessRunner.RunAsync(paths.Program, "-N1", "-f", paths.Configuration).ConfigureAwait(false)
            is (not 0, var output))
        {
            throw new ServiceAdapterException($"The configuration of rsyslog is not valid: {output}");
        }
    }

    private async Task CheckActiveAsync()
    {
        if (!await control.IsActiveAsync().ConfigureAwait(false))
        {
            throw new ServiceAdapterException("rsyslog is not running.");
        }
    }
}
