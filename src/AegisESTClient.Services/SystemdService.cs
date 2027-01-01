//===============================================================================================================
// Name        : SystemdService.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Restarts a service of systemd.
// Description : The interface lets the tests start the service themselves, without systemd.
//===============================================================================================================

using System.Runtime.Versioning;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>Service manager of the system.</summary>
public interface IServiceControl
{
    /// <summary>Restarts the service, and waits until it says that it is ready.</summary>
    /// <exception cref="ServiceAdapterException">It did not start.</exception>
    Task RestartAsync();

    /// <summary>Tells whether the service runs.</summary>
    Task<bool> IsActiveAsync();
}

/// <summary>Service of systemd.</summary>
/// <param name="unit">Name such as <c>rsyslog.service</c>.</param>
[SupportedOSPlatform("linux")]
public sealed class SystemdService(string unit) : IServiceControl
{
    private const string Tool = "/usr/bin/systemctl";

    /// <inheritdoc/>
    public async Task RestartAsync()
    {
        // systemd refuses a service that restarts too often. An installation and its rollback, soon after other restarts,
        // would then leave the service stopped. This puts its counter back to zero.
        await ProcessRunner.RunAsync(Tool, "reset-failed", unit).ConfigureAwait(false);
        if (await ProcessRunner.RunAsync(Tool, "restart", unit).ConfigureAwait(false) is (not 0, var output))
        {
            throw new ServiceAdapterException($"{unit} did not restart: {output}");
        }
    }

    /// <inheritdoc/>
    public async Task<bool> IsActiveAsync() =>
        (await ProcessRunner.RunAsync(Tool, "is-active", "--quiet", unit).ConfigureAwait(false)).ExitCode == 0;
}
