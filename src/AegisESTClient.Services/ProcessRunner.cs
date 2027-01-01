//===============================================================================================================
// Name        : ProcessRunner.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Runs the tools of the system.
// Description : - Absolute path and separate arguments: no shell reads them.
//               - A tool that does not end is stopped, with the processes that it started.
//===============================================================================================================

using System.ComponentModel;
using System.Diagnostics;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>Runs a program and waits for its end.</summary>
public static class ProcessRunner
{
    /// <summary>Longer than the 90 seconds that systemd gives to a service to start.</summary>
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(2);

    /// <summary>Returns the exit code, and what was written on both outputs, in one line.</summary>
    /// <exception cref="ServiceAdapterException">The program cannot start, or did not end.</exception>
    public static async Task<(int ExitCode, string Output)> RunAsync(string path, params string[] arguments)
    {
        var start = new ProcessStartInfo(path, arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = "/",
        };

        // The messages are written in the journal, so they do not depend on the language of the administrator.
        start.Environment["LC_ALL"] = "C";
        try
        {
            using var process = Process.Start(start)!;
            process.StandardInput.Close();
            using var limit = new CancellationTokenSource(Timeout);
            try
            {
                var output = process.StandardOutput.ReadToEndAsync(limit.Token);
                var error = process.StandardError.ReadToEndAsync(limit.Token);
                await process.WaitForExitAsync(limit.Token).ConfigureAwait(false);
                return (process.ExitCode, $"{await output.ConfigureAwait(false)}{await error.ConfigureAwait(false)}"
                    .Trim().ReplaceLineEndings(" "));
            }
            catch (OperationCanceledException e)
            {
                process.Kill(entireProcessTree: true);
                throw new ServiceAdapterException($"{path} did not end after {Timeout.TotalMinutes:0} minutes.", e);
            }
        }
        catch (Win32Exception e)
        {
            throw new ServiceAdapterException($"{path} cannot be run: {e.Message}", e);
        }
    }
}
