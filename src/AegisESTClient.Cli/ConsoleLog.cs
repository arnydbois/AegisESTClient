//===============================================================================================================
// Name        : ConsoleLog.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Journal on the standard error.
// Description : Under systemd, each line begins with its level, which the journal understands (sd-daemon).
//===============================================================================================================

using AegisESTClient.Core;

namespace AegisESTClient.Cli;

/// <summary>Writes one line for each event.</summary>
/// <param name="output">Destination.</param>
/// <param name="forJournal">Writes the level as systemd expects it.</param>
public sealed class ConsoleLog(TextWriter output, bool forJournal) : IClientLog
{
    /// <inheritdoc/>
    public void Information(string message) => output.WriteLine(forJournal ? $"<6>{message}" : message);

    /// <inheritdoc/>
    public void Warning(string message) => output.WriteLine(forJournal ? $"<4>{message}" : $"Warning: {message}");

    /// <inheritdoc/>
    public void Failure(string message) => output.WriteLine(forJournal ? $"<3>{message}" : $"Error: {message}");
}
