//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Starts the client.
// Description : Connects the command line to the console of the system.
//===============================================================================================================

using System.Runtime.InteropServices;
using System.Text;
using AegisESTClient.Cli;

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    // The state on the disk is always usable, but ending the current step avoids a lost answer.
    e.Cancel = true;
    stop.Cancel();
};

// systemd stops a pass with SIGTERM.
using var terminated = PosixSignalRegistration.Create(PosixSignal.SIGTERM, c =>
{
    c.Cancel = true;
    stop.Cancel();
});
return await new ClientApplication(new(Console.Out, Console.Error, ReadCode, TimeProvider.System))
    .RunAsync(args, stop.Token).ConfigureAwait(false);

// Reads the enrollment code without showing it. A script can also send it on the standard input.
static string? ReadCode()
{
    if (Console.IsInputRedirected)
    {
        return Console.In.ReadLine();
    }

    Console.Error.Write("Enrollment code: ");
    var code = new StringBuilder();
    while (Console.ReadKey(intercept: true) is { Key: not ConsoleKey.Enter } key)
    {
        if (key.Key == ConsoleKey.Backspace)
        {
            code.Length = Math.Max(0, code.Length - 1);
        }
        else if (!char.IsControl(key.KeyChar))
        {
            code.Append(key.KeyChar);
        }
    }

    Console.Error.WriteLine();
    return code.ToString();
}
