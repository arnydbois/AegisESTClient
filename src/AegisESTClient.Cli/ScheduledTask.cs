//===============================================================================================================
// Name        : ScheduledTask.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Hourly task of Windows.
// Description : - Runs as SYSTEM, without a resident service.
//               - Each server has its own minute, so that they do not all call the gateway together. A missed hour is caught up.
//===============================================================================================================

using System.Security;
using System.Text;
using AegisESTClient.Core;
using AegisESTClient.Services;

namespace AegisESTClient.Cli;

/// <summary>Creates the task that runs a pass.</summary>
internal static class ScheduledTask
{
    /// <summary>Creates the task, or replaces it.</summary>
    /// <exception cref="ServiceAdapterException">Windows refused it.</exception>
    public static async Task CreateAsync(IProtectedStorage storage)
    {
        // The configuration will come there. Only the administrators can change this folder.
        storage.CreateDirectory(ClientConfiguration.DefaultDirectory, FolderAccess.Traverse);

        // The task has every right, so its description goes through a new folder, closed from its creation.
        var folder = Path.Combine(Path.GetTempPath(), $"aegisest-client-{Guid.NewGuid():N}");
        storage.CreateDirectory(folder, FolderAccess.Private);
        var file = Path.Combine(folder, "task.xml");
        try
        {
            storage.Write(file, [.. Encoding.Unicode.Preamble, .. Encoding.Unicode.GetBytes(Describe(Environment.ProcessPath!))]);
            if (await ProcessRunner.RunAsync(
                Path.Combine(Environment.SystemDirectory, "schtasks.exe"), "/Create", "/TN", "AegisESTClient", "/XML", file, "/F")
                .ConfigureAwait(false) is (not 0, var output))
            {
                throw new ServiceAdapterException($"The scheduled task cannot be created: {output}");
            }
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    /// <summary>A pass can wait for the gateway during half an hour for each service. It is never stopped before a day.</summary>
    private static string Describe(string program) => $"""
        <?xml version="1.0" encoding="UTF-16"?>
        <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <RegistrationInfo>
            <Description>Renews the certificates of this server over EST.</Description>
          </RegistrationInfo>
          <Triggers>
            <BootTrigger>
              <Enabled>true</Enabled>
              <Delay>PT2M</Delay>
            </BootTrigger>
            <CalendarTrigger>
              <Repetition>
                <Interval>PT1H</Interval>
                <Duration>P1D</Duration>
                <StopAtDurationEnd>false</StopAtDurationEnd>
              </Repetition>
              <StartBoundary>2027-01-01T00:{Random.Shared.Next(60):00}:00</StartBoundary>
              <Enabled>true</Enabled>
              <ScheduleByDay>
                <DaysInterval>1</DaysInterval>
              </ScheduleByDay>
            </CalendarTrigger>
          </Triggers>
          <Principals>
            <Principal id="Author">
              <UserId>S-1-5-18</UserId>
              <RunLevel>HighestAvailable</RunLevel>
            </Principal>
          </Principals>
          <Settings>
            <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
            <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
            <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
            <StartWhenAvailable>true</StartWhenAvailable>
            <ExecutionTimeLimit>P1D</ExecutionTimeLimit>
          </Settings>
          <Actions Context="Author">
            <Exec>
              <Command>"{SecurityElement.Escape(program)}"</Command>
              <Arguments>run --if-configured</Arguments>
            </Exec>
          </Actions>
        </Task>
        """;
}
