//===============================================================================================================
// Name        : ClientApplication.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Commands of the client.
// Description : - Reads the arguments, takes the lock of the machine, and runs the operations.
//               - Refreshes the status file after each of them.
//               - The enrollment code is read from the input, never from the arguments, which other accounts can see.
//===============================================================================================================

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Certificates;
using AegisESTClient.Core;
using AegisESTClient.Est;

namespace AegisESTClient.Cli;

/// <summary>Exit codes. Scripts use them: never change one.</summary>
public static class ExitCodes
{
    /// <summary>Done, or nothing to do.</summary>
    public const int Success = 0;

    /// <summary>A person must act.</summary>
    public const int Failed = 1;

    /// <summary>Wrong command or configuration.</summary>
    public const int Usage = 2;

    /// <summary>Another client is working.</summary>
    public const int Busy = 3;

    /// <summary>The gateway refused a service.</summary>
    public const int Blocked = 4;

    /// <summary>Not finished: the next pass continues.</summary>
    public const int Later = 5;
}

/// <summary>What the commands use from outside, so that the tests can replace it.</summary>
/// <param name="Output">Results.</param>
/// <param name="Error">Journal and errors.</param>
/// <param name="ReadCode">Reads the enrollment code.</param>
/// <param name="Clock">Clock.</param>
public sealed record ClientConsole(TextWriter Output, TextWriter Error, Func<string?> ReadCode, TimeProvider Clock);

/// <summary>Command line.</summary>
public sealed class ClientApplication(ClientConsole console)
{
    private const string Help = """
        AegisESTClient renews the certificates of the services of this machine over EST (RFC 7030).

        Usage: aegisest-client [--config <file>] <command>

          enroll <service>                     Ask for the first certificate. The code is read from the input.
          run                                  Finish what was interrupted and renew what is due.
          renew <service> --force              Renew without waiting for the date.
          rollback <service>                   Put the previous certificate back in the service.
          unblock <service> --reason <text>    Allow a new attempt after a refusal of the gateway.
          schedule                             Windows only: run every hour. The installer does it.
          check                                Check the configuration, the keys and the gateway.
          status                               Show the state of each service.

        Exit codes: 0 done, 1 failed, 2 wrong command or configuration, 3 another client is working,
        4 refused by the gateway, 5 to be continued by the next pass.
        """;

    /// <summary>Largest accepted difference between the clocks of this machine and of the gateway.</summary>
    private static readonly TimeSpan MaximumClockDifference = TimeSpan.FromMinutes(5);

    /// <summary>A scheduled task of Windows has no console that anybody reads.</summary>
    private readonly IClientLog _log = OperatingSystem.IsWindows() && !Environment.UserInteractive
        ? new EventLog()
        : new ConsoleLog(console.Error, Environment.GetEnvironmentVariable("JOURNAL_STREAM") is not null);

    /// <summary>Runs a command and returns its exit code.</summary>
    public async Task<int> RunAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        var path = Path.Combine(ClientConfiguration.DefaultDirectory, "config.json");
        if (arguments is ["--config", var file, ..])
        {
            path = file;
            arguments = [.. arguments.Skip(2)];
        }

        // The installer creates the scheduled task before the administrator writes the configuration.
        if (arguments is ["run", "--if-configured"])
        {
            if (!File.Exists(path))
            {
                return ExitCodes.Success;
            }

            arguments = ["run"];
        }

        switch (arguments)
        {
            case ["--help" or "-h" or "help"]:
                await console.Output.WriteLineAsync(Help).ConfigureAwait(false);
                return ExitCodes.Success;
            case ["--version"]:
                await console.Output.WriteLineAsync(StatusWriter.ClientVersion).ConfigureAwait(false);
                return ExitCodes.Success;
            case ["enroll", _] or ["run"] or ["renew", _, "--force"] or ["unblock", _, "--reason", _]
                or ["rollback", _] or ["schedule"] or ["check"] or ["status"]:
                break;
            default:
                await console.Error.WriteLineAsync(Help).ConfigureAwait(false);
                return ExitCodes.Usage;
        }

        try
        {
            var storage = ClientPlatform.CreateStorage();
            if (arguments is ["schedule"])
            {
                if (!OperatingSystem.IsWindows())
                {
                    throw new ConfigurationException("This command is only for Windows. On Linux, use a systemd timer.");
                }

                await ScheduledTask.CreateAsync(storage).ConfigureAwait(false);
                return ExitCodes.Success;
            }

            var configuration = ClientConfiguration.Load(path, storage);
            using var trusted = new TrustedAuthorities(configuration.TrustedAuthorities);
            using var tools = new CertificateTools(trusted, console.Clock);
            var context = new EngineContext(
                new FileStateStore(storage, configuration.DataDirectory),
                ClientPlatform.CreateKeyStore(storage, configuration.DataDirectory),
                new EstClient(configuration.Gateway, trusted.CreatePolicy, console.Clock), tools, _log, console.Clock);
            return await ExecuteAsync(arguments, configuration, storage, context, cancellationToken).ConfigureAwait(false);
        }
        catch (ConfigurationException e)
        {
            _log.Failure(e.Message);
            return ExitCodes.Usage;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _log.Warning("Stopped. The next pass continues what was started.");
            return ExitCodes.Later;
        }
        catch (Exception e) when (PassRunner.IsStorageError(e) || e is ServiceAdapterException)
        {
            _log.Failure(e.Message);
            return ExitCodes.Failed;
        }
    }

    private static int GetExitCode(StepOutcome outcome) => outcome switch
    {
        StepOutcome.Completed or StepOutcome.NothingToDo => ExitCodes.Success,
        StepOutcome.Waiting or StepOutcome.Retry => ExitCodes.Later,
        StepOutcome.Blocked => ExitCodes.Blocked,
        _ => ExitCodes.Failed,
    };

    private async Task<int> ExecuteAsync(
        IReadOnlyList<string> arguments, ClientConfiguration configuration, IProtectedStorage storage,
        EngineContext context, CancellationToken cancellationToken)
    {
        var engines = configuration.Services.Select(s => new ServiceEngine(
            s, context, ClientPlatform.CreateAdapter(s.Id, configuration, storage, context.Keys))).ToList();
        switch (arguments[0])
        {
            case "status":
                return ShowStatus(engines);
            case "check":
                return await CheckAsync(configuration, storage, engines, context, cancellationToken).ConfigureAwait(false);
        }

        ServiceEngine? engine = null;
        if (arguments.Count > 1 && (engine = engines.Find(e => e.Service.Id == arguments[1])) is null)
        {
            throw new ConfigurationException($"The configuration has no service named \"{arguments[1]}\".");
        }

        // The code is asked for before the lock, so that a person who hesitates does not stop the periodic passes.
        var code = arguments[0] == "enroll" ? console.ReadCode()?.Trim() : null;
        if (arguments[0] == "enroll" && string.IsNullOrEmpty(code))
        {
            _log.Failure("No code was given.");
            return ExitCodes.Usage;
        }

        using var machine = MachineLock.TryTake(storage, configuration.DataDirectory);
        if (machine is null)
        {
            _log.Warning("Another client is working on this machine.");
            return ExitCodes.Busy;
        }

        var status = new StatusWriter(storage, configuration.DataDirectory, console.Clock);
        if (engine is null)
        {
            var results = await new PassRunner(console.Clock, _log)
                .RunAsync(engines, (e, error) => Publish(status, e, error), cancellationToken).ConfigureAwait(false);
            return new[] { ExitCodes.Failed, ExitCodes.Blocked, ExitCodes.Later }
                .FirstOrDefault(c => results.Values.Any(r => GetExitCode(r.Outcome) == c), ExitCodes.Success);
        }

        try
        {
            var result = arguments[0] switch
            {
                "enroll" => await engine.EnrollAsync(code!, cancellationToken).ConfigureAwait(false),
                "renew" => await engine.RenewAsync(cancellationToken).ConfigureAwait(false),
                "rollback" => await engine.RollBackAsync().ConfigureAwait(false),
                _ when string.IsNullOrWhiteSpace(arguments[3]) => throw new ConfigurationException("A reason is required."),
                _ => engine.Unblock(arguments[3]),
            };
            await console.Output.WriteLineAsync($"{engine.Service.Id}: {result.Message}").ConfigureAwait(false);
            return GetExitCode(result.Outcome);
        }
        finally
        {
            Publish(status, engine, null);
        }
    }

    /// <summary>Refreshes a status file. A failure here must not hide the result of the operation.</summary>
    private void Publish(StatusWriter status, ServiceEngine engine, ErrorRecord? error)
    {
        try
        {
            ServiceState state;
            try
            {
                state = engine.Load();
            }
            catch (InvalidDataException) when (error is not null)
            {
                state = new();
            }

            status.Write(engine.Service.Id, state, error);
        }
        catch (Exception e) when (PassRunner.IsStorageError(e))
        {
            _log.Failure($"{engine.Service.Id}: the status file cannot be written: {e.Message}");
        }
    }

    private int ShowStatus(List<ServiceEngine> engines)
    {
        var code = ExitCodes.Success;
        foreach (var engine in engines)
        {
            try
            {
                var status = StatusWriter.Describe(engine.Service.Id, engine.Load(), console.Clock.GetUtcNow());
                console.Output.WriteLine(engine.Service.Id);
                Show("Service", status.ServiceStatus);
                Show("Certificate until", status.NotAfter?.ToString("u", CultureInfo.InvariantCulture) ?? "no certificate");
                Show("Alert", status.AlertLevel);
                Show("Operation", status.OperationState);
                Show("Next renewal", status.NextRenewal?.ToString("u", CultureInfo.InvariantCulture) ?? "none planned");
                Show("Gateway", status.GatewayStatus);
                if (status.LastError is { } error)
                {
                    Show("Last error", $"{error.Code}: {error.Message}");
                }

                if (status.ActionRequired is { } action)
                {
                    Show("Action required", action);
                }
            }
            catch (Exception e) when (PassRunner.IsStorageError(e))
            {
                _log.Failure($"{engine.Service.Id}: {e.Message}");
                code = ExitCodes.Failed;
            }
        }

        return code;
    }

    private void Show(string name, string value) => console.Output.WriteLine($"  {name + ":",-19} {value}");

    /// <summary>Checks everything that can be checked without asking for a certificate.</summary>
    private async Task<int> CheckAsync(
        ClientConfiguration configuration, IProtectedStorage storage, List<ServiceEngine> engines, EngineContext context,
        CancellationToken cancellationToken)
    {
        var failed = false;
        void Report(string subject, string? problem, bool isError = true)
        {
            failed |= problem is not null && isError;
            console.Output.WriteLine($"{(problem is null ? "OK     " : isError ? "ERROR  " : "WARNING")} {subject}{(problem is null ? "" : ": " + problem)}");
        }

        // Loading it already checked its content and its rights.
        Report("configuration", null);
        if (Directory.Exists(configuration.DataDirectory))
        {
            Report("data folder", storage.FindWeakness(configuration.DataDirectory));
        }

        foreach (var engine in engines)
        {
            var id = engine.Service.Id;
            try
            {
                CheckCertificate(engine, context, Report);
            }
            catch (Exception e) when (PassRunner.IsStorageError(e) || e is KeyUnavailableException)
            {
                Report($"{id}: certificate", e.Message);
            }

            if (engine.HasAdapter)
            {
                Report($"{id}: service", await engine.FindServiceProblemAsync().ConfigureAwait(false));
            }

            var reply = await context.Gateway.GetAuthoritiesAsync(engine.Service.Label, cancellationToken)
                .ConfigureAwait(false);
            if (reply.Outcome != EstOutcome.Success)
            {
                Report($"{id}: gateway", reply.Message);
                continue;
            }

            Report($"{id}: gateway", null);
            if (reply.GatewayDate is { } date && (date - console.Clock.GetUtcNow()).Duration() > MaximumClockDifference)
            {
                Report($"{id}: clock", $"the gateway says {date:u}, this machine {console.Clock.GetUtcNow():u}");
            }

            foreach (var root in context.Certificates.FindUnknownRoots(reply.Certificates))
            {
                Report($"{id}: authorities", $"the gateway sends a root that is not trusted here: {root}", isError: false);
            }
        }

        return failed ? ExitCodes.Failed : ExitCodes.Success;
    }

    private void CheckCertificate(ServiceEngine engine, EngineContext context, Action<string, string?, bool> report)
    {
        var subject = $"{engine.Service.Id}: certificate";
        var state = engine.Load();
        if (state.IsBlocked)
        {
            report($"{engine.Service.Id}: operation", "blocked by the gateway", true);
        }

        if (state.Active is not { } active)
        {
            report(subject, "none yet, enroll this service", false);
            return;
        }

        context.Keys.OpenIdentity(engine.Service.Id, active).Dispose();
        report(subject, console.Clock.GetUtcNow() >= active.NotAfter ? "expired, enroll again with a new code" : null, true);

        // A renewal keeps the names of the certificate: a change in the configuration needs an enrollment.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        if (!CertificateTools.HaveSameNames(
            context.Certificates.CreateRequest(engine.Service, key), context.Certificates.CreateRequest(active, key)))
        {
            report(subject, "its names differ from the configuration. Only a new enrollment changes them", false);
        }
    }
}
