//===============================================================================================================
// Name        : LabMachine.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : A machine with its client, its gateway and its clock.
// Description : - Uses the real files, keys, certificates and HTTPS connections of the system.
//               - Can stop the client before or after any write, like a power cut.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Certificates;
using AegisESTClient.Cli;
using AegisESTClient.Core;
using AegisESTClient.Est;

namespace AegisESTClient.Tests.Lab;

/// <summary>The program stopped here.</summary>
public sealed class SimulatedStopException : Exception;

/// <summary>Files of the system, which can stop the program or refuse to write.</summary>
public sealed class LabStorage(IProtectedStorage inner) : IProtectedStorage
{
    public int Writes { get; private set; }

    /// <summary>Number of the write that stops the program.</summary>
    public int? StopAt { get; set; }

    /// <summary>Stops once the write is done instead of before.</summary>
    public bool StopAfter { get; set; }

    /// <summary>Simulates a full disk.</summary>
    public bool IsFull { get; set; }

    public void CreateDirectory(string path, FolderAccess access) => inner.CreateDirectory(path, access);

    public string? FindWeakness(string path) => inner.FindWeakness(path);

    public void Write(string path, ReadOnlySpan<byte> content, FolderAccess access = FolderAccess.Private)
    {
        if (IsFull)
        {
            throw new IOException("No space left on device.");
        }

        var stops = ++Writes == StopAt;
        if (stops && !StopAfter)
        {
            throw new SimulatedStopException();
        }

        inner.Write(path, content, access);
        if (stops)
        {
            throw new SimulatedStopException();
        }
    }
}

/// <summary>Journal kept in memory.</summary>
public sealed class LabLog : IClientLog
{
    public List<string> Lines { get; } = [];

    public void Information(string message) => Lines.Add(message);

    public void Warning(string message) => Lines.Add(message);

    public void Failure(string message) => Lines.Add(message);
}

/// <summary>Machine under test.</summary>
public sealed class LabMachine : IAsyncDisposable
{
    public const string FirstCode = "first-secret-code";
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("aegisest-client-");
    private readonly LabAuthority _authority;
    private readonly TrustedAuthorities _trusted;
    private readonly CertificateTools _tools;

    private LabMachine(LabGateway gateway, LabAuthority authority, LabClock clock, IServiceAdapter? adapter)
    {
        Adapter = adapter;
        _authority = authority;
        Gateway = gateway;
        Clock = clock;
        _trusted = new([authority.Root.RawData]);
        _tools = new(_trusted, clock);

        // The names of the keys are shared by the whole machine on Windows, so each test has its own service.
        Service = new()
        {
            Id = $"test-{Guid.NewGuid():N}",
            Label = "servers",
            Device = LabGateway.Device,
            Subject = "CN=syslog.example.com",
            DnsNames = ["syslog.example.com"],
        };
        Restart();
    }

    public ServiceDefinition Service { get; set; }

    /// <summary>Used from the next start.</summary>
    public IServiceAdapter? Adapter { get; set; }

    public LabClock Clock { get; }

    public LabGateway Gateway { get; }

    public LabLog Log { get; } = new();

    public LabStorage Storage { get; private set; } = null!;

    public IKeyStore Keys { get; private set; } = null!;

    public ServiceEngine Engine { get; private set; } = null!;

    public Uri? GatewayAddress { get; set; }

    public string DataDirectory => Path.Combine(_folder.FullName, "data");

    public string ConfigurationDirectory => Path.Combine(_folder.FullName, "configuration");

    public ServiceState State => Engine.Load();

    public OperationState OperationState => State.Operation?.State ?? OperationState.Idle;

    /// <summary>Generations whose keys are on this machine.</summary>
    public IReadOnlyCollection<Guid> StoredKeys =>
        [.. new DirectoryInfo(FileStateStore.ServiceDirectory(DataDirectory, Service.Id)).GetDirectories()
            .Select(d => Guid.ParseExact(d.Name, "N"))];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static async Task<LabMachine> StartAsync(bool enrolled = false, IServiceAdapter? adapter = null)
    {
        var authority = new LabAuthority();
        var clock = new LabClock();
        var gateway = await LabGateway.StartAsync(authority, clock);
        gateway.Code = FirstCode;
        var machine = new LabMachine(gateway, authority, clock, adapter);
        if (enrolled)
        {
            var result = await machine.Enroll();
            Assert.True(result.Outcome == StepOutcome.Completed, result.Message);
            gateway.Received.Clear();
        }

        return machine;
    }

    /// <summary>Starts a new program on the same files.</summary>
    public void Restart()
    {
        Storage = new(ClientPlatform.CreateStorage());
        Keys = ClientPlatform.CreateKeyStore(Storage, DataDirectory);
        Engine = new(Service, new(
            new FileStateStore(Storage, DataDirectory), Keys,
            new EstClient(GatewayAddress ?? Gateway.Address, _trusted.CreatePolicy, Clock), _tools, Log, Clock), Adapter);
    }

    public Task<StepResult> Enroll(string code = FirstCode) => Engine.EnrollAsync(code, Cancellation);

    public Task<StepResult> Advance() => Engine.AdvanceAsync(Cancellation);

    public Task<StepResult> Renew() => Engine.RenewAsync(Cancellation);

    /// <summary>Runs a whole pass, with its delays.</summary>
    public async Task<StepResult> Pass() =>
        (await new PassRunner(Clock, Log).RunAsync([Engine], (_, _) => { }, Cancellation))[Service.Id];

    /// <summary>Moves the clock to a part of the lifetime of the certificate.</summary>
    public void GoTo(double part)
    {
        var active = State.Active!;
        Clock.Advance(active.NotBefore + ((active.NotAfter - active.NotBefore) * part) - Clock.GetUtcNow());
    }

    /// <summary>Checks that the certificate in use has its key, and that no other key remains.</summary>
    public void AssertUsable()
    {
        var state = State;
        using var identity = Keys.OpenIdentity(Service.Id, state.Active!);
        Assert.True(identity.HasPrivateKey);
        var expected = new List<Guid> { state.Active!.Id };
        if (state.Previous is { } previous)
        {
            expected.Add(previous.Id);
        }

        if (state.Operation is { State: Core.OperationState.Failed, Candidate: { } candidate })
        {
            expected.Add(candidate.Id);
        }

        Assert.Equal(expected.Order(), StoredKeys.Order());
    }

    /// <summary>Writes a configuration file for the command line.</summary>
    public string WriteConfiguration(string? content = null)
    {
        var storage = ClientPlatform.CreateStorage();
        storage.CreateDirectory(ConfigurationDirectory, FolderAccess.Private);
        storage.Write(
            Path.Combine(ConfigurationDirectory, "authorities.pem"),
            System.Text.Encoding.ASCII.GetBytes(_authority.Root.ExportCertificatePem()));
        var path = Path.Combine(ConfigurationDirectory, "config.json");
        storage.Write(path, System.Text.Encoding.UTF8.GetBytes(content ?? $$"""
            {
              "gateway": { "url": "{{Gateway.Address}}", "trusted_authorities": "authorities.pem" },
              "data_directory": "../data",
              "services": {
                "{{Service.Id}}": {
                  "label": "servers",
                  "device": "{{LabGateway.Device}}",
                  "subject": "CN=syslog.example.com",
                  "dns_names": ["syslog.example.com"]
                }
              }
            }
            """));
        return path;
    }

    /// <summary>Runs a command of the program.</summary>
    public async Task<(int Code, string Output)> Run(string? code, params string[] arguments)
    {
        using var output = new StringWriter();
        var path = Path.Combine(ConfigurationDirectory, "config.json");
        var result = await new ClientApplication(new(output, output, () => code, Clock))
            .RunAsync(["--config", path, .. arguments], Cancellation);
        return (result, output.ToString());
    }

    public async ValueTask DisposeAsync()
    {
        // On Windows, the keys and certificates are in the stores of the machine.
        ClientPlatform.CreateKeyStore(ClientPlatform.CreateStorage(), DataDirectory).RemoveExcept(Service.Id, []);
        await Gateway.DisposeAsync();
        _tools.Dispose();
        _trusted.Dispose();
        _authority.Dispose();
        _folder.Delete(recursive: true);
    }
}
