//===============================================================================================================
// Name        : Programs.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Runs the test server of AegisEST and the client as real programs.
// Description : AEGISEST_TEST_SERVER gives the path of AegisEST.TestServer.dll. Without it, the tests are skipped.
//===============================================================================================================

using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AegisESTClient.Cli;
using AegisESTClient.Contract;
using AegisESTClient.Core;

namespace AegisESTClient.Tests.Integration;

/// <summary>The gateway of AegisEST with a simulated authority, and a client with its own folders.</summary>
public sealed class Programs : IAsyncDisposable
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);
    private readonly DirectoryInfo _folder;
    private readonly Process _server;
    private readonly JsonNode _ready;

    private Programs(DirectoryInfo folder, Process server, JsonNode ready)
    {
        _folder = folder;
        _server = server;
        _ready = ready;
    }

    /// <summary>Identifier of the service. Keys are shared by the whole machine on Windows, so it is always new.</summary>
    public string Service { get; } = $"test-{Guid.NewGuid():N}";

    public string Device => (string)_ready["device"]!;

    private string DataDirectory => Path.Combine(_folder.FullName, "client", "data");

    private string Configuration => Path.Combine(_folder.FullName, "client", "config.json");

    public StatusDocument Status =>
        StatusDocument.Read(File.ReadAllBytes(Path.Combine(DataDirectory, "status", Service + ".json")))!;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static async Task<Programs> StartAsync(params string[] options)
    {
        var path = Environment.GetEnvironmentVariable("AEGISEST_TEST_SERVER");
        Assert.SkipWhen(string.IsNullOrEmpty(path), "AEGISEST_TEST_SERVER does not give the test server of AegisEST.");
        var folder = Directory.CreateTempSubdirectory("aegisest-client-");
        var server = Start([path, Path.Combine(folder.FullName, "server"), .. options]);
        server.ErrorDataReceived += (_, _) => { }; // Read all the time, or the server would wait for it.
        server.BeginErrorReadLine();
        var line = await server.StandardOutput.ReadLineAsync(Cancellation).AsTask().WaitAsync(Timeout, Cancellation);
        var programs = new Programs(folder, server, JsonNode.Parse(line!)!);
        programs.WriteConfiguration();
        return programs;
    }

    /// <summary>Gives a command to the server and returns its answer.</summary>
    public async Task<string> Server(string command)
    {
        await _server.StandardInput.WriteLineAsync(command.AsMemory(), Cancellation);
        await _server.StandardInput.FlushAsync(Cancellation);
        var answer = new StringBuilder();
        while (await _server.StandardOutput.ReadLineAsync(Cancellation).AsTask().WaitAsync(Timeout, Cancellation) is { } line)
        {
            if (line.StartsWith("= ", StringComparison.Ordinal))
            {
                Assert.True(line == "= 0", $"{command}: {answer}{line}");
                return answer.ToString();
            }

            answer.AppendLine(line);
        }

        throw new InvalidOperationException("The test server stopped.");
    }

    /// <summary>Opens the enrollment and returns the code.</summary>
    public async Task<string> OpenEnrollment()
    {
        var answer = await Server($"enroll {Device} {_ready["profile"]}");
        return answer.Split('\n').Single(l => l.StartsWith("Code:", StringComparison.Ordinal))["Code:".Length..].Trim();
    }

    /// <summary>Starts the client without waiting for its end.</summary>
    public async Task<Process> StartClient(string? input, params string[] arguments)
    {
        var client = Start([Path.Combine(AppContext.BaseDirectory, "aegisest-client.dll"), "--config", Configuration, .. arguments]);
        if (input is not null)
        {
            await client.StandardInput.WriteLineAsync(input.AsMemory(), Cancellation);
        }

        client.StandardInput.Close();
        return client;
    }

    /// <summary>Runs the client and checks its exit code.</summary>
    public async Task<string> Client(int expected, string? input, params string[] arguments)
    {
        using var client = await StartClient(input, arguments);
        var error = client.StandardError.ReadToEndAsync(Cancellation);
        var output = await client.StandardOutput.ReadToEndAsync(Cancellation) + await error;
        await client.WaitForExitAsync(Cancellation);
        Assert.True(client.ExitCode == expected, $"{string.Join(' ', arguments)}: {client.ExitCode}, {output}");
        return output;
    }

    /// <summary>Kills the client once its request has left, while the authority is still working.</summary>
    public async Task KillDuringRequest(string? input, params string[] arguments)
    {
        var before = await CountCertificates();
        await Server("delay 8");
        using var client = await StartClient(input, arguments);
        var store = new FileStateStore(ClientPlatform.CreateStorage(), DataDirectory);
        var limit = Stopwatch.StartNew();
        while (store.Load(Service).Operation is not { State: OperationState.RequestSubmitted, Attempts: 1 })
        {
            Assert.True(limit.Elapsed < Timeout, "The request did not leave.");
            await Task.Delay(50, Cancellation);
        }

        // The state is written just before the request. Its connection can take a few seconds on a busy machine.
        await Task.Delay(6000, Cancellation);
        Assert.False(client.HasExited);
        client.Kill();
        await client.WaitForExitAsync(Cancellation);
        await Server("delay 0");

        // The authority ends its work: a certificate exists, and the client does not know it.
        while (await CountCertificates() == before)
        {
            Assert.True(limit.Elapsed < Timeout, "The request was not received.");
            await Task.Delay(100, Cancellation);
        }
    }

    /// <summary>Counts the certificates of the device that the server knows.</summary>
    public async Task<int> CountCertificates() => Regex.Count(await Server($"status {Device}"), "(?m)^.*[0-9A-Fa-f]{16,}.*$");

    public async ValueTask DisposeAsync()
    {
        _server.StandardInput.Close();
        using var limit = new CancellationTokenSource(Timeout);
        await _server.WaitForExitAsync(limit.Token);
        _server.Dispose();
        ClientPlatform.CreateKeyStore(ClientPlatform.CreateStorage(), DataDirectory).RemoveExcept(Service, []);
        _folder.Delete(recursive: true);
    }

    private static Process Start(IEnumerable<string> arguments) => Process.Start(new ProcessStartInfo("dotnet", arguments)
    {
        RedirectStandardInput = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    })!;

    private void WriteConfiguration()
    {
        var storage = ClientPlatform.CreateStorage();
        var folder = Path.GetDirectoryName(Configuration)!;
        storage.CreateDirectory(folder, FolderAccess.Private);
        storage.Write(Path.Combine(folder, "authorities.pem"), File.ReadAllBytes((string)_ready["root"]!));
        var content = new JsonObject
        {
            ["gateway"] = new JsonObject { ["url"] = (string)_ready["url"]!, ["trusted_authorities"] = "authorities.pem" },
            ["data_directory"] = "data",
            ["services"] = new JsonObject
            {
                [Service] = new JsonObject
                {
                    ["label"] = (string)_ready["label"]!,
                    ["device"] = Device,
                    ["subject"] = $"CN={_ready["name"]}",
                    ["dns_names"] = new JsonArray((string)_ready["name"]!),
                },
            },
        };
        storage.Write(Configuration, Encoding.UTF8.GetBytes(content.ToJsonString()));
    }
}
