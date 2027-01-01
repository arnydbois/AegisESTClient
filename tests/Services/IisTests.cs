//===============================================================================================================
// Name        : IisTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the installation in the HTTP service of Windows.
// Description : - IIS uses the same service. Here, the site is a small server in the test, so IIS is not needed.
//               - Changes the HTTPS bindings of two free ports, then removes them.
// Usage       : dotnet run --project tests/Services -- -class AegisESTClient.Tests.Services.IisTests
//===============================================================================================================

using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Core;
using AegisESTClient.Services;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Services;

/// <summary>A site with two HTTPS bindings: one for an address, and one for a name.</summary>
[SupportedOSPlatform("windows")]
public sealed class LabSite : IAsyncDisposable
{
    private const string Application = "{7C7A1B2E-6B0F-4E55-9F0E-2D1D3A4B5C6D}";
    private readonly HttpListener _listener = new();
    private readonly X509Certificate2 _first;

    private LabSite()
    {
        // The certificate that the administrator chose when the site was created.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=old.example.com", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        _first = X509CertificateLoader.LoadPkcs12(
            certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
        ChangeStore(s => s.Add(_first));
        ByAddress = new(null, new(IPAddress.Any, FindPort()));
        ByName = new("site.example.com", new(IPAddress.Any, FindPort()));
    }

    public HttpBinding ByAddress { get; }

    public HttpBinding ByName { get; }

    public string FirstThumbprint => _first.Thumbprint;

    public HttpStatusCode Answer { get; set; } = HttpStatusCode.OK;

    public static async Task<LabSite> StartAsync()
    {
        var site = new LabSite();
        await Netsh(
            "add", $"ipport={site.ByAddress}", $"certhash={site.FirstThumbprint}", $"appid={Application}", "certstorename=MY",
            "disablehttp2=enable");
        await Netsh(
            "add", $"hostnameport={site.ByName}", $"certhash={site.FirstThumbprint}", $"appid={Application}", "certstorename=MY");
        site._listener.Prefixes.Add($"https://+:{site.ByAddress.EndPoint.Port}/");
        site._listener.Prefixes.Add($"https://{site.ByName}/");
        site._listener.Start();
        _ = site.ServeAsync();
        return site;
    }

    public static async Task<string> Netsh(string action, params string[] arguments)
    {
        var (code, output) = await ProcessRunner.RunAsync(
            Path.Combine(Environment.SystemDirectory, "netsh.exe"), ["http", action, "sslcert", .. arguments]);
        Assert.True(code == 0, output);
        return output;
    }

    public IisAdapter Connect(LabMachine machine, string checkPath = "/")
    {
        var adapter = new IisAdapter(
            new([ByAddress, ByName], [], checkPath), g => machine.Keys.OpenIdentity(machine.Service.Id, g));
        machine.Adapter = adapter;
        machine.Restart();
        return adapter;
    }

    public async ValueTask DisposeAsync()
    {
        _listener.Close();
        await Netsh("delete", $"ipport={ByAddress}");
        await Netsh("delete", $"hostnameport={ByName}");
        ChangeStore(s => s.Remove(_first));
        _first.Dispose();
    }

    private static int FindPort()
    {
        using var free = new TcpListener(IPAddress.Loopback, 0);
        free.Start();
        return ((IPEndPoint)free.LocalEndpoint).Port;
    }

    private static void ChangeStore(Action<X509Store> change)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        change(store);
    }

    private async Task ServeAsync()
    {
        try
        {
            while (true)
            {
                var context = await _listener.GetContextAsync();
                context.Response.StatusCode = (int)Answer;
                context.Response.Close();
            }
        }
        catch (Exception e) when (e is HttpListenerException or ObjectDisposedException)
        {
            // The site is closed.
        }
    }
}

[SupportedOSPlatform("windows")]
public sealed class IisTests
{
    private const string Reason = "Needs Windows.";

    public static bool IsWindows => OperatingSystem.IsWindows();

    [Fact(Skip = Reason, SkipUnless = nameof(IsWindows)), Trait("Requirement", "SRV-03")]
    public async Task Certificate_is_installed_renewed_and_put_back()
    {
        await using var site = await LabSite.StartAsync();
        await using var machine = await LabMachine.StartAsync();
        var adapter = site.Connect(machine);
        AssertCompleted(await machine.Enroll());
        var first = machine.State.Active!;
        AssertCompleted(await machine.Renew());
        var second = machine.State.Active!;
        Assert.Equal(HttpBindings.Find(site.ByAddress), HttpBindings.Find(site.ByName));
        Assert.NotEqual(site.FirstThumbprint, HttpBindings.Find(site.ByName)!.Thumbprint);

        // The other options of the binding do not change.
        var options = await LabSite.Netsh("show", $"ipport={site.ByAddress}");
        Assert.Matches("(?i)http/?2.*: (Set|True|Enable)", options);
        AssertCompleted(await machine.Engine.RollBackAsync());
        await adapter.VerifyAsync(first, VerificationDepth.Certificate);
        var error = await Assert.ThrowsAsync<ServiceAdapterException>(
            () => adapter.VerifyAsync(second, VerificationDepth.Certificate));
        Assert.Contains("another certificate", error.Message, StringComparison.Ordinal);
    }

    [Fact(Skip = Reason, SkipUnless = nameof(IsWindows)), Trait("Requirement", "INS-03")]
    public async Task Certificate_of_the_administrator_comes_back_after_a_failure()
    {
        await using var site = await LabSite.StartAsync();
        await using var machine = await LabMachine.StartAsync();
        var adapter = site.Connect(machine);
        machine.Adapter = new LabFailure(adapter, VerificationDepth.Function);
        machine.Restart();
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll()).Outcome);
        Assert.Equal(ErrorCodes.InstallationFailed, machine.State.LastError!.Code);
        Assert.Equal(site.FirstThumbprint, HttpBindings.Find(site.ByAddress)!.Thumbprint);
        Assert.Equal(site.FirstThumbprint, HttpBindings.Find(site.ByName)!.Thumbprint);
    }

    [Fact(Skip = Reason, SkipUnless = nameof(IsWindows))]
    public async Task Site_that_does_not_work_is_seen_before_a_request()
    {
        await using var site = await LabSite.StartAsync();
        await using var machine = await LabMachine.StartAsync();
        site.Connect(machine);
        site.Answer = HttpStatusCode.ServiceUnavailable;
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll()).Outcome);
        Assert.Contains("503", machine.State.LastError!.Message, StringComparison.Ordinal);
        var missing = new HttpBinding(null, new(IPAddress.Any, 9));
        machine.Adapter = new IisAdapter(new([missing], [], "/"), _ => throw new InvalidOperationException());
        machine.Restart();
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll()).Outcome);
        Assert.Contains("0.0.0.0:9 does not exist", machine.State.LastError!.Message, StringComparison.Ordinal);
        Assert.Empty(machine.Gateway.Received);
    }

    [Theory]
    [InlineData("0.0.0.0:443", "0.0.0.0:443", "127.0.0.1:443")]
    [InlineData("[::]:8443", "[::]:8443", "[::1]:8443")]
    [InlineData("192.0.2.10:443", "192.0.2.10:443", "192.0.2.10:443")]
    [InlineData("www.example.com:443", "www.example.com:443", "127.0.0.1:443")]
    [InlineData("443", null, null)]
    [InlineData("*:443", null, null)]
    [InlineData("www.example.com", null, null)]
    [InlineData("www.example.com:0", null, null)]
    public void Binding_is_read_as_windows_shows_it(string text, string? expected, string? local)
    {
        var binding = HttpBinding.Parse(text);
        Assert.Equal(expected, binding?.ToString());
        Assert.Equal(local, binding?.LocalEndPoint.ToString());
    }

    private static void AssertCompleted(StepResult result) =>
        Assert.True(result.Outcome == StepOutcome.Completed, result.Message);

    /// <summary>The new certificate never passes the check, but the previous one does.</summary>
    private sealed class LabFailure(IServiceAdapter inner, VerificationDepth failing) : IServiceAdapter
    {
        public Task InspectAsync() => inner.InspectAsync();

        public Task<string> BackUpAsync() => inner.BackUpAsync();

        public Task InstallAsync(Generation generation) => inner.InstallAsync(generation);

        public Task ReloadAsync() => inner.ReloadAsync();

        public Task VerifyAsync(Generation? expected, VerificationDepth depth) => expected is not null && depth == failing
            ? throw new ServiceAdapterException("Simulated failure.")
            : inner.VerifyAsync(expected, depth);

        public Task RestoreAsync(string backup) => inner.RestoreAsync(backup);
    }
}
