//===============================================================================================================
// Name        : RsyslogTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the installation in a real rsyslog.
// Description : Skipped where rsyslog and its two TLS drivers are not installed.
// Usage       : dotnet run --project tests/Services
//===============================================================================================================

using System.Runtime.Versioning;
using AegisESTClient.Core;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Services;

[SupportedOSPlatform("linux")]
public sealed class RsyslogTests
{
    private const string Reason = "Needs Linux with rsyslog, rsyslog-gnutls and rsyslog-openssl.";

    public static bool IsInstalled { get; } = OperatingSystem.IsLinux() && File.Exists(LabRsyslog.Original)
        && Directory.EnumerateFiles("/usr/lib", "lmnsd_*.so", SearchOption.AllDirectories)
            .Select(Path.GetFileName).Distinct().Count(n => n is "lmnsd_ossl.so" or "lmnsd_gtls.so") == 2;

    [Theory(Skip = Reason, SkipUnless = nameof(IsInstalled)), Trait("Requirement", "RSY-01")]
    [InlineData("ossl")]
    [InlineData("gtls")]
    public async Task Certificate_is_installed_renewed_and_put_back(string driver)
    {
        using var rsyslog = new LabRsyslog(driver);
        await using var machine = await LabMachine.StartAsync();
        var adapter = rsyslog.Connect(machine);
        await rsyslog.RestartAsync();
        AssertCompleted(await machine.Enroll());
        var first = machine.State.Active!;
        AssertCompleted(await machine.Renew());
        var second = machine.State.Active!;
        await adapter.VerifyAsync(second, VerificationDepth.Function);
        AssertCompleted(await machine.Engine.RollBackAsync());
        await adapter.VerifyAsync(first, VerificationDepth.Certificate);
        var error = await Assert.ThrowsAsync<ServiceAdapterException>(
            () => adapter.VerifyAsync(second, VerificationDepth.Certificate));
        Assert.Contains("another certificate", error.Message, StringComparison.Ordinal);
    }

    [Fact(Skip = Reason, SkipUnless = nameof(IsInstalled)), Trait("Requirement", "INS-03")]
    public async Task Unusable_certificate_is_replaced_by_the_previous_one()
    {
        using var rsyslog = new LabRsyslog("ossl");
        await using var machine = await LabMachine.StartAsync();
        var adapter = rsyslog.Connect(machine);
        await rsyslog.RestartAsync();
        AssertCompleted(await machine.Enroll());
        var first = machine.State.Active!;

        // A wrong configuration is found before the restart, so the service is not interrupted for it.
        machine.Adapter = new Sabotage(adapter, () => File.AppendAllText(rsyslog.Paths.Fragment, "global(wrong"));
        machine.Restart();
        Assert.Equal(StepOutcome.Failed, (await machine.Renew()).Outcome);
        Assert.Equal(ErrorCodes.InstallationFailed, machine.State.LastError!.Code);
        Assert.Contains("not valid", machine.State.LastError.Message, StringComparison.Ordinal);
        Assert.Equal(ServiceHealth.Degraded, machine.State.Health);
        await adapter.VerifyAsync(first, VerificationDepth.Function);
    }

    [Fact(Skip = Reason, SkipUnless = nameof(IsInstalled))]
    public async Task First_installation_that_fails_removes_the_file()
    {
        using var rsyslog = new LabRsyslog("ossl");
        await using var machine = await LabMachine.StartAsync();
        rsyslog.Connect(machine);

        // The listener has its own rules, so the message never reaches the rule of the client.
        rsyslog.WriteListener(extra: "ruleset(name=\"own\") { stop }", input: "ruleset=\"own\"");
        await rsyslog.RestartAsync();
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll()).Outcome);
        Assert.Contains("check_message", machine.State.LastError!.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(rsyslog.Paths.Fragment));
        Assert.True(await rsyslog.IsActiveAsync());
        rsyslog.Connect(machine, checksMessage: false);
        AssertCompleted(await machine.Renew());
        Assert.Equal(1, machine.Gateway.IssuedCount);
    }

    [Fact(Skip = Reason, SkipUnless = nameof(IsInstalled))]
    public async Task Listener_that_authenticates_its_clients_is_checked_too()
    {
        using var rsyslog = new LabRsyslog("ossl");
        await using var machine = await LabMachine.StartAsync();
        machine.WriteConfiguration();
        rsyslog.Connect(machine);
        rsyslog.WriteListener(
            "streamDriver.authMode=\"x509/name\" permittedPeer=[\"syslog.example.com\"]",
            extra: $"global(defaultNetstreamDriverCAFile=\"{machine.ConfigurationDirectory}/authorities.pem\")");
        await rsyslog.RestartAsync();
        AssertCompleted(await machine.Enroll());
    }

    [Fact(Skip = Reason, SkipUnless = nameof(IsInstalled))]
    public async Task Wrong_configuration_or_stopped_service_is_seen_before_a_request()
    {
        using var rsyslog = new LabRsyslog("ossl");
        await using var machine = await LabMachine.StartAsync();
        var adapter = rsyslog.Connect(machine);
        Assert.Contains(
            "not running", (await Assert.ThrowsAsync<ServiceAdapterException>(adapter.InspectAsync)).Message,
            StringComparison.Ordinal);
        await rsyslog.RestartAsync();
        rsyslog.WriteListener("unknownParameter=\"1\"");
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll()).Outcome);
        Assert.Contains("unknownParameter", machine.State.LastError!.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(machine.Gateway.Received);
    }

    private static void AssertCompleted(StepResult result) =>
        Assert.True(result.Outcome == StepOutcome.Completed, result.Message);

    /// <summary>Damages each new installation.</summary>
    private sealed class Sabotage(IServiceAdapter inner, Action damage) : IServiceAdapter
    {
        public Task InspectAsync() => inner.InspectAsync();

        public Task<string> BackUpAsync() => inner.BackUpAsync();

        public async Task InstallAsync(Generation generation)
        {
            await inner.InstallAsync(generation);
            damage();
        }

        public Task ReloadAsync() => inner.ReloadAsync();

        public Task VerifyAsync(Generation? expected, VerificationDepth depth) => inner.VerifyAsync(expected, depth);

        public Task RestoreAsync(string backup) => inner.RestoreAsync(backup);
    }
}
