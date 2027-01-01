//===============================================================================================================
// Name        : SecurityTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the refusals, rights and secrets.
// Description : The names begin with the numbers of the test plan.
// Usage       : dotnet run --project tests/Security -- -class AegisESTClient.Tests.Security.SecurityTests
//===============================================================================================================

using System.Reflection;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json.Nodes;
using AegisESTClient.Cli;
using AegisESTClient.Contract;
using AegisESTClient.Core;
using AegisESTClient.Platform.Windows;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Security;

public sealed class SecurityTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact, Trait("Requirement", "BLK-01"), Trait("Requirement", "BLK-02")]
    public async Task S01_S02_S03_ban_stops_everything_until_a_person_decides()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var active = machine.State.Active!.Id;
        machine.Gateway.Banned = true;
        machine.GoTo(0.7);
        Assert.Equal(StepOutcome.Blocked, (await machine.Pass()).Outcome);
        Assert.Equal(OperationState.BlockedByGateway, machine.OperationState);
        machine.Gateway.Received.Clear();

        // Neither the passes nor the commands contact the gateway.
        machine.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(StepOutcome.Blocked, (await machine.Pass()).Outcome);
        Assert.Equal(StepOutcome.Blocked, (await machine.Renew()).Outcome);
        Assert.Equal(StepOutcome.Blocked, (await machine.Enroll()).Outcome);
        Assert.Empty(machine.Gateway.Received);
        Assert.Equal(active, machine.State.Active!.Id);
        machine.AssertUsable();

        // Lifting the block here changes nothing on the gateway.
        Assert.Equal(StepOutcome.Completed, machine.Engine.Unblock("The ban was a mistake").Outcome);
        Assert.Equal(StepOutcome.Blocked, (await machine.Pass()).Outcome);

        machine.Gateway.Banned = false;
        machine.Engine.Unblock("The ban was lifted");
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
        Assert.Contains(machine.Log.Lines, l => l.Contains("The ban was lifted", StringComparison.Ordinal));
    }

    [Fact, Trait("Requirement", "BLK-03")]
    public async Task S04_expired_certificate_needs_a_new_code()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(1);
        Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
        Assert.Equal(StepOutcome.Failed, (await machine.Renew()).Outcome);
        Assert.Empty(machine.Gateway.Received);
        Assert.Equal(RequiredAction.NewCode, machine.State.LastError!.Action);

        machine.Gateway.Code = "second";
        Assert.Equal(StepOutcome.Completed, (await machine.Enroll("second")).Outcome);
    }

    [Fact, Trait("Requirement", "BLK-03")]
    public async Task S04_certificate_that_expires_during_a_renewal_ends_it()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Gateway.Troubles.Enqueue(new() { Status = 202, RetryAfter = "60" });
        await machine.Renew();
        machine.Gateway.Received.Clear();
        machine.GoTo(1);
        Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
        Assert.Equal(OperationState.Failed, machine.OperationState);
        Assert.Empty(machine.Gateway.Received);
    }

    [Fact, Trait("Requirement", "EST-08")]
    public async Task S05_wrong_code_leaves_no_key()
    {
        await using var machine = await LabMachine.StartAsync();
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll("wrong")).Outcome);
        Assert.Equal(ErrorCodes.CodeRejected, machine.State.LastError!.Code);
        Assert.Empty(machine.StoredKeys);
        Assert.Null(machine.State.Active);
        Assert.Equal(StepOutcome.Completed, (await machine.Enroll()).Outcome);
    }

    [Theory, InlineData(true), InlineData(false), Trait("Requirement", "EST-05")]
    public async Task S06_nothing_is_sent_to_a_server_that_is_not_the_gateway(bool otherAuthority)
    {
        await using var machine = await LabMachine.StartAsync();
        using var other = new LabAuthority();
        await using var server = await LabGateway.StartAsync(
            otherAuthority ? other : machine.Gateway.Authority, machine.Clock, otherAuthority ? "127.0.0.1" : "other.example.com");
        machine.GatewayAddress = server.Address;
        machine.Restart();
        Assert.Equal(StepOutcome.Retry, (await machine.Enroll()).Outcome);
        Assert.Equal(GatewayStatus.Untrusted, machine.State.Gateway);
        Assert.Equal(OperationState.KeyGenerated, machine.OperationState);
        Assert.Empty(server.Received);
    }

    [Theory, Trait("Requirement", "INS-01")]
    [InlineData(Defect.OtherName)]
    [InlineData(Defect.OtherKey)]
    [InlineData(Defect.OtherAuthority)]
    public async Task S08_wrong_certificate_is_never_used(Defect defect)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var active = machine.State.Active!.Id;
        machine.Gateway.Troubles.Enqueue(new() { Defect = defect });
        Assert.Equal(StepOutcome.Failed, (await machine.Renew()).Outcome);
        Assert.Equal(ErrorCodes.CertificateRejected, machine.State.LastError!.Code);
        Assert.Equal(active, machine.State.Active!.Id);
        machine.AssertUsable();
    }

    [Fact, Trait("Requirement", "KEY-02")]
    public async Task S09_windows_key_cannot_be_exported()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Only for Windows.");
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        using var key = machine.Keys.Open(machine.Service.Id, machine.State.Active!.Id);
        Assert.ThrowsAny<CryptographicException>(() => key.ExportParameters(true));
        Assert.ThrowsAny<CryptographicException>(key.ExportPkcs8PrivateKey);
    }

    [Fact, Trait("Requirement", "KEY-03"), Trait("Requirement", "CTR-01")]
    public async Task S10_ordinary_accounts_cannot_read_the_keys()
    {
        await using var machine = await LabMachine.StartAsync();
        machine.WriteConfiguration();
        Assert.Equal(ExitCodes.Success, (await machine.Run(LabMachine.FirstCode, "enroll", machine.Service.Id)).Code);
        var services = Path.Combine(machine.DataDirectory, "services");
        if (OperatingSystem.IsWindows())
        {
            AssertOnlyAdministrators(machine.DataDirectory);
            return;
        }

        const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        foreach (var folder in Directory.GetDirectories(services, "*", SearchOption.AllDirectories).Append(services))
        {
            Assert.Equal(Private | UnixFileMode.UserExecute, File.GetUnixFileMode(folder));
        }

        // The lock contains nothing.
        foreach (var file in Directory.GetFiles(services, "*", SearchOption.AllDirectories).Where(f => !f.EndsWith(".lock", StringComparison.Ordinal)))
        {
            Assert.Equal(Private, File.GetUnixFileMode(file));
        }

        var status = Path.Combine(machine.DataDirectory, "status", machine.Service.Id + ".json");
        Assert.Equal(Private | UnixFileMode.GroupRead, File.GetUnixFileMode(status));
    }

    [Fact, Trait("Requirement", "KEY-05"), Trait("Requirement", "EST-08")]
    public async Task S11_no_secret_is_written_outside_the_key_files()
    {
        await using var machine = await LabMachine.StartAsync();
        machine.WriteConfiguration();
        var id = machine.Service.Id;
        machine.Gateway.Troubles.Enqueue(Trouble.LoseAnswer);
        var output = (await machine.Run(LabMachine.FirstCode, "enroll", id)).Output;
        output += (await machine.Run("wrong-secret-code", "enroll", id)).Output;
        output += (await machine.Run(LabMachine.FirstCode, "enroll", id)).Output;
        output += (await machine.Run(null, "renew", id, "--force")).Output;
        output += (await machine.Run(null, "status")).Output;
        output += (await machine.Run(null, "check")).Output;
        machine.AssertUsable();

        var requests = machine.Gateway.Requests;
        foreach (var file in Directory.GetFiles(machine.DataDirectory, "*", SearchOption.AllDirectories))
        {
            if (Path.GetFileName(file) != "key.pem")
            {
                output += await File.ReadAllTextAsync(file, Cancellation);
            }
        }

        string[] secrets =
        [
            LabMachine.FirstCode, "wrong-secret-code", "PRIVATE KEY", "Basic ",
            .. requests.Select(r => r.Authorization?["Basic ".Length..]).OfType<string>(),
        ];
        Assert.All(secrets, s => Assert.DoesNotContain(s, output, StringComparison.OrdinalIgnoreCase));
    }

    [Fact, Trait("Requirement", "KEY-03")]
    public async Task S12_configuration_that_others_can_change_is_refused()
    {
        await using var machine = await LabMachine.StartAsync();
        var path = machine.WriteConfiguration();
        Assert.Equal(ExitCodes.Success, (await machine.Run(null, "status")).Code);
        foreach (var file in new[] { path, Path.Combine(machine.ConfigurationDirectory, "authorities.pem"), machine.ConfigurationDirectory })
        {
            var restore = LetOthersWrite(file);
            var (code, output) = await machine.Run(null, "run");
            Assert.Equal(ExitCodes.Usage, code);
            Assert.Contains("can be changed by other accounts", output, StringComparison.Ordinal);
            restore();
        }

        Assert.Equal(ExitCodes.Success, (await machine.Run(null, "status")).Code);
    }

    [Fact, Trait("Requirement", "EST-07")]
    public async Task S13_new_root_is_reported_and_not_trusted()
    {
        await using var machine = await LabMachine.StartAsync();
        using var other = new LabAuthority("New");
        machine.Gateway.SentAuthorities = [.. machine.Gateway.Authority.Certificates, other.Root.RawData];
        machine.Gateway.Troubles.Enqueue(new() { Defect = Defect.None });
        Assert.Equal(StepOutcome.Completed, (await machine.Enroll()).Outcome);
        Assert.Contains(machine.Log.Lines, l => l.Contains("CN=New Root", StringComparison.Ordinal));
        machine.WriteConfiguration();
        var (code, output) = await machine.Run(null, "check");
        Assert.Equal(ExitCodes.Success, code);
        Assert.Contains("CN=New Root", output, StringComparison.Ordinal);
    }

    [Theory, SupportedOSPlatform("windows")]
    [InlineData(FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories, true)] // As in C:\ProgramData.
    [InlineData(FileSystemRights.DeleteSubdirectoriesAndFiles, false)]
    public void Folder_above_may_let_others_create_but_not_replace(FileSystemRights rights, bool accepted)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "About the rights of Windows.");
        var storage = new WindowsStorage();
        var parent = Path.Combine(Path.GetTempPath(), "aegisest-" + Guid.NewGuid().ToString("N"));
        try
        {
            storage.CreateDirectory(parent, FolderAccess.Private);
            var data = Path.Combine(parent, "data");
            storage.CreateDirectory(data, FolderAccess.Private);
            Assert.Null(storage.FindWeakness(data));

            var folder = new DirectoryInfo(parent);
            var security = folder.GetAccessControl();
            security.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), rights, AccessControlType.Allow));
            folder.SetAccessControl(security);
            Assert.Equal(accepted, storage.FindWeakness(data) is null);
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact]
    public void Modules_only_depend_on_what_the_architecture_allows()
    {
        static IEnumerable<string> References(string module) => Assembly.Load("AegisESTClient." + module)
            .GetReferencedAssemblies().Select(a => a.Name!).Where(n => n.StartsWith("AegisESTClient.", StringComparison.Ordinal));
        Assert.Empty(References("Core"));
        Assert.Empty(References("Contract"));
        foreach (var module in new[] { "Est", "Certificates", "Platform.Linux", "Platform.Windows", "Services" })
        {
            Assert.Equal(["AegisESTClient.Core"], References(module));
        }
    }

    [Fact, Trait("Requirement", "CTR-01")]
    public async Task Status_file_follows_the_contract_and_shows_a_block()
    {
        await using var machine = await LabMachine.StartAsync();
        machine.WriteConfiguration();
        var id = machine.Service.Id;
        await machine.Run(LabMachine.FirstCode, "enroll", id);
        machine.Gateway.Banned = true;
        Assert.Equal(ExitCodes.Blocked, (await machine.Run(null, "renew", id, "--force")).Code);
        var content = await File.ReadAllBytesAsync(Path.Combine(machine.DataDirectory, "status", id + ".json"), Cancellation);
        var status = StatusDocument.Read(content)!;
        Assert.Equal("BlockedByGateway", status.OperationState);
        Assert.Equal("critical", status.AlertLevel);
        Assert.Equal("refused", status.GatewayStatus);
        Assert.Equal("contact_gateway_admin", status.ActionRequired);
        Assert.Equal(403, status.LastError!.HttpStatus);
        Assert.Null(status.NextRenewal);
        Assert.Matches("^[0-9A-F]{64}$", status.CertificateThumbprint);
        Assert.NotNull(JsonNode.Parse(content)!["certificate_serial"]);
    }

    [SupportedOSPlatform("windows")]
    private static void AssertOnlyAdministrators(string folder)
    {
        SecurityIdentifier[] trusted =
            [new(WellKnownSidType.LocalSystemSid, null), new(WellKnownSidType.BuiltinAdministratorsSid, null)];
        foreach (var path in Directory.GetFiles(folder, "*", SearchOption.AllDirectories))
        {
            foreach (FileSystemAccessRule rule in
                new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                Assert.Contains((SecurityIdentifier)rule.IdentityReference, trusted);
            }
        }
    }

    /// <summary>Gives every account the right to write, and returns what puts the rights back.</summary>
    private static Action LetOthersWrite(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return LetUsersWrite(path);
        }

        var mode = File.GetUnixFileMode(path);
        File.SetUnixFileMode(path, mode | UnixFileMode.OtherWrite);
#pragma warning disable CA1416 // Only reached on Linux, but the analyzer does not follow a function.
        return () => File.SetUnixFileMode(path, mode);
#pragma warning restore CA1416
    }

    [SupportedOSPlatform("windows")]
    private static Action LetUsersWrite(string path)
    {
        var rule = new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.Modify, AccessControlType.Allow);
        void Change(Action<FileSystemSecurity> change)
        {
            if (Directory.Exists(path))
            {
                var security = new DirectoryInfo(path).GetAccessControl();
                change(security);
                new DirectoryInfo(path).SetAccessControl(security);
            }
            else
            {
                var security = new FileInfo(path).GetAccessControl();
                change(security);
                new FileInfo(path).SetAccessControl(security);
            }
        }

        Change([SupportedOSPlatform("windows")] (s) => s.AddAccessRule(rule));
        return [SupportedOSPlatform("windows")] () =>
            Change([SupportedOSPlatform("windows")] (s) => s.RemoveAccessRule(rule));
    }
}
