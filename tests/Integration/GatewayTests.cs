//===============================================================================================================
// Name        : GatewayTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests with the real gateway of AegisEST.
// Description : - Real programs, real clock, and a simulated authority behind the gateway.
//               - The names begin with the numbers of the test plan.
// Usage       : AEGISEST_TEST_SERVER=<path of AegisEST.TestServer.dll> dotnet run --project tests/Integration
//===============================================================================================================

using AegisESTClient.Cli;

namespace AegisESTClient.Tests.Integration;

public sealed class EnrollmentGatewayTests
{
    [Fact, Trait("Requirement", "EST-01"), Trait("Requirement", "EST-02")]
    public async Task F01_F04_service_enrolls_then_renews_with_its_certificate()
    {
        await using var programs = await Programs.StartAsync();
        await programs.Client(ExitCodes.Success, await programs.OpenEnrollment(), "enroll", programs.Service);
        var first = programs.Status;
        Assert.Equal("Completed", first.OperationState);
        Assert.Equal("initial_enrollment", first.OperationType);

        await programs.Client(ExitCodes.Success, null, "run");
        Assert.Equal(first.CertificateThumbprint, programs.Status.CertificateThumbprint);

        await programs.Client(ExitCodes.Success, null, "renew", programs.Service, "--force");
        var second = programs.Status;
        Assert.Equal("rekey", second.OperationType);
        Assert.NotEqual(first.CertificateThumbprint, second.CertificateThumbprint);

        // The certificate just received renews in its turn.
        await programs.Client(ExitCodes.Success, null, "renew", programs.Service, "--force");
        await programs.Client(ExitCodes.Success, null, "check");
    }

    [Fact, Trait("Requirement", "EST-04")]
    public async Task F05_pending_request_is_finished_later()
    {
        await using var programs = await Programs.StartAsync("--retry", "1");
        var code = await programs.OpenEnrollment();
        await programs.Server("answer pending");
        await programs.Client(ExitCodes.Later, code, "enroll", programs.Service);
        Assert.Equal("Pending", programs.Status.OperationState);
        var operation = programs.Status.OperationId;
        await programs.Server("answer issue");
        await Task.Delay(1500, TestContext.Current.CancellationToken);
        await programs.Client(ExitCodes.Success, code, "enroll", programs.Service);
        Assert.Equal(operation, programs.Status.OperationId);
    }

    [Fact, Trait("Requirement", "EST-08")]
    public async Task S05_wrong_code_is_refused()
    {
        await using var programs = await Programs.StartAsync();
        var code = await programs.OpenEnrollment();
        await programs.Client(ExitCodes.Failed, "wrong-code", "enroll", programs.Service);
        Assert.Equal("new_code", programs.Status.ActionRequired);
        Assert.Null(programs.Status.CertificateSerial);
        await programs.Client(ExitCodes.Success, code, "enroll", programs.Service);
    }
}

public sealed class LostAnswerGatewayTests
{
    [Fact, Trait("Requirement", "OPE-02"), Trait("Requirement", "OPE-03")]
    public async Task R04_client_killed_during_a_renewal_gets_the_same_certificate()
    {
        await using var programs = await Programs.StartAsync();
        await programs.Client(ExitCodes.Success, await programs.OpenEnrollment(), "enroll", programs.Service);
        await programs.KillDuringRequest(null, "renew", programs.Service, "--force");
        await programs.Client(ExitCodes.Success, null, "run");
        Assert.Equal("Completed", programs.Status.OperationState);

        // The server knows two certificates: the first one, and only one for the renewal.
        var serial = programs.Status.CertificateSerial!;
        var known = await programs.Server($"status {programs.Device}");
        Assert.Contains(serial, known, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, CountCertificates(known));
    }

    [Fact, Trait("Requirement", "OPE-03")]
    public async Task R05_client_that_comes_back_too_late_starts_once_again()
    {
        await using var programs = await Programs.StartAsync("--repeat-window", "1");
        await programs.Client(ExitCodes.Success, await programs.OpenEnrollment(), "enroll", programs.Service);
        await programs.KillDuringRequest(null, "renew", programs.Service, "--force");
        await programs.Client(ExitCodes.Success, null, "run");
        Assert.Equal("Completed", programs.Status.OperationState);
        Assert.Equal(3, CountCertificates(await programs.Server($"status {programs.Device}")));
    }

    private static int CountCertificates(string status) =>
        System.Text.RegularExpressions.Regex.Count(status, "(?m)^.*[0-9A-Fa-f]{16,}.*$");
}

public sealed class RefusalGatewayTests
{
    [Fact, Trait("Requirement", "BLK-01"), Trait("Requirement", "BLK-02")]
    public async Task S01_S03_banned_device_is_blocked_until_it_enrolls_again()
    {
        await using var programs = await Programs.StartAsync();
        await programs.Client(ExitCodes.Success, await programs.OpenEnrollment(), "enroll", programs.Service);
        await programs.Server($"ban {programs.Device} test");
        await programs.Client(ExitCodes.Blocked, null, "renew", programs.Service, "--force");
        Assert.Equal("BlockedByGateway", programs.Status.OperationState);
        Assert.Equal("critical", programs.Status.AlertLevel);
        await programs.Client(ExitCodes.Blocked, "any-code", "enroll", programs.Service);

        await programs.Client(ExitCodes.Success, null, "unblock", programs.Service, "--reason", "Trial");
        await programs.Client(ExitCodes.Blocked, null, "renew", programs.Service, "--force");

        await programs.Server($"reinstate {programs.Device}");
        await programs.Client(ExitCodes.Success, null, "unblock", programs.Service, "--reason", "Ban lifted");
        await programs.Client(ExitCodes.Success, await programs.OpenEnrollment(), "enroll", programs.Service);
        Assert.Equal("none", programs.Status.AlertLevel);
    }

    [Fact]
    public async Task R16_trouble_of_the_authority_never_blocks()
    {
        await using var programs = await Programs.StartAsync("--retry", "1", "--per-day", "20");
        await programs.Client(ExitCodes.Success, await programs.OpenEnrollment(), "enroll", programs.Service);

        await programs.Server("answer unavailable");
        await programs.Client(ExitCodes.Later, null, "renew", programs.Service, "--force");
        Assert.Equal("unavailable", programs.Status.GatewayStatus);
        await programs.Server("answer issue");
        await Task.Delay(1500, TestContext.Current.CancellationToken);
        await programs.Client(ExitCodes.Success, null, "run");

        await programs.Server("answer withhold");
        await programs.Client(ExitCodes.Failed, null, "renew", programs.Service, "--force");
        Assert.Equal(500, programs.Status.LastError!.HttpStatus);

        await programs.Server("answer deny");
        await programs.Client(ExitCodes.Later, null, "renew", programs.Service, "--force");
        Assert.Equal(502, programs.Status.LastError!.HttpStatus);
        Assert.Equal("RequestSubmitted", programs.Status.OperationState);
    }
}
