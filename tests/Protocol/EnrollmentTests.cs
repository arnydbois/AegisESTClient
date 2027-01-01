//===============================================================================================================
// Name        : EnrollmentTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the enrollment and of the renewal.
// Description : Real HTTPS connections to a simulated gateway. The names begin with the numbers of the test plan.
// Usage       : dotnet run --project tests/Protocol -- -class AegisESTClient.Tests.Protocol.EnrollmentTests
//===============================================================================================================

using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Core;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Protocol;

public sealed class EnrollmentTests
{
    [Fact, Trait("Requirement", "EST-01"), Trait("Requirement", "KEY-01")]
    public async Task F01_service_enrolls_with_a_code()
    {
        await using var machine = await LabMachine.StartAsync();
        Assert.Equal(StepOutcome.Completed, (await machine.Enroll()).Outcome);
        Assert.Equal(OperationState.Completed, machine.OperationState);
        machine.AssertUsable();
        Assert.Equal(machine.Gateway.Authority.Issuer.RawData, Assert.Single(machine.State.Active!.Intermediates));
        var request = Assert.Single(machine.Gateway.Requests);
        Assert.Equal("simpleenroll", request.Operation);
        Assert.Null(request.ClientCertificate);
    }

    [Fact, Trait("Requirement", "EST-02"), Trait("Requirement", "OPE-06"), Trait("Requirement", "KEY-04")]
    public async Task F02_due_certificate_is_renewed_with_a_new_key_and_the_current_certificate()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var old = machine.State.Active!;
        machine.GoTo(0.67);
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
        var state = machine.State;
        Assert.NotEqual(old.Id, state.Active!.Id);
        Assert.Equal(old.Id, state.Previous!.Id);
        Assert.Equal(machine.Clock.GetUtcNow() + TimeSpan.FromDays(14), state.PreviousUntil);
        machine.AssertUsable();
        var request = Assert.Single(machine.Gateway.Requests);
        Assert.Equal("simplereenroll", request.Operation);
        Assert.Null(request.Authorization);
        using var certificate = X509CertificateLoader.LoadCertificate(old.Certificate);
        Assert.Equal(certificate.Thumbprint, request.ClientCertificate);
    }

    [Fact, Trait("Requirement", "OPE-06")]
    public async Task F03_nothing_is_sent_before_the_date()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(0.66);
        Assert.Equal(StepOutcome.NothingToDo, (await machine.Pass()).Outcome);
        Assert.Empty(machine.Gateway.Received);
    }

    [Fact, Trait("Requirement", "OPE-07")]
    public async Task F04_forced_renewal_only_ignores_the_date()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        Assert.Equal(StepOutcome.Completed, (await machine.Renew()).Outcome);

        // While a delay of the gateway runs, a forced renewal is refused here.
        machine.Gateway.Troubles.Enqueue(new() { Status = 429, RetryAfter = "3600" });
        Assert.Equal(StepOutcome.Waiting, (await machine.Renew()).Outcome);
        machine.Gateway.Received.Clear();
        Assert.Equal(StepOutcome.Denied, (await machine.Renew()).Outcome);
        Assert.Equal(StepOutcome.Waiting, (await machine.Advance()).Outcome);
        Assert.Empty(machine.Gateway.Received);
    }

    [Fact, Trait("Requirement", "EST-04"), Trait("Requirement", "OPE-03")]
    public async Task F05_deferred_request_is_repeated_after_the_delay()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Gateway.Troubles.Enqueue(new() { Status = 202, RetryAfter = "7200" });
        Assert.Equal(StepOutcome.Waiting, (await machine.Renew()).Outcome);
        Assert.Equal(OperationState.Pending, machine.OperationState);

        machine.Clock.Advance(TimeSpan.FromMinutes(119));
        await machine.Advance();
        Assert.Single(machine.Gateway.Requests);

        machine.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(StepOutcome.Completed, (await machine.Advance()).Outcome);
        Assert.Equal(2, machine.Gateway.Requests.Count);
        Assert.Single(machine.Gateway.Requests.Select(r => r.Body).Distinct());
    }

    [Fact]
    public async Task F05_deferred_enrollment_continues_with_the_code_given_again()
    {
        await using var machine = await LabMachine.StartAsync();
        machine.Gateway.Troubles.Enqueue(new() { Status = 202, RetryAfter = "600" });
        Assert.Equal(StepOutcome.Waiting, (await machine.Enroll()).Outcome);

        // A pass has no code, so it can only leave the request as it is.
        machine.Clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(StepOutcome.NothingToDo, (await machine.Pass()).Outcome);
        Assert.Equal(StepOutcome.Completed, (await machine.Enroll()).Outcome);
        Assert.Single(machine.Gateway.Requests.Select(r => r.Body).Distinct());
    }

    [Theory, Trait("Requirement", "EST-04")]
    [InlineData(429, GatewayStatus.Throttled)]
    [InlineData(503, GatewayStatus.Unavailable)]
    public async Task Delay_given_as_a_date_is_respected(int status, GatewayStatus expected)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var date = machine.Clock.GetUtcNow().AddHours(2);
        machine.Gateway.Troubles.Enqueue(
            new() { Status = status, RetryAfter = date.ToString("R", CultureInfo.InvariantCulture) });
        var result = await machine.Renew();
        Assert.Equal(StepOutcome.Waiting, result.Outcome);
        Assert.Equal(date, result.RetryAt);
        Assert.Equal(expected, machine.State.Gateway);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(404)]
    [InlineData(415)]
    [InlineData(302)]
    public async Task Rejected_request_waits_for_a_person(int status)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(0.7);
        machine.Gateway.Troubles.Enqueue(new() { Status = status });
        Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
        Assert.Equal(ErrorCodes.RequestRejected, machine.State.LastError!.Code);
        Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
        Assert.Single(machine.Gateway.Requests);
        machine.AssertUsable();

        // Once the cause is corrected, a person starts again.
        Assert.Equal(StepOutcome.Completed, (await machine.Renew()).Outcome);
    }

    [Fact, Trait("Requirement", "OPE-03")]
    public async Task R16_failure_of_the_gateway_is_not_repeated()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(0.7);
        machine.Gateway.Troubles.Enqueue(new() { Status = 500 });
        Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
        machine.Clock.Advance(TimeSpan.FromDays(1));
        await machine.Pass();
        Assert.Single(machine.Gateway.Requests);
        Assert.Equal(RequiredAction.ContactGatewayAdministrator, machine.State.LastError!.Action);
    }

    [Fact]
    public async Task Refusal_by_the_authority_is_tried_once_in_each_pass_and_never_blocks()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(0.7);
        machine.Gateway.Troubles.Enqueue(new() { Status = 502 });
        Assert.Equal(StepOutcome.Waiting, (await machine.Pass()).Outcome);
        Assert.Single(machine.Gateway.Requests);
        Assert.Equal(GatewayStatus.Unavailable, machine.State.Gateway);
        machine.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
    }

    [Fact, Trait("Requirement", "INS-04")]
    public async Task F10_previous_certificate_and_its_key_are_removed_after_the_delay()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var old = machine.State.Active!;
        await machine.Renew();
        machine.Clock.Advance(TimeSpan.FromDays(13));
        await machine.Pass();
        Assert.Contains(old.Id, machine.StoredKeys);
        machine.Clock.Advance(TimeSpan.FromDays(1));
        await machine.Pass();
        Assert.Null(machine.State.Previous);
        machine.AssertUsable();
        Assert.Throws<KeyUnavailableException>(() => machine.Keys.Open(machine.Service.Id, old.Id));
    }

    [Fact]
    public async Task Previous_certificate_is_not_kept_after_its_end()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var old = machine.State.Active!;
        machine.Clock.Advance(old.NotAfter - machine.Clock.GetUtcNow() - TimeSpan.FromDays(3));
        await machine.Renew();
        Assert.Equal(old.NotAfter, machine.State.PreviousUntil);
    }

    [Fact]
    public async Task Names_stay_those_of_the_certificate_until_a_new_enrollment()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Service = machine.Service with { Subject = "CN=new.example.com" };
        machine.Restart();
        Assert.Equal(StepOutcome.Completed, (await machine.Renew()).Outcome);
        using (var certificate = X509CertificateLoader.LoadCertificate(machine.State.Active!.Certificate))
        {
            Assert.Equal("CN=syslog.example.com", certificate.Subject);
        }

        machine.Gateway.Code = "second";
        Assert.Equal(StepOutcome.Completed, (await machine.Enroll("second")).Outcome);
        using var changed = X509CertificateLoader.LoadCertificate(machine.State.Active!.Certificate);
        Assert.Equal("CN=new.example.com", changed.Subject);
    }
}
