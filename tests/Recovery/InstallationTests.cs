//===============================================================================================================
// Name        : InstallationTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the installation in a service and of the rollback.
// Description : - The service is simulated, and everything else is real.
//               - The names begin with the numbers of the test plan.
// Usage       : dotnet run --project tests/Recovery -- -class AegisESTClient.Tests.Recovery.InstallationTests
//===============================================================================================================

using AegisESTClient.Cli;
using AegisESTClient.Core;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Recovery;

public sealed class InstallationTests
{
    private readonly LabService _service = new();

    public static TheoryData<int, bool, bool> Stops
    {
        get
        {
            var data = new TheoryData<int, bool, bool>();
            for (var write = 1; write <= 11; write++)
            {
                foreach (var after in new[] { false, true })
                {
                    data.Add(write, after, false);
                    data.Add(write, after, true);
                }
            }

            return data;
        }
    }

    [Fact, Trait("Requirement", "INS-01"), Trait("Requirement", "INS-02")]
    public async Task Certificate_is_in_use_only_once_the_service_presents_it()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        Assert.Equal(["inspect", "back up", "install", "reload", "verify"], _service.Actions);
        Assert.Equal(machine.State.Active!.Id, _service.Presented);
        Assert.Equal(ServiceHealth.Ok, machine.State.Health);
    }

    [Fact]
    public async Task Service_that_is_not_there_costs_no_certificate()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: false, _service);
        _service.Fails = (action, _) => action == "inspect";
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll()).Outcome);
        Assert.Equal(ErrorCodes.ServiceUnusable, machine.State.LastError!.Code);
        Assert.Empty(machine.Gateway.Received);
    }

    /// <summary>With a failure, the service goes back to its certificate, and the new one is tried again a day later.</summary>
    [Theory, MemberData(nameof(Stops)), Trait("Requirement", "OPE-02"), Trait("Requirement", "INS-03")]
    public async Task R01_stop_at_any_write_ends_with_a_working_service(int write, bool after, bool fails)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        var old = machine.State.Active!.Id;
        machine.GoTo(0.7);
        _service.Fails = (action, id) => fails && action == "verify" && id != old;
        machine.Storage.StopAt = machine.Storage.Writes + write;
        machine.Storage.StopAfter = after;
        try
        {
            await machine.Advance();
        }
        catch (SimulatedStopException)
        {
            machine.Restart();
            await machine.Advance();
        }

        // The number of writes depends on the system. The last ones may never be reached.
        machine.Storage.StopAt = null;
        var state = machine.State;
        Assert.Equal(2, machine.Gateway.IssuedCount);
        Assert.Equal(state.Active!.Id, _service.Presented);
        Assert.Equal(fails, state.Active.Id == old);
        Assert.Equal(fails ? OperationState.Failed : OperationState.Completed, machine.OperationState);
        Assert.Equal(2, machine.StoredKeys.Count);

        if (fails)
        {
            _service.Fails = (_, _) => false;
            machine.Clock.Advance(TimeSpan.FromDays(1));
            machine.Gateway.Received.Clear();
            Assert.Equal(StepOutcome.Completed, (await machine.Advance()).Outcome);
            Assert.NotEqual(old, _service.Presented);
            Assert.Empty(machine.Gateway.Received);
        }

        machine.AssertUsable();
    }

    [Theory, Trait("Requirement", "INS-03")]
    [InlineData("install")]
    [InlineData("reload")]
    [InlineData("verify")]
    public async Task R07_R08_R15_failed_installation_goes_back_and_stops_after_three_attempts(string failing)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        var old = machine.State.Active!.Id;
        machine.GoTo(0.7);
        _service.Fails = (action, id) => action == failing && id != old;
        for (var day = 1; day <= 3; day++)
        {
            _service.Actions.Clear();
            Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
            Assert.Contains(failing, _service.Actions);
            Assert.Equal(old, _service.Presented);
            Assert.Equal(old, machine.State.Active!.Id);
            Assert.Equal(ServiceHealth.Degraded, machine.State.Health);
            Assert.Equal(ErrorCodes.InstallationFailed, machine.State.LastError!.Code);

            // Each attempt may interrupt the service, so the next one waits.
            _service.Actions.Clear();
            machine.Clock.Advance(TimeSpan.FromHours(23));
            await machine.Pass();
            Assert.DoesNotContain("install", _service.Actions);
            machine.Clock.Advance(TimeSpan.FromHours(1));
        }

        machine.Clock.Advance(TimeSpan.FromDays(2));
        await machine.Pass();
        Assert.DoesNotContain("install", _service.Actions);
        Assert.Equal(RequiredAction.CheckService, machine.State.LastError!.Action);
        Assert.Equal(2, machine.Gateway.IssuedCount);

        // A person corrected the service: the certificate already received is used.
        _service.Fails = (_, _) => false;
        Assert.Equal(StepOutcome.Completed, (await machine.Renew()).Outcome);
        Assert.Equal(2, machine.Gateway.IssuedCount);
        Assert.Equal(machine.State.Active!.Id, _service.Presented);
        machine.AssertUsable();
    }

    [Fact, Trait("Requirement", "INS-03")]
    public async Task R09_failed_rollback_raises_an_alert_and_touches_nothing_more()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        machine.GoTo(0.7);
        _service.Fails = (action, _) => action == "reload";
        Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
        Assert.Equal(ErrorCodes.RollbackFailed, machine.State.LastError!.Code);
        Assert.Equal(ServiceHealth.Down, machine.State.Health);
        Assert.Equal("critical", StatusWriter.Describe("x", machine.State, machine.Clock.GetUtcNow()).AlertLevel);
        Assert.Equal(2, machine.StoredKeys.Count);
        _service.Actions.Clear();
        machine.Clock.Advance(TimeSpan.FromDays(5));
        await machine.Pass();
        Assert.DoesNotContain("install", _service.Actions);
        Assert.DoesNotContain("restore", _service.Actions);
        Assert.DoesNotContain("reload", _service.Actions);
    }

    [Fact]
    public async Task First_installation_that_fails_leaves_the_service_as_it_was()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: false, _service);
        _service.Fails = (action, id) => action == "verify" && id is not null;
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll()).Outcome);
        Assert.Null(_service.Presented);
        Assert.Null(machine.State.Active);
        _service.Fails = (_, _) => false;
        machine.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
        Assert.Equal(1, machine.Gateway.IssuedCount);
    }

    [Fact]
    public async Task Expired_certificate_is_put_back_if_the_service_worked_with_it()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        var old = machine.State.Active!.Id;
        machine.GoTo(1);
        machine.Gateway.Code = "second";
        _service.Fails = (action, id) => action == "verify" && id != old;
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll("second")).Outcome);
        Assert.Equal(old, _service.Presented);
        Assert.Equal("expired", StatusWriter.Describe("x", machine.State, machine.Clock.GetUtcNow()).AlertLevel);
    }

    [Fact]
    public async Task Administrator_can_put_the_previous_certificate_back_without_the_gateway()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        var old = machine.State.Active!.Id;
        Assert.Equal(StepOutcome.Denied, (await machine.Engine.RollBackAsync()).Outcome);
        await machine.Renew();
        var renewed = machine.State.Active!.Id;
        machine.Gateway.Received.Clear();
        Assert.Equal(StepOutcome.Completed, (await machine.Engine.RollBackAsync()).Outcome);
        Assert.Equal(old, _service.Presented);
        Assert.Equal(old, machine.State.Active!.Id);

        // The next passes respect this choice, until a person asks for the new certificate again.
        machine.Clock.Advance(TimeSpan.FromDays(5));
        await machine.Pass();
        Assert.Equal(old, _service.Presented);
        Assert.Equal(StepOutcome.Completed, (await machine.Renew()).Outcome);
        Assert.Equal(renewed, _service.Presented);
        Assert.Empty(machine.Gateway.Received);
        machine.AssertUsable();
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    [InlineData(2, true)]
    public async Task Requested_rollback_survives_a_stop(int write, bool after)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        var old = machine.State.Active!.Id;
        await machine.Renew();
        var renewed = machine.State.Active!.Id;
        machine.Storage.StopAt = machine.Storage.Writes + write;
        machine.Storage.StopAfter = after;
        await Assert.ThrowsAsync<SimulatedStopException>(machine.Engine.RollBackAsync);
        machine.Restart();
        await machine.Advance();

        // Stopped before the request was written, nothing happened. Otherwise, it is carried out.
        Assert.Equal(write == 1 && !after ? renewed : old, _service.Presented);
        Assert.Equal(machine.State.Active!.Id, _service.Presented);
        machine.AssertUsable();
    }

    [Fact]
    public async Task Service_is_still_watched_while_a_certificate_waits()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        var old = machine.State.Active!.Id;
        machine.GoTo(0.7);
        _service.Fails = (action, id) => action == "verify" && id != old;
        await machine.Pass();
        Assert.Equal(ServiceHealth.Degraded, machine.State.Health);
        _service.Fails = (action, _) => action == "verify";
        await machine.Pass();
        Assert.Equal(ServiceHealth.Down, machine.State.Health);
        _service.Fails = (_, _) => false;
        await machine.Pass();
        Assert.Equal(ServiceHealth.Degraded, machine.State.Health);
        Assert.Equal(ErrorCodes.InstallationFailed, machine.State.LastError!.Code);
    }

    [Fact]
    public async Task Rollback_that_fails_keeps_the_current_certificate()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        var old = machine.State.Active!.Id;
        await machine.Renew();
        var renewed = machine.State.Active!.Id;
        _service.Fails = (action, id) => action == "verify" && id == old;
        Assert.Equal(StepOutcome.Failed, (await machine.Engine.RollBackAsync()).Outcome);
        Assert.Equal(renewed, _service.Presented);
        Assert.Equal(renewed, machine.State.Active!.Id);
        Assert.Equal(ServiceHealth.Ok, machine.State.Health);
        machine.AssertUsable();
    }

    [Fact]
    public async Task Each_pass_looks_at_the_service()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true, _service);
        _service.Fails = (action, _) => action == "verify";
        await machine.Pass();
        Assert.Equal(ServiceHealth.Down, machine.State.Health);
        Assert.Equal(ErrorCodes.ServiceCheckFailed, machine.State.LastError!.Code);
        _service.Fails = (_, _) => false;
        await machine.Pass();
        Assert.Equal(ServiceHealth.Ok, machine.State.Health);
        Assert.Null(machine.State.LastError);
    }
}
