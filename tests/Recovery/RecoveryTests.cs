//===============================================================================================================
// Name        : RecoveryTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the stops and of the lost answers.
// Description : - The client is stopped before and after each of its writes, not at a few chosen moments.
//               - The names begin with the numbers of the test plan.
// Usage       : dotnet run --project tests/Recovery -- -class AegisESTClient.Tests.Recovery.RecoveryTests
//===============================================================================================================

using AegisESTClient.Cli;
using AegisESTClient.Core;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Recovery;

public sealed class RecoveryTests
{
    /// <summary>
    /// Writes of an operation: key, KeyGenerated, RequestSubmitted, CertificateReceived, CertificateValidated,
    /// certificate, Completed. On Windows, the system writes the key itself.
    /// </summary>
    private static readonly int LastWrite = OperatingSystem.IsWindows() ? 6 : 7;

    private static readonly int AnswerWrite = LastWrite - 3;

    /// <summary>More than the writes of an operation: the last numbers check that nothing stops any more.</summary>
    public static TheoryData<int, bool, bool> Stops
    {
        get
        {
            var data = new TheoryData<int, bool, bool>();
            for (var write = 1; write <= 8; write++)
            {
                data.Add(write, false, false);
                data.Add(write, false, true);
                data.Add(write, true, false);
                data.Add(write, true, true);
            }

            return data;
        }
    }

    [Theory, MemberData(nameof(Stops)), Trait("Requirement", "OPE-01"), Trait("Requirement", "OPE-02")]
    public async Task R01_stop_at_any_write_leaves_one_certificate_and_no_lost_key(int write, bool after, bool renews)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: renews);
        var before = machine.Gateway.IssuedCount;
        if (renews)
        {
            machine.GoTo(0.7);
        }

        machine.Storage.StopAt = machine.Storage.Writes + write;
        machine.Storage.StopAfter = after;
        var stopped = false;
        try
        {
            await (renews ? machine.Advance() : machine.Enroll());
        }
        catch (SimulatedStopException)
        {
            stopped = true;
        }

        Assert.Equal(write <= LastWrite, stopped);

        // The service can still use its certificate at this moment.
        machine.Restart();
        if (renews)
        {
            machine.Keys.OpenIdentity(machine.Service.Id, machine.State.Active!).Dispose();
        }

        if (stopped)
        {
            var isDone = machine.OperationState == OperationState.Completed && (renews || machine.State.Active is not null)
                && machine.Gateway.IssuedCount > before;
            var result = await (renews || isDone ? machine.Advance() : machine.Enroll());
            Assert.Equal(isDone ? StepOutcome.NothingToDo : StepOutcome.Completed, result.Outcome);
        }

        Assert.Equal(OperationState.Completed, machine.OperationState);
        Assert.Equal(before + 1, machine.Gateway.IssuedCount);
        machine.AssertUsable();
    }

    [Fact, Trait("Requirement", "OPE-03")]
    public async Task R04_lost_answer_gives_the_same_certificate_within_ten_minutes()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Gateway.Troubles.Enqueue(Trouble.LoseAnswer);
        Assert.Equal(StepOutcome.Retry, (await machine.Renew()).Outcome);
        Assert.Equal(OperationState.RequestSubmitted, machine.OperationState);
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
        Assert.Equal(2, machine.Gateway.IssuedCount);
        Assert.Single(machine.Gateway.Requests.Select(r => r.Body).Distinct());
    }

    [Theory, InlineData(false), InlineData(true), Trait("Requirement", "OPE-03")]
    public async Task R05_lost_answer_gives_one_new_operation_after_ten_minutes(bool enrolls)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: !enrolls);
        var before = machine.Gateway.IssuedCount;
        machine.Gateway.Troubles.Enqueue(Trouble.LoseAnswer);
        await (enrolls ? machine.Enroll() : machine.Renew());
        machine.Clock.Advance(TimeSpan.FromMinutes(11));
        if (enrolls)
        {
            // The code was used, so the operator asked for another one.
            machine.Gateway.Code = "second";
            Assert.Equal(StepOutcome.Completed, (await machine.Enroll("second")).Outcome);
        }
        else
        {
            Assert.Equal(StepOutcome.Completed, (await machine.Advance()).Outcome);
        }

        Assert.Equal(3, machine.Gateway.Requests.Count);
        Assert.Equal(2, machine.Gateway.Requests.Select(r => r.Body).Distinct().Count());
        Assert.Equal(before + 2, machine.Gateway.IssuedCount);
        machine.AssertUsable();
    }

    [Fact, Trait("Requirement", "OPE-02"), Trait("Requirement", "OPE-03")]
    public async Task R05_stop_before_the_answer_is_stored_counts_as_a_lost_answer()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Storage.StopAt = machine.Storage.Writes + AnswerWrite;
        await Assert.ThrowsAsync<SimulatedStopException>(machine.Renew);
        Assert.Equal(2, machine.Gateway.IssuedCount);
        machine.Restart();
        machine.Clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(StepOutcome.Completed, (await machine.Advance()).Outcome);
        Assert.Equal(3, machine.Gateway.IssuedCount);
    }

    [Fact, Trait("Requirement", "BLK-01")]
    public async Task R05_second_refusal_after_a_lost_answer_blocks()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Gateway.Troubles.Enqueue(Trouble.LoseAnswer);
        await machine.Renew();
        machine.Gateway.Banned = true;
        Assert.Equal(StepOutcome.Blocked, (await machine.Advance()).Outcome);
        Assert.Equal(3, machine.Gateway.Requests.Count);
    }

    [Fact]
    public async Task Wrong_code_does_not_lose_a_certificate_that_can_still_be_fetched()
    {
        await using var machine = await LabMachine.StartAsync();
        machine.Gateway.Troubles.Enqueue(Trouble.LoseAnswer);
        await machine.Enroll();
        machine.Gateway.Troubles.Enqueue(new() { Status = 401 });
        Assert.Equal(StepOutcome.Failed, (await machine.Enroll("typing error")).Outcome);
        Assert.Equal(StepOutcome.Completed, (await machine.Enroll()).Outcome);
        Assert.Equal(1, machine.Gateway.IssuedCount);
    }

    [Fact]
    public async Task Unreadable_answer_counts_as_lost()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Gateway.Troubles.Enqueue(new() { Body = "<html>Maintenance</html>" });
        Assert.Equal(StepOutcome.Retry, (await machine.Renew()).Outcome);
        Assert.True(machine.State.Operation!.OutcomeUnknown);
        Assert.Equal(StepOutcome.Completed, (await machine.Advance()).Outcome);
    }

    [Fact, Trait("Requirement", "OPE-02")]
    public async Task R06_received_certificate_is_finished_without_the_gateway()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Storage.StopAt = machine.Storage.Writes + AnswerWrite;
        machine.Storage.StopAfter = true;
        await Assert.ThrowsAsync<SimulatedStopException>(machine.Renew);
        Assert.Equal(OperationState.CertificateReceived, machine.OperationState);
        machine.Restart();
        machine.Gateway.Received.Clear();
        Assert.Equal(StepOutcome.Completed, (await machine.Advance()).Outcome);
        Assert.Empty(machine.Gateway.Received);
    }

    [Fact, Trait("Requirement", "KEY-03")]
    public async Task R10_unavailable_key_is_reported_and_nothing_is_sent()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var active = machine.State.Active!;
        var other = Guid.NewGuid();
        machine.Keys.Create(machine.Service.Id, other).Dispose();
        machine.Keys.RemoveExcept(machine.Service.Id, [other]);
        machine.GoTo(0.7);
        Assert.Equal(StepOutcome.Failed, (await machine.Pass()).Outcome);
        Assert.Equal(ErrorCodes.KeyUnavailable, machine.State.LastError!.Code);
        Assert.Equal(active.Id, machine.State.Active!.Id);
        Assert.Empty(machine.Gateway.Received);
    }

    [Fact, Trait("Requirement", "OPE-05")]
    public async Task R11_unreachable_gateway_is_tried_again_with_growing_delays()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(0.7);
        machine.GatewayAddress = new("https://127.0.0.1:1");
        machine.Restart();
        var active = machine.State.Active!.Id;
        for (var day = 0; day < 3; day++)
        {
            Assert.Equal(StepOutcome.Retry, (await machine.Pass()).Outcome);
            machine.Clock.Advance(TimeSpan.FromDays(1));
        }

        Assert.Equal(3 * Backoff.Count, machine.Clock.Delays.Count);
        Assert.Equal(GatewayStatus.Unreachable, machine.State.Gateway);
        Assert.Equal(active, machine.State.Active!.Id);

        // Nothing was ever received, so the same request is still the right one.
        Assert.False(machine.State.Operation!.OutcomeUnknown);
        machine.GatewayAddress = null;
        machine.Restart();
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
        Assert.Equal(2, machine.Gateway.IssuedCount);
    }

    [Theory, InlineData(500), InlineData(502)]
    public async Task Failure_before_the_request_is_only_temporary(int status)
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.Gateway.AuthoritiesTrouble = new() { Status = status };
        machine.GoTo(0.7);
        Assert.Equal(StepOutcome.Retry, (await machine.Pass()).Outcome);
        Assert.Empty(machine.Gateway.Requests);
        machine.Gateway.AuthoritiesTrouble = null;
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
    }

    [Fact]
    public async Task Pass_waits_for_a_near_date_and_leaves_a_far_one()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(0.7);
        machine.Gateway.Troubles.Enqueue(new() { Status = 503, RetryAfter = "1200" });
        var start = machine.Clock.GetUtcNow();
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
        Assert.Equal(TimeSpan.FromMinutes(20), machine.Clock.GetUtcNow() - start);

        machine.GoTo(0.7);
        machine.Gateway.Troubles.Enqueue(new() { Status = 503, RetryAfter = "7200" });
        start = machine.Clock.GetUtcNow();
        Assert.Equal(StepOutcome.Waiting, (await machine.Pass()).Outcome);
        Assert.Equal(start, machine.Clock.GetUtcNow());
    }

    [Fact, Trait("Requirement", "OPE-04")]
    public async Task R13_only_one_client_works_at_a_time()
    {
        await using var machine = await LabMachine.StartAsync();
        machine.WriteConfiguration();
        using (MachineLock.TryTake(machine.Storage, machine.DataDirectory))
        {
            Assert.Equal(ExitCodes.Busy, (await machine.Run(null, "run")).Code);
        }

        Assert.Equal(ExitCodes.Success, (await machine.Run(null, "run")).Code);
    }

    [Fact, Trait("Requirement", "KEY-03")]
    public async Task R14_full_disk_leaves_the_state_and_the_certificate()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        machine.GoTo(0.7);
        machine.Storage.IsFull = true;
        ErrorRecord? reported = null;
        await new PassRunner(machine.Clock, machine.Log)
            .RunAsync([machine.Engine], (_, error) => reported = error, TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.StorageFailure, reported!.Code);
        Assert.Empty(machine.Gateway.Received);
        machine.Storage.IsFull = false;
        Assert.Equal(StepOutcome.Completed, (await machine.Pass()).Outcome);
        machine.AssertUsable();
    }

    [Fact]
    public async Task Damaged_state_is_never_replaced()
    {
        await using var machine = await LabMachine.StartAsync(enrolled: true);
        var path = Path.Combine(FileStateStore.ServiceDirectory(machine.DataDirectory, machine.Service.Id), "state.json");
        machine.Storage.Write(path, "{ cut"u8);
        machine.WriteConfiguration();
        Assert.Equal(ExitCodes.Failed, (await machine.Run(null, "run")).Code);
        Assert.Equal("{ cut", await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken));
    }
}
