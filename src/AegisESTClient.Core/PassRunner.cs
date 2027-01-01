//===============================================================================================================
// Name        : PassRunner.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Periodic pass over every service.
// Description : - The most urgent service goes first.
//               - Temporary problems are tried again with growing delays. What remains waits for the next pass.
//               - A problem with one service never stops the others.
//===============================================================================================================

using System.Security.Cryptography;

namespace AegisESTClient.Core;

/// <summary>Runs one pass.</summary>
/// <param name="clock">Clock, also used for the delays.</param>
/// <param name="log">Journal.</param>
public sealed class PassRunner(TimeProvider clock, IClientLog log)
{
    /// <summary>Longest time that a pass waits: the next one starts an hour later.</summary>
    private static readonly TimeSpan MaximumDuration = TimeSpan.FromMinutes(45);

    /// <summary>Handles every service, and returns the last result of each.</summary>
    /// <param name="engines">Services.</param>
    /// <param name="updated">Called after each step of a service, with the error that prevented it if there was one.</param>
    /// <param name="cancellationToken">Stops the pass. What was started continues at the next one.</param>
    public async Task<IReadOnlyDictionary<string, StepResult>> RunAsync(
        IReadOnlyCollection<ServiceEngine> engines, Action<ServiceEngine, ErrorRecord?> updated,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(engines);
        ArgumentNullException.ThrowIfNull(updated);
        var deadline = clock.GetUtcNow() + MaximumDuration;
        var results = new Dictionary<string, StepResult>();
        var remaining = Sort(engines);
        for (var attempt = 0; ; attempt++)
        {
            foreach (var engine in remaining)
            {
                results[engine.Service.Id] = await StepAsync(engine, updated, cancellationToken).ConfigureAwait(false);
            }

            remaining = [.. remaining.Where(e =>
                results[e.Service.Id] is { Outcome: StepOutcome.Retry }
                || (results[e.Service.Id] is { Outcome: StepOutcome.Waiting, RetryAt: { } date } && date < deadline))];
            if (remaining.Count == 0 || attempt == Backoff.Count)
            {
                return results;
            }

            var next = clock.GetUtcNow() + Backoff.Delay(attempt, RandomNumberGenerator.GetInt32(1001) / 1000.0);

            // If the gateway gave a date to all of them, coming back earlier is useless.
            var first = remaining.Min(e => results[e.Service.Id].RetryAt ?? DateTimeOffset.MinValue);
            next = first > next ? first : next;
            if (next > deadline)
            {
                return results;
            }

            await Task.Delay(next - clock.GetUtcNow(), clock, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Puts the interrupted operations first, then the certificates that expire first.</summary>
    private static List<ServiceEngine> Sort(IReadOnlyCollection<ServiceEngine> engines) =>
        [.. engines.OrderBy(e =>
        {
            try
            {
                var state = e.Load();
                return state.Operation is { InProgress: true }
                    ? DateTimeOffset.MinValue
                    : state.Active?.NotAfter ?? DateTimeOffset.MaxValue;
            }
            catch (Exception error) when (IsStorageError(error))
            {
                // The step reports it.
                return DateTimeOffset.MaxValue;
            }
        })];

    /// <summary>Tells whether an exception comes from the disk, the rights or the key store.</summary>
    public static bool IsStorageError(Exception error) =>
        error is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException;

    private async Task<StepResult> StepAsync(
        ServiceEngine engine, Action<ServiceEngine, ErrorRecord?> updated, CancellationToken cancellationToken)
    {
        StepResult result;
        ErrorRecord? error = null;
        try
        {
            result = await engine.AdvanceAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (IsStorageError(e))
        {
            log.Failure($"{engine.Service.Id}: {ErrorCodes.StorageFailure}: {e.Message}");
            error = new(
                ErrorCodes.StorageFailure, e.Message, clock.GetUtcNow(), Action: RequiredAction.CheckConfiguration);
            result = new(StepOutcome.Failed, e.Message);
        }

        updated(engine, error);
        return result;
    }
}
