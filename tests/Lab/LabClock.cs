//===============================================================================================================
// Name        : LabClock.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Clock of the tests.
// Description : Waiting moves the clock forward at once, so that no test lasts as long as the delay that it checks.
//===============================================================================================================

namespace AegisESTClient.Tests.Lab;

/// <summary>Clock that only moves when a test, or a delay, asks for it.</summary>
public sealed class LabClock : TimeProvider
{
    private DateTimeOffset _now = new(DateTimeOffset.UtcNow.Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, TimeSpan.Zero);

    /// <summary>Delays asked for.</summary>
    public List<TimeSpan> Delays { get; } = [];

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan time) => _now += time;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Delays.Add(dueTime);
        Advance(dueTime);
        return System.CreateTimer(callback, state, TimeSpan.Zero, Timeout.InfiniteTimeSpan);
    }
}
