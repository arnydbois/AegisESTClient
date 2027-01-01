//===============================================================================================================
// Name        : ScheduleTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the dates and delays.
// Description : The thresholds come from the specification: two thirds, 80, 90, 95 and 100 % of the lifetime.
// Usage       : dotnet run --project tests/Unit -- -class AegisESTClient.Tests.Unit.ScheduleTests
//===============================================================================================================

using AegisESTClient.Core;

namespace AegisESTClient.Tests.Unit;

public sealed class ScheduleTests
{
    private static readonly DateTimeOffset Start = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset End = Start.AddDays(900);

    [Theory, Trait("Requirement", "OPE-06")]
    [InlineData(0, false, AlertLevel.None)]
    [InlineData(599.9, false, AlertLevel.None)]
    [InlineData(600, true, AlertLevel.None)]
    [InlineData(719.9, true, AlertLevel.None)]
    [InlineData(720, true, AlertLevel.Warning)]
    [InlineData(810, true, AlertLevel.Critical)]
    [InlineData(855, true, AlertLevel.Major)]
    [InlineData(900, true, AlertLevel.Expired)]
    [InlineData(2000, true, AlertLevel.Expired)]
    public void F09_each_threshold_gives_its_level(double days, bool due, AlertLevel level)
    {
        var now = Start.AddDays(days);
        Assert.Equal(due, now >= RenewalSchedule.RenewalDate(Start, End));
        Assert.Equal(level, RenewalSchedule.Level(Start, End, now));
    }

    [Fact, Trait("Requirement", "OPE-05")]
    public void Delays_double_up_to_the_last_one_with_a_random_part()
    {
        double[] minutes = [1, 2, 4, 8, 15];
        Assert.Equal(minutes.Length, Backoff.Count);
        for (var i = 0; i < minutes.Length; i++)
        {
            var nominal = TimeSpan.FromMinutes(minutes[i]);
            Assert.Equal(nominal * 0.8, Backoff.Delay(i, 0));
            Assert.Equal(nominal * 1.2, Backoff.Delay(i, 1));
        }
    }

    [Theory]
    [InlineData("syslog", true)]
    [InlineData("web-01", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("Syslog", false)]
    [InlineData("../etc", false)]
    [InlineData("a b", false)]
    public void Identifier_can_only_be_a_simple_name(string? id, bool valid) =>
        Assert.Equal(valid, ServiceDefinition.IsValidId(id));

    [Fact]
    public void Identifier_has_a_maximum_length()
    {
        Assert.True(ServiceDefinition.IsValidId(new('a', 64)));
        Assert.False(ServiceDefinition.IsValidId(new('a', 65)));
    }
}
