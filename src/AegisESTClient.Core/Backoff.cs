//===============================================================================================================
// Name        : Backoff.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Delays between the attempts of one pass.
// Description : After the last one, the next pass takes over.
//===============================================================================================================

namespace AegisESTClient.Core;

/// <summary>Growing delays, with a random part so that many machines do not come back together.</summary>
public static class Backoff
{
    private static readonly int[] Minutes = [1, 2, 4, 8, 15];

    /// <summary>Number of new attempts in one pass.</summary>
    public static int Count => Minutes.Length;

    /// <summary>Returns the delay before a new attempt.</summary>
    /// <param name="attempt">Number of the new attempt, from zero.</param>
    /// <param name="random">Number between 0 and 1, which moves the delay by 20 % at most.</param>
    public static TimeSpan Delay(int attempt, double random) =>
        TimeSpan.FromMinutes(Minutes[attempt]) * (0.8 + (0.4 * random));
}
