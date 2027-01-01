//===============================================================================================================
// Name        : Retry.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Repeats a check until the service is ready.
// Description : A service may need a moment after its start.
//===============================================================================================================

using System.Diagnostics;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>Repeats a check.</summary>
internal static class Retry
{
    /// <summary>Returns at the first success. After the limit, fails with the last error.</summary>
    public static async Task UntilSuccessAsync(Func<Task> check, TimeSpan limit, TimeSpan delay)
    {
        var watch = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                await check().ConfigureAwait(false);
                return;
            }
            catch (ServiceAdapterException) when (watch.Elapsed < limit)
            {
                await Task.Delay(delay).ConfigureAwait(false);
            }
        }
    }
}
