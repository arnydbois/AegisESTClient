//===============================================================================================================
// Name        : Retry.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Repeats a check until the service is ready.
// Description : A service may need a moment after its start.
//===============================================================================================================

using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>Repeats a check.</summary>
internal static class Retry
{
    /// <summary>Returns at the first success, and fails with the last error.</summary>
    public static async Task UntilSuccessAsync(Func<Task> check, int attempts, TimeSpan delay)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await check().ConfigureAwait(false);
                return;
            }
            catch (ServiceAdapterException) when (attempt < attempts)
            {
                await Task.Delay(delay).ConfigureAwait(false);
            }
        }
    }
}
