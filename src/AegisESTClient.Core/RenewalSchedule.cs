//===============================================================================================================
// Name        : RenewalSchedule.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Dates at which a certificate is renewed and alerts begin.
// Description : Parts of the lifetime of the certificate: two thirds, then 80, 90, 95 and 100 %.
//===============================================================================================================

namespace AegisESTClient.Core;

/// <summary>Urgency, from the time that a certificate has left.</summary>
public enum AlertLevel
{
    /// <summary>Less than 80 % of the lifetime has passed.</summary>
    None,

    /// <summary>80 %: the renewal should have succeeded long ago.</summary>
    Warning,

    /// <summary>90 %.</summary>
    Critical,

    /// <summary>95 %: the service is handled before the others.</summary>
    Major,

    /// <summary>The certificate has expired. Only an enrollment with a new code can replace it.</summary>
    Expired,
}

/// <summary>Computes the dates from the lifetime of a certificate.</summary>
public static class RenewalSchedule
{
    /// <summary>Returns the date from which a certificate is renewed: two thirds of its lifetime.</summary>
    public static DateTimeOffset RenewalDate(DateTimeOffset notBefore, DateTimeOffset notAfter) =>
        notBefore + ((notAfter - notBefore) * 2 / 3);

    /// <summary>Returns the urgency at a date.</summary>
    public static AlertLevel Level(DateTimeOffset notBefore, DateTimeOffset notAfter, DateTimeOffset now)
    {
        if (now >= notAfter)
        {
            return AlertLevel.Expired;
        }

        // Whole numbers, so that a threshold is reached at its exact date.
        var percent = (now - notBefore).Ticks * (Int128)100;
        var lifetime = (Int128)(notAfter - notBefore).Ticks;
        return percent >= 95 * lifetime ? AlertLevel.Major
            : percent >= 90 * lifetime ? AlertLevel.Critical
            : percent >= 80 * lifetime ? AlertLevel.Warning
            : AlertLevel.None;
    }
}
