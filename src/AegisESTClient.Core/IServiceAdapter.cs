//===============================================================================================================
// Name        : IServiceAdapter.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What each kind of service provides to install a certificate.
// Description : - Small actions that can be repeated: after a stop, the last one is done again.
//               - The core decides the order. An adapter never does.
//===============================================================================================================

namespace AegisESTClient.Core;

/// <summary>An action on a service failed.</summary>
public sealed class ServiceAdapterException : Exception
{
    /// <summary>Creates the exception.</summary>
    public ServiceAdapterException()
    {
    }

    /// <summary>Creates the exception.</summary>
    public ServiceAdapterException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception.</summary>
    public ServiceAdapterException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>How far a service is checked.</summary>
public enum VerificationDepth
{
    /// <summary>The service runs and presents the certificate.</summary>
    Certificate,

    /// <summary>It also does its work. This may leave a trace, so it is only done after an installation.</summary>
    Function,
}

/// <summary>Installs certificates in a kind of service. Each method fails with <see cref="ServiceAdapterException"/>.</summary>
public interface IServiceAdapter
{
    /// <summary>Checks that the service and its tools are there. Changes nothing.</summary>
    Task InspectAsync();

    /// <summary>Describes what the service uses now, so that it can be put back.</summary>
    Task<string> BackUpAsync();

    /// <summary>Puts a certificate in the configuration, without reloading the service.</summary>
    Task InstallAsync(Generation generation);

    /// <summary>Checks the configuration, then makes the service read it.</summary>
    Task ReloadAsync();

    /// <summary>Connects to the service to check what it presents.</summary>
    /// <param name="expected">Certificate expected, or <see langword="null"/> if the service had none.</param>
    /// <param name="depth">How far to check.</param>
    Task VerifyAsync(Generation? expected, VerificationDepth depth);

    /// <summary>Puts back what a backup describes, without reloading the service.</summary>
    Task RestoreAsync(string backup);
}
