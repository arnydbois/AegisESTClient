//===============================================================================================================
// Name        : IisAdapter.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Installs certificates in the HTTPS bindings of IIS.
// Description : - The administrator creates the site and its bindings. Only their certificate is replaced.
//               - New connections use the new certificate at once. Some applications also need a restart of their services.
//===============================================================================================================

using System.Globalization;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>What the administrator chose for a site.</summary>
/// <param name="Bindings">HTTPS bindings that receive the certificate.</param>
/// <param name="RestartServices">Services restarted after each installation, in the order of their start.</param>
/// <param name="CheckPath">Page that must answer, or an empty text to only check the certificate.</param>
public sealed record IisSettings(
    IReadOnlyList<HttpBinding> Bindings, IReadOnlyList<string> RestartServices, string CheckPath);

/// <summary>Site of IIS, or any program that uses the HTTP service of Windows.</summary>
/// <param name="settings">Choices of the administrator.</param>
/// <param name="openIdentity">Returns the certificate with its key.</param>
[SupportedOSPlatform("windows")]
public sealed class IisAdapter(IisSettings settings, Func<Generation, X509Certificate2> openIdentity) : IServiceAdapter
{
    private static readonly TimeSpan LimitAfterInstallation = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan LimitForCheck = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan Delay = TimeSpan.FromSeconds(1);

    /// <inheritdoc/>
    public async Task InspectAsync()
    {
        foreach (var binding in settings.Bindings)
        {
            Read(binding);
        }

        foreach (var service in settings.RestartServices)
        {
            if (!WindowsServices.IsRunning(service))
            {
                throw new ServiceAdapterException($"The service {service} is not running.");
            }

            // Windows would stop them too, and nobody would start them again.
            var forgotten = WindowsServices.GetRunningDependents(service)
                .Except(settings.RestartServices, StringComparer.OrdinalIgnoreCase).ToList();
            if (forgotten.Count > 0)
            {
                throw new ServiceAdapterException(
                    $"The service {service} is used by {string.Join(", ", forgotten)}. Add them after it in restart_services.");
            }
        }

        // A site that already fails would make any installation look wrong.
        foreach (var binding in settings.Bindings)
        {
            await Retry.UntilSuccessAsync(
                () => TlsProbe.CheckAsync(binding.LocalEndPoint, null, null, Exchange(binding), binding.Host),
                LimitForCheck, Delay).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public Task<string> BackUpAsync() => Task.FromResult(string.Join('\n', settings.Bindings.Select(binding =>
    {
        var certificate = Read(binding);
        return $"{binding} {certificate.Thumbprint} {certificate.Store}";
    })));

    /// <inheritdoc/>
    public Task InstallAsync(Generation generation)
    {
        ArgumentNullException.ThrowIfNull(generation);
        using var certificate = X509CertificateLoader.LoadCertificate(generation.Certificate);
        foreach (var binding in settings.Bindings)
        {
            HttpBindings.Replace(binding, new(certificate.GetCertHashString(HashAlgorithmName.SHA1), "MY"));
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public async Task ReloadAsync()
    {
        foreach (var service in settings.RestartServices.Reverse())
        {
            await WindowsServices.StopAsync(service).ConfigureAwait(false);
        }

        foreach (var service in settings.RestartServices)
        {
            await WindowsServices.StartAsync(service).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public async Task VerifyAsync(Generation? expected, VerificationDepth depth)
    {
        using var identity = expected is null ? null : openIdentity(expected);
        var isInstallation = depth == VerificationDepth.Function;
        foreach (var binding in settings.Bindings)
        {
            await Retry.UntilSuccessAsync(
                () => TlsProbe.CheckAsync(
                    binding.LocalEndPoint, expected, identity, isInstallation ? Exchange(binding) : null, binding.Host),
                isInstallation ? LimitAfterInstallation : LimitForCheck, Delay).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public Task RestoreAsync(string backup)
    {
        ArgumentNullException.ThrowIfNull(backup);
        foreach (var line in backup.Split('\n'))
        {
            var parts = line.Split(' ', 3);
            HttpBindings.Replace(HttpBinding.Parse(parts[0])!, new(parts[1], parts[2]));
        }

        return Task.CompletedTask;
    }

    private static BoundCertificate Read(HttpBinding binding) => HttpBindings.Find(binding)
        ?? throw new ServiceAdapterException(
            $"The HTTPS binding {binding} does not exist. Create it in IIS, with any certificate.");

    /// <summary>Asks for a page. An error of the client, such as 401 or 404, still shows that the site works.</summary>
    private Func<SslStream, CancellationToken, Task>? Exchange(HttpBinding binding) =>
        settings.CheckPath.Length == 0 ? null : async (stream, cancellationToken) =>
        {
            var request = $"GET {settings.CheckPath} HTTP/1.1\r\nHost: {binding.Host ?? "localhost"}\r\n"
                + "User-Agent: AegisESTClient\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(request), cancellationToken).ConfigureAwait(false);
            using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
            var answer = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false) ?? "";
            if (answer.Split(' ') is not [_, var text, ..]
                || !int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var status) || status >= 500)
            {
                throw new ServiceAdapterException($"The site {binding}{settings.CheckPath} does not work: {answer}");
            }
        };
}
