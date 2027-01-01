//===============================================================================================================
// Name        : LabService.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Simulated service that uses a certificate.
// Description : Remembers what it presents like a real one: an installation has no effect before a reload.
//===============================================================================================================

using AegisESTClient.Core;

namespace AegisESTClient.Tests.Lab;

/// <summary>Service whose actions can fail.</summary>
public sealed class LabService : IServiceAdapter
{
    /// <summary>Certificate written in its configuration.</summary>
    public Guid? Configured { get; private set; }

    /// <summary>Certificate that it presents.</summary>
    public Guid? Presented { get; private set; }

    /// <summary>Actions done.</summary>
    public List<string> Actions { get; } = [];

    /// <summary>Tells whether an action on a certificate fails.</summary>
    public Func<string, Guid?, bool> Fails { get; set; } = (_, _) => false;

    public Task InspectAsync() => Do("inspect", null);

    public async Task<string> BackUpAsync()
    {
        await Do("back up", Configured);
        return Configured?.ToString() ?? "";
    }

    public async Task InstallAsync(Generation generation)
    {
        await Do("install", generation.Id);
        Configured = generation.Id;
    }

    public async Task ReloadAsync()
    {
        await Do("reload", Configured);
        Presented = Configured;
    }

    public async Task VerifyAsync(Generation? expected, VerificationDepth depth)
    {
        await Do("verify", expected?.Id);
        if (Presented != expected?.Id)
        {
            throw new ServiceAdapterException("Another certificate is presented.");
        }
    }

    public async Task RestoreAsync(string backup)
    {
        await Do("restore", null);
        Configured = backup.Length == 0 ? null : Guid.Parse(backup);
    }

    private Task Do(string action, Guid? generation)
    {
        Actions.Add(action);
        return Fails(action, generation)
            ? throw new ServiceAdapterException($"Simulated failure: {action}.")
            : Task.CompletedTask;
    }
}
