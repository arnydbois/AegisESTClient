//===============================================================================================================
// Name        : ServiceEngine.Installation.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Installs a certificate in the service, and goes back if it does not work.
// Description : - Success is what the service really presents, not what was written in its files.
//               - Each step is stored before it is done, and can be repeated.
//               - None of these steps needs the gateway.
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;

namespace AegisESTClient.Core;

/// <content>Installation and rollback.</content>
public sealed partial class ServiceEngine
{
    /// <summary>Each attempt may interrupt the service, so a person looks at it after the third one.</summary>
    private const int MaximumInstallations = 3;

    private static readonly TimeSpan InstallationRetry = TimeSpan.FromDays(1);

    /// <summary>Tells whether the client installs the certificate itself.</summary>
    public bool HasAdapter => adapter is not null;

    /// <summary>Looks for a problem of the service, without changing anything.</summary>
    public async Task<string?> FindServiceProblemAsync()
    {
        var state = Load();
        return await TryAsync(adapter!.InspectAsync).ConfigureAwait(false)
            ?? (state.Active is null
                ? null
                : await TryAsync(() => adapter.VerifyAsync(state.Active, VerificationDepth.Certificate)).ConfigureAwait(false));
    }

    /// <summary>Puts the previous certificate back, as long as it is kept. The gateway is not needed.</summary>
    public async Task<StepResult> RollBackAsync()
    {
        var state = CleanUp(Load());
        if (state.Operation is { InProgress: true })
        {
            return new(StepOutcome.Denied, "An operation is in progress. Run the client again to finish it.");
        }

        if (state is not { Active: { } active, Previous: not null })
        {
            return new(StepOutcome.Denied, "No previous certificate is kept.");
        }

        // The current certificate becomes the candidate, so that "renew --force" can bring it back later.
        return await RollBackAsync(Save(state with
        {
            Operation = new()
            {
                Id = active.Id,
                Type = state.Operation?.Id == active.Id ? state.Operation.Type : OperationType.Rekey,
                State = OperationState.RollbackPending,
                Request = [],
                PublicKeyHash = "",
                Gateway = context.Gateway.Address,
                CreatedAt = Now,
                Candidate = active,
                RequestedByAdministrator = true,
            },
        })).ConfigureAwait(false);
    }

    /// <summary>Tells whether a certificate was received, is still valid, and waits for its installation.</summary>
    private bool HasWaitingCandidate(ServiceState state) =>
        state.Operation is { State: OperationState.Failed, Candidate: { } candidate } && Now < candidate.NotAfter;

    /// <summary>Runs an action on the service, and returns the error if it fails.</summary>
    private static async Task<string?> TryAsync(Func<Task> action)
    {
        try
        {
            await action().ConfigureAwait(false);
            return null;
        }
        catch (Exception e) when (e is ServiceAdapterException or IOException or UnauthorizedAccessException)
        {
            return e.Message;
        }
    }

    /// <summary>Checks the service before a certificate is requested for it.</summary>
    private async Task<StepResult?> InspectAsync(ServiceState state) =>
        adapter is not null && await TryAsync(adapter.InspectAsync).ConfigureAwait(false) is { } error
            ? Record(
                state, new(EstOutcome.Success) { Message = error }, ErrorCodes.ServiceUnusable,
                RequiredAction.CheckConfiguration, StepOutcome.Failed)
            : null;

    /// <summary>Looks at what the service presents, at each pass. The client never repairs it: a person may have stopped it.</summary>
    private async Task<ServiceState> CheckServiceAsync(ServiceState state)
    {
        if (adapter is null || state.Active is null)
        {
            return state;
        }

        var error = await TryAsync(() => adapter.VerifyAsync(state.Active, VerificationDepth.Certificate))
            .ConfigureAwait(false);
        if (error is not null)
        {
            context.Log.Failure($"{service.Id}: {ErrorCodes.ServiceCheckFailed}: {error}");
        }

        // The reason why a certificate waits matters more than the result of this check.
        if (HasWaitingCandidate(state))
        {
            var health = error is null ? ServiceHealth.Degraded : ServiceHealth.Down;
            return state.Health == health ? state : Save(state with { Health = health });
        }

        if (error is not null)
        {
            return Save(state with
            {
                Health = ServiceHealth.Down,
                LastError = new(ErrorCodes.ServiceCheckFailed, error, Now, Action: RequiredAction.CheckService),
            });
        }

        return state.Health == ServiceHealth.Ok
            ? state
            : Save(state with
            {
                Health = ServiceHealth.Ok,
                LastError = state.LastError?.Code == ErrorCodes.ServiceCheckFailed ? null : state.LastError,
            });
    }

    /// <summary>Installs again a certificate whose installation failed.</summary>
    private Task<StepResult> InstallAgainAsync(ServiceState state, bool resetAttempts) => FinishAsync(Save(state with
    {
        Operation = state.Operation! with
        {
            State = OperationState.CertificateValidated,
            NotBefore = null,
            RequestedByAdministrator = false,
            FailedInstallations = resetAttempts ? 0 : state.Operation.FailedInstallations,
        },
    }));

    /// <summary>Goes from the received certificate to its use, starting from the step reached.</summary>
    private async Task<StepResult> FinishAsync(ServiceState state)
    {
        if (state.Operation!.State == OperationState.RollbackPending)
        {
            return await RollBackAsync(state).ConfigureAwait(false);
        }

        if (state.Operation.State == OperationState.CertificateReceived)
        {
            var (validated, refused) = Validate(state);
            if (refused is not null)
            {
                return refused;
            }

            state = validated;
        }

        if (state.Operation!.State == OperationState.CertificateValidated)
        {
            context.Keys.Install(service.Id, state.Operation.Candidate!);
            if (adapter is null)
            {
                return Complete(state, ServiceHealth.Unknown);
            }

            string? backup = null;
            if (await TryAsync(async () => backup = await adapter.BackUpAsync().ConfigureAwait(false)).ConfigureAwait(false)
                is { } error)
            {
                // Nothing was changed, so there is nothing to put back.
                return PostponeInstallation(state, error, state.Health);
            }

            state = MoveTo(state with { Operation = state.Operation with { Backup = backup } }, OperationState.InstallationPending);
        }

        return await InstallAsync(state).ConfigureAwait(false);
    }

    /// <summary>Checks the received certificate. The gateway is not needed.</summary>
    private (ServiceState State, StepResult? Refused) Validate(ServiceState state)
    {
        var operation = state.Operation!;
        CertificateVerdict verdict;
        try
        {
            using var key = context.Keys.Open(service.Id, operation.Id);
            verdict = context.Certificates.Check(operation.Certificate!, operation.Request, key, operation.Authorities);
        }
        catch (KeyUnavailableException e)
        {
            return (state, ReportKey(state, e));
        }

        if (verdict.Problem is { } problem)
        {
            return (state, Fail(
                state, new(EstOutcome.Success) { Message = $"The certificate received is not accepted: {problem}." },
                ErrorCodes.CertificateRejected, RequiredAction.ContactGatewayAdministrator));
        }

        using var certificate = X509CertificateLoader.LoadCertificate(operation.Certificate!);
        var candidate = new Generation(
            operation.Id, operation.Certificate!, verdict.Intermediates, certificate.NotBefore.ToUniversalTime(),
            certificate.NotAfter.ToUniversalTime());
        return (MoveTo(
            state with { Operation = operation with { Candidate = candidate, Certificate = null, Authorities = [] } },
            OperationState.CertificateValidated), null);
    }

    private ServiceState MoveTo(ServiceState state, OperationState step) =>
        Save(state with { Operation = state.Operation! with { State = step } });

    /// <summary>Installs, reloads and verifies. Any failure starts the rollback.</summary>
    private async Task<StepResult> InstallAsync(ServiceState state)
    {
        var candidate = state.Operation!.Candidate!;
        string? error = null;
        if (state.Operation.State == OperationState.InstallationPending)
        {
            error = await TryAsync(() => adapter!.InstallAsync(candidate)).ConfigureAwait(false);
            state = error is null ? MoveTo(state, OperationState.ServiceReloadPending) : state;
        }

        if (error is null && state.Operation!.State == OperationState.ServiceReloadPending)
        {
            error = await TryAsync(adapter!.ReloadAsync).ConfigureAwait(false);
            state = error is null ? MoveTo(state, OperationState.VerificationPending) : state;
        }

        error ??= await TryAsync(() => adapter!.VerifyAsync(candidate, VerificationDepth.Function)).ConfigureAwait(false);
        if (error is null)
        {
            return Complete(state, ServiceHealth.Ok);
        }

        context.Log.Failure($"{service.Id}: the installation failed, going back: {error}");
        return await RollBackAsync(MoveTo(
            state with { LastError = new(ErrorCodes.InstallationFailed, error, Now) }, OperationState.RollbackPending))
            .ConfigureAwait(false);
    }

    /// <summary>The new certificate, the previous one and the end of the operation change together.</summary>
    private StepResult Complete(ServiceState state, ServiceHealth health)
    {
        var generation = state.Operation!.Candidate!;
        var previous = state.Active;
        var limit = Now + service.KeepPrevious;
        state = Save(state with
        {
            Active = generation,
            Previous = previous,
            PreviousUntil = previous is null ? null : previous.NotAfter < limit ? previous.NotAfter : limit,
            Operation = state.Operation with { State = OperationState.Completed, Candidate = null, Backup = null },
            LastSuccess = Now,
            LastError = null,
            Health = health,
        });
        context.Log.Information(
            $"{service.Id}: operation {state.Operation!.Id} completed. The certificate is valid until {generation.NotAfter:u}.");
        CleanUp(state);
        return new(StepOutcome.Completed, $"The certificate is valid until {generation.NotAfter:u}.");
    }

    /// <summary>Puts back what the service used before.</summary>
    private async Task<StepResult> RollBackAsync(ServiceState state)
    {
        if (state.Operation!.RequestedByAdministrator)
        {
            return await RollBackByRequestAsync(state).ConfigureAwait(false);
        }

        var cause = state.LastError?.Message ?? "The installation was interrupted.";
        return await TryAsync(async () =>
        {
            await adapter!.RestoreAsync(state.Operation.Backup!).ConfigureAwait(false);
            await adapter.ReloadAsync().ConfigureAwait(false);
            await adapter.VerifyAsync(state.Active, VerificationDepth.Function).ConfigureAwait(false);
        }).ConfigureAwait(false) is { } error
            ? StopInstallation(state, $"{cause} The previous certificate could not be put back: {error}")
            : PostponeInstallation(state, cause, state.Active is null ? ServiceHealth.Unknown : ServiceHealth.Degraded);
    }

    /// <summary>Follows the request of an administrator. If it fails, the current certificate comes back.</summary>
    private async Task<StepResult> RollBackByRequestAsync(ServiceState state)
    {
        var (current, previous) = (state.Operation!.Candidate!, state.Previous!);
        if (await UseAsync(previous).ConfigureAwait(false) is not { } error)
        {
            state = state with
            {
                Active = previous,
                Previous = null,
                PreviousUntil = null,
                Health = adapter is null ? ServiceHealth.Unknown : ServiceHealth.Degraded,
                Operation = state.Operation with { State = OperationState.Failed },
            };
            const string Message = "The previous certificate is in use again. Run \"renew --force\" to go back to the new one.";
            Record(
                state, new(EstOutcome.Success) { Message = Message }, ErrorCodes.RolledBack, RequiredAction.CheckService,
                StepOutcome.Completed);
            return new(StepOutcome.Completed, Message);
        }

        if (await UseAsync(current).ConfigureAwait(false) is { } second)
        {
            return StopInstallation(state, $"{error} The current certificate could not be put back: {second}");
        }

        context.Log.Failure($"{service.Id}: {ErrorCodes.RollbackFailed}: {error}");
        Save(state with
        {
            Health = ServiceHealth.Ok,
            Operation = state.Operation with { State = OperationState.Completed, Candidate = null },
        });
        return new(StepOutcome.Failed, $"The service keeps its current certificate. {error}");
    }

    /// <summary>Gives a certificate to the service, and returns the error if it does not use it.</summary>
    private async Task<string?> UseAsync(Generation generation) => adapter is null ? null : await TryAsync(async () =>
    {
        await adapter.InstallAsync(generation).ConfigureAwait(false);
        await adapter.ReloadAsync().ConfigureAwait(false);
        await adapter.VerifyAsync(generation, VerificationDepth.Function).ConfigureAwait(false);
    }).ConfigureAwait(false);

    /// <summary>Keeps the certificate for another attempt, or for a person after the last one.</summary>
    private StepResult PostponeInstallation(ServiceState state, string error, ServiceHealth health)
    {
        var failures = state.Operation!.FailedInstallations + 1;
        var isLast = failures >= MaximumInstallations;
        return Record(
            state with
            {
                Health = health,
                Operation = state.Operation with
                {
                    State = OperationState.Failed,
                    FailedInstallations = failures,
                    NotBefore = isLast ? null : Now + InstallationRetry,
                },
            },
            new(EstOutcome.Success) { Message = error }, ErrorCodes.InstallationFailed,
            isLast ? RequiredAction.CheckService : RequiredAction.None, StepOutcome.Failed);
    }

    /// <summary>Nothing works any more: both certificates are kept, and only a person touches the service.</summary>
    private StepResult StopInstallation(ServiceState state, string error) => Record(
        state with
        {
            Health = ServiceHealth.Down,
            Operation = state.Operation! with { State = OperationState.Failed, NotBefore = null },
        },
        new(EstOutcome.Success) { Message = error }, ErrorCodes.RollbackFailed, RequiredAction.CheckService,
        StepOutcome.Failed);
}
