//===============================================================================================================
// Name        : ServiceEngine.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Carries the certificate operations of a service.
// Description : - Stores each step before the action that it announces, so that a later pass can continue.
//               - Sends the same request again as long as its result is unknown, and never two different ones.
//               - Stops at the first confirmed refusal: only a person can lift the block.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisESTClient.Core;

/// <summary>How a command or a pass ended for a service.</summary>
public enum StepOutcome
{
    /// <summary>Nothing had to be done.</summary>
    NothingToDo,

    /// <summary>A new certificate is in use.</summary>
    Completed,

    /// <summary>The gateway gave a date, before which nothing is sent.</summary>
    Waiting,

    /// <summary>A temporary problem. The same step can be tried again.</summary>
    Retry,

    /// <summary>A person must act.</summary>
    Failed,

    /// <summary>The gateway refused the service.</summary>
    Blocked,

    /// <summary>The command is not allowed now. Nothing was done.</summary>
    Denied,
}

/// <summary>Result of a command or of a pass for a service.</summary>
/// <param name="Outcome">How it ended.</param>
/// <param name="Message">Explanation in English.</param>
/// <param name="RetryAt">Date of the next attempt, if the gateway gave one.</param>
public sealed record StepResult(StepOutcome Outcome, string Message, DateTimeOffset? RetryAt = null);

/// <summary>What an engine works with.</summary>
/// <param name="States">State on the disk.</param>
/// <param name="Keys">Keys and certificates.</param>
/// <param name="Gateway">EST gateway.</param>
/// <param name="Certificates">Requests and checks.</param>
/// <param name="Log">Journal.</param>
/// <param name="Clock">Clock.</param>
public sealed record EngineContext(
    IStateStore States, IKeyStore Keys, IEstGateway Gateway, ICertificateTools Certificates, IClientLog Log,
    TimeProvider Clock);

/// <summary>Operations of one service.</summary>
public sealed class ServiceEngine(ServiceDefinition service, EngineContext context)
{
    /// <summary>
    /// Time during which the gateway gives the same certificate again to the same key. This is a rule of AegisEST, not
    /// of RFC 7030.
    /// </summary>
    private static readonly TimeSpan RepeatWindow = TimeSpan.FromMinutes(10);

    /// <summary>Delay when the gateway accepts a request for later and gives no date, which RFC 7030 requires.</summary>
    private static readonly TimeSpan DefaultRetryAfter = TimeSpan.FromMinutes(15);

    /// <summary>Delay after a refusal by the authority: shorter than the hour between two passes.</summary>
    private static readonly TimeSpan AuthorityRetryAfter = TimeSpan.FromMinutes(50);

    /// <summary>Longest delay that a gateway can impose, so that a wrong value does not stop the renewals.</summary>
    private static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromDays(7);

    /// <summary>Service.</summary>
    public ServiceDefinition Service => service;

    private DateTimeOffset Now => context.Clock.GetUtcNow();

    /// <summary>Reads the stored state.</summary>
    public ServiceState Load() => context.States.Load(service.Id);

    /// <summary>Enrolls with a one-time code, or continues the enrollment that is waiting for it.</summary>
    /// <param name="code">Code. It is never stored: after an interruption, it must be given again.</param>
    /// <param name="cancellationToken">Stops the wait for an answer.</param>
    public async Task<StepResult> EnrollAsync(string code, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(code);
        var state = ExpireOperation(Load());
        if (state.IsBlocked)
        {
            return BlockedLocally();
        }

        if (state.Operation is { InProgress: true } current)
        {
            if (current.HasCertificate)
            {
                return Finish(state);
            }

            if (current.Type != OperationType.InitialEnrollment)
            {
                return new(StepOutcome.Denied, "A renewal is in progress. Run the client again to finish it.");
            }

            if (current.NotBefore > Now)
            {
                return Wait(current.NotBefore.Value);
            }
        }
        else
        {
            state = Begin(state, OperationType.InitialEnrollment, isReplacement: false);
        }

        return await SendAsync(state, code, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Renews without waiting for the date. Everything else applies: blocks, delays and quotas.</summary>
    public async Task<StepResult> RenewAsync(CancellationToken cancellationToken)
    {
        var state = ExpireOperation(Load());
        if (state.IsBlocked)
        {
            return BlockedLocally();
        }

        if (state.Operation is { InProgress: true })
        {
            return new(StepOutcome.Denied, "An operation is already in progress.");
        }

        if (state.Active is null)
        {
            return new(StepOutcome.Denied, "This service has no certificate. Enroll it first.");
        }

        return IsExpired(state)
            ? ReportExpired(state)
            : await StartRekeyAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Does what is due: finishes an interrupted operation, renews, and removes the old keys.</summary>
    public async Task<StepResult> AdvanceAsync(CancellationToken cancellationToken)
    {
        var state = CleanUp(ExpireOperation(Load()));
        var operation = state.Operation;
        if (state.IsBlocked)
        {
            return BlockedLocally();
        }

        if (operation is { InProgress: true })
        {
            if (operation.HasCertificate)
            {
                return Finish(state);
            }

            if (operation.Type == OperationType.InitialEnrollment)
            {
                return new(StepOutcome.NothingToDo, "The enrollment is not finished. Run \"enroll\" again with the code.");
            }

            return operation.NotBefore > Now
                ? Wait(operation.NotBefore.Value)
                : await SendAsync(state, null, cancellationToken).ConfigureAwait(false);
        }

        if (state.Active is not { } active)
        {
            return new(StepOutcome.NothingToDo, "This service has no certificate. Enroll it first.");
        }

        if (IsExpired(state))
        {
            return ReportExpired(state);
        }

        // After a failure that a person must look at, trying again alone would only consume the quota of the gateway.
        if (operation is { State: OperationState.Failed, Type: OperationType.Rekey })
        {
            return new(
                StepOutcome.Failed, $"The last renewal failed: {state.LastError?.Message} Run \"renew --force\" once corrected.");
        }

        return Now < RenewalSchedule.RenewalDate(active.NotBefore, active.NotAfter)
            ? new(StepOutcome.NothingToDo, "The certificate is not due for renewal.")
            : await StartRekeyAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Allows a new attempt after a block. The gateway still decides.</summary>
    public StepResult Unblock(string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        var state = Load();
        if (!state.IsBlocked)
        {
            return new(StepOutcome.Denied, "This service is not blocked.");
        }

        CleanUp(Save(state with { Operation = null, LastError = null }));
        context.Log.Warning($"{service.Id}: block lifted by an administrator. Reason: {SingleLine(reason)}");
        return new(StepOutcome.Completed, "The block is lifted. The gateway still decides.");
    }

    /// <summary>Keeps the message of a person on one line of the journal.</summary>
    private static string SingleLine(string text) =>
        string.Concat(text.Trim().Select(c => char.IsControl(c) ? ' ' : c));

    private static StepResult Wait(DateTimeOffset date) =>
        new(StepOutcome.Waiting, $"The gateway asked to wait until {date:u}.", date);

    private static StepResult BlockedLocally() => new(
        StepOutcome.Blocked,
        "The gateway refused this service. Once its administrator has decided, run \"unblock\" with a reason.");

    private bool IsExpired(ServiceState state) => state.Active is { } active && Now >= active.NotAfter;

    private ServiceState Save(ServiceState state)
    {
        context.States.Save(service.Id, state);
        return state;
    }

    /// <summary>
    /// Ends a renewal whose certificate expired: it can no longer authenticate this machine, so only a new code helps.
    /// </summary>
    private ServiceState ExpireOperation(ServiceState state) =>
        state.Operation is { InProgress: true, HasCertificate: false, Type: OperationType.Rekey } && IsExpired(state)
            ? Save(state with { Operation = state.Operation with { State = OperationState.Failed }, LastError = Expired() })
            : state;

    private ErrorRecord Expired() => new(
        ErrorCodes.CertificateExpired, "The certificate has expired. Enroll again with a new code.", Now,
        Action: RequiredAction.NewCode);

    private StepResult ReportExpired(ServiceState state)
    {
        if (state.LastError?.Code != ErrorCodes.CertificateExpired)
        {
            state = Save(state with { LastError = Expired() });
            context.Log.Failure($"{service.Id}: {state.LastError!.Message}");
        }

        return new(StepOutcome.Failed, state.LastError.Message);
    }

    /// <summary>Starts a renewal, unless the current key cannot be used: nothing would then be sent.</summary>
    private async Task<StepResult> StartRekeyAsync(ServiceState state, CancellationToken cancellationToken)
    {
        try
        {
            context.Keys.OpenIdentity(service.Id, state.Active!).Dispose();
        }
        catch (KeyUnavailableException e)
        {
            return ReportKey(state, e);
        }

        return await SendAsync(
            Begin(state, OperationType.Rekey, isReplacement: false), null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Creates a key and a request, and stores them before anything is sent.</summary>
    private ServiceState Begin(ServiceState state, OperationType type, bool isReplacement)
    {
        var id = Guid.NewGuid();
        using var key = context.Keys.Create(service.Id, id);
        var request = type == OperationType.Rekey
            ? context.Certificates.CreateRequest(state.Active!, key)
            : context.Certificates.CreateRequest(service, key);
        state = Save(state with
        {
            Operation = new()
            {
                Id = id,
                Type = type,
                State = OperationState.KeyGenerated,
                Request = request,
                PublicKeyHash = Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo())),
                Gateway = context.Gateway.Address,
                CreatedAt = Now,
                IsReplacement = isReplacement,
            },
        });
        context.Log.Information($"{service.Id}: operation {id} started ({type}).");
        return CleanUp(state);
    }

    /// <summary>Sends the stored request, and follows the answer.</summary>
    private async Task<StepResult> SendAsync(ServiceState state, string? code, CancellationToken cancellationToken)
    {
        while (true)
        {
            var operation = state.Operation!;
            X509Certificate2? identity = null;
            try
            {
                if (operation.Type == OperationType.Rekey)
                {
                    identity = context.Keys.OpenIdentity(service.Id, state.Active!);
                }

                // The authorities are read first: the checks will not need the gateway, and no code leaves this
                // machine if the gateway is not the right one.
                var authorities = await context.Gateway.GetAuthoritiesAsync(service.Label, cancellationToken)
                    .ConfigureAwait(false);
                if (authorities.Outcome != EstOutcome.Success)
                {
                    // Nothing was requested, so a lost answer has no consequence, and a refusal here is not about the
                    // device.
                    return authorities.HttpStatus == 403
                        ? Fail(state, authorities, ErrorCodes.RequestRejected, RequiredAction.CheckConfiguration)
                        : FollowError(state, authorities, operation.OutcomeUnknown, requested: false);
                }

                ReportUnknownRoots(authorities.Certificates);

                // From here on, a certificate may exist, even if this program stops before the next line.
                var knownBefore = operation.OutcomeUnknown;
                state = Save(state with
                {
                    Operation = operation with
                    {
                        State = OperationState.RequestSubmitted,
                        OutcomeUnknown = true,
                        Attempts = operation.Attempts + 1,
                        LastSentAt = Now,
                        NotBefore = null,
                        Authorities = authorities.Certificates,
                        Gateway = context.Gateway.Address,
                    },
                });
                var reply = await (identity is null
                    ? context.Gateway.EnrollAsync(
                        service.Label, operation.Request, service.Device, code!, cancellationToken)
                    : context.Gateway.ReenrollAsync(service.Label, operation.Request, identity, cancellationToken))
                    .ConfigureAwait(false);

                // The gateway gives a certificate for the same key during a limited time. Later, it refuses the key. If
                // an answer was lost, this refusal is expected, and a new key is tried once.
                if (reply.HttpStatus == 403 && knownBefore && !operation.IsReplacement)
                {
                    context.Log.Warning(
                        $"{service.Id}: the result of operation {operation.Id} was lost and its key is now refused. " +
                        "Trying once with a new key.");
                    state = Begin(state, operation.Type, isReplacement: true);
                    continue;
                }

                return reply.Outcome == EstOutcome.Success
                    ? Receive(state, reply)
                    : FollowError(state, reply, knownBefore, requested: true, operation.LastSentAt);
            }
            catch (KeyUnavailableException e)
            {
                return ReportKey(state, e);
            }
            finally
            {
                identity?.Dispose();
            }
        }
    }

    /// <summary>Stores the certificate, then checks it.</summary>
    private StepResult Receive(ServiceState state, EstReply reply)
    {
        var operation = state.Operation!;

        // An answer without the certificate of this request cannot be used, but one may have been issued.
        if (context.Certificates.FindIssued(reply.Certificates, operation.Request) is not { } certificate)
        {
            return Fail(
                state, reply with { Message = "The answer does not contain a certificate for the key of the request." },
                ErrorCodes.CertificateRejected, RequiredAction.ContactGatewayAdministrator);
        }

        return Finish(Save(state with
        {
            Gateway = GatewayStatus.Ok,
            Operation = operation with
            {
                State = OperationState.CertificateReceived,
                OutcomeUnknown = false,
                LastHttpStatus = reply.HttpStatus,
                Certificate = certificate,
                Authorities = [.. operation.Authorities, .. reply.Certificates.Where(c => c != certificate)],
            },
        }));
    }

    /// <summary>Checks the received certificate and puts it in use. The gateway is not needed.</summary>
    private StepResult Finish(ServiceState state)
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
            return ReportKey(state, e);
        }

        if (verdict.Problem is { } problem)
        {
            return Fail(
                state, new(EstOutcome.Success) { Message = $"The certificate received is not accepted: {problem}." },
                ErrorCodes.CertificateRejected, RequiredAction.ContactGatewayAdministrator);
        }

        if (operation.State == OperationState.CertificateReceived)
        {
            operation = operation with { State = OperationState.CertificateValidated };
            state = Save(state with { Operation = operation });
        }

        using var certificate = X509CertificateLoader.LoadCertificate(operation.Certificate!);
        var generation = new Generation(
            operation.Id, operation.Certificate!, verdict.Intermediates, certificate.NotBefore.ToUniversalTime(),
            certificate.NotAfter.ToUniversalTime());
        context.Keys.Install(service.Id, generation);

        // The new certificate, the previous one and the end of the operation change together.
        var previous = state.Active;
        var limit = Now + service.KeepPrevious;
        state = Save(state with
        {
            Active = generation,
            Previous = previous,
            PreviousUntil = previous is null ? null : previous.NotAfter < limit ? previous.NotAfter : limit,
            Operation = operation with { State = OperationState.Completed, Certificate = null, Authorities = [] },
            LastSuccess = Now,
            LastError = null,
        });
        context.Log.Information(
            $"{service.Id}: operation {operation.Id} completed. The certificate is valid until {generation.NotAfter:u}.");
        CleanUp(state);
        return new(StepOutcome.Completed, $"The certificate is valid until {generation.NotAfter:u}.");
    }

    /// <summary>Follows an answer other than a certificate.</summary>
    /// <param name="state">Current state.</param>
    /// <param name="reply">Answer.</param>
    /// <param name="unknownBefore">Tells whether the result of an earlier attempt was already unknown.</param>
    /// <param name="requested">Tells whether the answer is about the request itself.</param>
    /// <param name="sentBefore">Date of the earlier attempt.</param>
    private StepResult FollowError(
        ServiceState state, EstReply reply, bool unknownBefore, bool requested, DateTimeOffset? sentBefore = null)
    {
        switch (reply)
        {
            case { Outcome: EstOutcome.Unreachable }:
                return Postpone(state, reply, unknownBefore, GatewayStatus.Unreachable, ErrorCodes.GatewayUnreachable);
            case { Outcome: EstOutcome.Untrusted }:
                return Postpone(
                    state, reply, unknownBefore, GatewayStatus.Untrusted, ErrorCodes.GatewayUntrusted,
                    RequiredAction.CheckConfiguration);
            case { Outcome: EstOutcome.Lost }:
                return Postpone(
                    state, reply, unknownBefore || requested, GatewayStatus.Unreachable, ErrorCodes.ResponseLost);
            case { HttpStatus: 202 } when requested:
                return Defer(state, reply);
            case { HttpStatus: 429 }:
                return Postpone(
                    state, reply with { RetryAfter = reply.RetryAfter ?? DefaultRetryAfter }, unknownBefore,
                    GatewayStatus.Throttled, ErrorCodes.GatewayThrottled);

            // Nothing was requested yet, so no certificate can have been lost: trying again is harmless.
            case { HttpStatus: >= 500 } when !requested:
                return Postpone(
                    state, reply, unknownBefore, GatewayStatus.Unavailable, ErrorCodes.GatewayUnavailable);

            // With AegisEST, 502 means that the authority refused. Its administrator has to correct something, so each
            // pass asks only once, and the service is not blocked.
            case { HttpStatus: 502 }:
                return Postpone(
                    state, reply with { RetryAfter = reply.RetryAfter ?? AuthorityRetryAfter }, outcomeUnknown: true,
                    GatewayStatus.Unavailable, ErrorCodes.GatewayUnavailable);

            // The gateway, or a proxy in front of it, may have failed after the authority signed.
            case { HttpStatus: 503 or 504 }:
                return Postpone(
                    state, reply, outcomeUnknown: true, GatewayStatus.Unavailable, ErrorCodes.GatewayUnavailable);
            case { HttpStatus: 401 } when state.Operation!.Type == OperationType.InitialEnrollment:
                // A wrong code must not lose the key of a certificate that can still be fetched with the right one.
                return unknownBefore && Now < sentBefore + RepeatWindow
                    ? Record(
                        Save(state with { Operation = state.Operation with { LastSentAt = sentBefore } }), reply,
                        ErrorCodes.CodeRejected, RequiredAction.NewCode, StepOutcome.Failed)
                    : Fail(state, reply, ErrorCodes.CodeRejected, RequiredAction.NewCode);
            case { HttpStatus: 403 }:
                return Block(state, reply);
            case { HttpStatus: 500 }:
                return Fail(state, reply, ErrorCodes.GatewayFailure, RequiredAction.ContactGatewayAdministrator);
            default:
                return Fail(state, reply, ErrorCodes.RequestRejected, RequiredAction.CheckConfiguration);
        }
    }

    /// <summary>Keeps the request for a later attempt.</summary>
    private StepResult Postpone(
        ServiceState state, EstReply reply, bool outcomeUnknown, GatewayStatus gateway, string code,
        RequiredAction action = RequiredAction.None)
    {
        var date = RetryDate(reply.RetryAfter);
        state = state with
        {
            Gateway = gateway,
            Operation = state.Operation! with
            {
                OutcomeUnknown = outcomeUnknown,
                NotBefore = date,
                LastHttpStatus = reply.HttpStatus,
            },
        };
        return Record(state, reply, code, action, date is null ? StepOutcome.Retry : StepOutcome.Waiting, date);
    }

    /// <summary>The request is accepted and will be answered later (RFC 7030, section 4.2.3).</summary>
    private StepResult Defer(ServiceState state, EstReply reply)
    {
        var date = RetryDate(reply.RetryAfter ?? DefaultRetryAfter)!.Value;
        Save(state with
        {
            Gateway = GatewayStatus.Ok,
            LastError = null,
            Operation = state.Operation! with
            {
                State = OperationState.Pending,
                OutcomeUnknown = false,
                NotBefore = date,
                LastHttpStatus = 202,
            },
        });
        context.Log.Information($"{service.Id}: the gateway will answer later. Next attempt from {date:u}.");
        return Wait(date);
    }

    private StepResult Block(ServiceState state, EstReply reply)
    {
        state = state with
        {
            Gateway = GatewayStatus.Refused,
            Operation = state.Operation! with
            {
                State = OperationState.BlockedByGateway,
                OutcomeUnknown = false,
                LastHttpStatus = reply.HttpStatus,
            },
        };
        return Record(
            state, reply, ErrorCodes.GatewayRefused, RequiredAction.ContactGatewayAdministrator, StepOutcome.Blocked);
    }

    private StepResult Fail(ServiceState state, EstReply reply, string code, RequiredAction action)
    {
        state = state with
        {
            Gateway = GatewayStatus.Ok,
            Operation = state.Operation! with
            {
                State = OperationState.Failed,
                OutcomeUnknown = false,
                LastHttpStatus = reply.HttpStatus ?? state.Operation.LastHttpStatus,
            },
        };
        return Record(state, reply, code, action, StepOutcome.Failed);
    }

    /// <summary>The operation does not change: it continues once the key can be read again.</summary>
    private StepResult ReportKey(ServiceState state, KeyUnavailableException e) => Record(
        state, new(EstOutcome.Success) { Message = e.Message }, ErrorCodes.KeyUnavailable,
        RequiredAction.CheckConfiguration, StepOutcome.Failed);

    /// <summary>Stores the error with the state, then tells the journal.</summary>
    private StepResult Record(
        ServiceState state, EstReply reply, string code, RequiredAction action, StepOutcome outcome,
        DateTimeOffset? retryAt = null)
    {
        state = Save(state with { LastError = new(code, reply.Message, Now, reply.HttpStatus, action) });
        var text = $"{service.Id}: {code}: {reply.Message}";
        if (outcome is StepOutcome.Failed or StepOutcome.Blocked)
        {
            context.Log.Failure(text);
        }
        else
        {
            context.Log.Warning(text);
        }

        CleanUp(state);
        return new(outcome, reply.Message, retryAt);
    }

    private DateTimeOffset? RetryDate(TimeSpan? delay) =>
        delay is { } value ? Now + (value < MaximumRetryAfter ? value : MaximumRetryAfter) : null;

    private void ReportUnknownRoots(IReadOnlyList<byte[]> authorities)
    {
        foreach (var root in context.Certificates.FindUnknownRoots(authorities))
        {
            context.Log.Warning(
                $"{service.Id}: the gateway sends a root that is not trusted here: {root}. Check it, then add it by hand.");
        }
    }

    /// <summary>Removes the keys that are no longer used, including those of an operation that was given up.</summary>
    private ServiceState CleanUp(ServiceState state)
    {
        if (state.Previous is not null && Now >= state.PreviousUntil)
        {
            state = Save(state with { Previous = null, PreviousUntil = null });
        }

        var kept = new List<Guid>();
        if (state.Active is { } active)
        {
            kept.Add(active.Id);
        }

        if (state.Previous is { } previous)
        {
            kept.Add(previous.Id);
        }

        if (state.Operation is { InProgress: true } operation)
        {
            kept.Add(operation.Id);
        }

        var removed = context.Keys.RemoveExcept(service.Id, kept);
        if (removed > 0)
        {
            context.Log.Information($"{service.Id}: {removed} unused key(s) removed.");
        }

        return state;
    }
}
