# Architecture

## Modules

| Module | Content | May depend on |
|---|---|---|
| `Core` | Operations, dates, delays, lock, interfaces | .NET only |
| `Est` | EST requests, mutual TLS, reading of the answers | `Core` |
| `Certificates` | Requests, comparison of names, checks and chain | `Core` |
| `Platform.Linux` | PEM files, rights, atomic writes | `Core` |
| `Platform.Windows` | CNG keys, machine store, rights | `Core` |
| `Contract` | Status file | Nothing |
| `Cli` | Commands, configuration, assembly | All |

The core knows neither the system nor the protocol. A test checks these dependencies.

## Vocabulary

RFC 7030 (section 4.2.2) calls *renew* a new certificate for the same key, and *rekey* a new certificate for a new key. The client only does the second, through `/simplereenroll`. The current certificate authenticates the TLS connection. The new key only signs the request.

## Operations

Each step is stored on the disk **before** the action that it announces.

| State | Meaning | After an interruption |
|---|---|---|
| `Idle` | Nothing in progress | Compare the dates |
| `KeyGenerated` | Key and request stored, nothing sent | Send the request |
| `RequestSubmitted` | Sent or about to be, result unknown | Send the same request again |
| `Pending` | 202 received | Send the same request again after `Retry-After` |
| `CertificateReceived` | Answer stored | Check it, without the gateway |
| `CertificateValidated` | Checks done | Put it in use |
| `Completed` | The new certificate is in use | Remove the old one after the delay |
| `Failed` | Stopped, with a cause | A person must act |
| `BlockedByGateway` | Refused with 403 | Nothing is sent until `unblock` |

`InstallationPending`, `ServiceReloadPending`, `VerificationPending` and `RollbackPending` are reserved for the installation in the services, which does not exist yet.

### Lost answers

As long as a request may have been received, the client sends exactly the same one. AegisEST then gives the same certificate again during 10 minutes. This is a rule of this gateway, not of the RFC. Later, it refuses the key. If, and only if, the result was unknown, the client then starts **one** operation with a new key. A second refusal blocks the service.

### Answers of the gateway

| Answer | Reaction |
|---|---|
| No connection, 503, 504 | Same request again, after 1, 2, 4, 8 and 15 minutes, then at the next pass |
| 502 | The authority refused or failed. Same request again at the next pass |
| 429 | Wait for `Retry-After` |
| 400, 404, 415 or any other | `Failed`: the configuration must be corrected |
| 401 during an enrollment | `Failed`: wrong, used or expired code |
| 403 | `BlockedByGateway` |
| 500 | `Failed`: AegisEST may hold back a certificate that was issued, and each attempt would use its quota |
| Gateway certificate not trusted | Nothing is sent, and no option bypasses it |

A failure while reading the authorities (`/cacerts`), before anything is requested, is only temporary.

## Checks of a certificate

Before it is used, a certificate must have the public key of the request, match the stored private key with a real signature, and have the same subject and alternative names. It must be signed with SHA-384, allow server and client authentication, be valid now, and lead to a root that is already trusted. The intermediates come from `/cacerts`. A new root found there is reported in the journal, never trusted.

## Keys

| | Linux | Windows |
|---|---|---|
| Key | PEM file, mode `0600`, in a folder `0700` of root | CNG key of the machine, software provider, not exportable |
| Certificate | Next to the key, followed by the intermediates | `LocalMachine\My` |

A service has three keys at most: current, candidate and previous. Any other key that the client created for it is removed at the next pass. Files are written next to their destination with their rights, synchronized, then renamed.

## Secrets

The enrollment code is never stored, logged or accepted as an argument. The journal, the states and the status file contain no key, code or authentication header. The request itself is only in the state file, which only the administrators can read. A test searches all of them for secrets.
