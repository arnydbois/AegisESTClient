# Usage

There is no package yet. Build the program with one of these commands:

| Publication | Command | Size measured on 2027-01-01 |
|---|---|---|
| With the .NET runtime inside | `dotnet publish src/AegisESTClient.Cli -c Release -r linux-x64 --self-contained` | 80 MB (78 MB for `win-x64`) |
| .NET 10 already on the server | `dotnet publish src/AegisESTClient.Cli -c Release -r linux-x64 --no-self-contained` | Less than 1 MB |

The first one must be published again for each security update of .NET.

## Configuration

| | Linux | Windows |
|---|---|---|
| Configuration | `/etc/aegisest-client/config.json` | `%ProgramData%\AegisESTClient\config.json` |
| Keys and states | `/var/lib/aegisest-client` | `%ProgramData%\AegisESTClient`, and the CNG keys of the machine |

[`samples/config.json`](../samples/config.json) is an example.

| Field | Meaning |
|---|---|
| `gateway.url` | Address of the gateway, in HTTPS |
| `gateway.trusted_authorities` | PEM file with the root of the gateway and the root of the certificates, if they differ. Intermediates are allowed. The trust store of the system is not used |
| `data_directory` | Another folder for the keys and states. Optional |
| `services.<id>` | One section for each service. The identifier has 1 to 64 lower case letters, digits and hyphens |
| `label` | EST label of the profile on the gateway. Optional |
| `device` | Name of the device in the gateway. Each service needs its own |
| `subject`, `dns_names`, `ip_addresses` | Names of the first certificate. A renewal keeps those of the current one |
| `keep_previous_days` | Time during which the previous certificate and its key are kept, 14 days by default |

The client refuses a configuration, or an authorities file, that an ordinary account could change.

## Commands

Run them as root or as an administrator.

| Command | Effect |
|---|---|
| `enroll <service>` | Asks for the first certificate. The code is typed, or read from the standard input. It is never stored, so it must be given again after an interruption |
| `run` | Finishes what was interrupted, then renews what is due. To be started every hour |
| `renew <service> --force` | Renews without waiting for the date. Blocks, delays and quotas still apply |
| `unblock <service> --reason <text>` | Allows a new attempt after a refusal. It changes nothing on the gateway |
| `check` | Checks the configuration, the rights, the keys, the gateway and the clock, without asking for a certificate |
| `status` | Shows the state of each service |

`--config <file>`, before the command, designates another configuration.

| Exit code | Meaning |
|---|---|
| 0 | Done, or nothing to do |
| 1 | Failed: a person must act |
| 2 | Wrong command or configuration |
| 3 | Another client is working on this machine |
| 4 | The gateway refused a service |
| 5 | Not finished: the next pass continues |

## After a refusal

1. `status` shows `BlockedByGateway`. The certificate in place stays in place.
2. The administrator of the gateway looks for the cause in its audit log: the client only receives a general answer.
3. Once it is corrected, run `unblock`. A device whose ban was lifted also needs `enroll` with a new code.
