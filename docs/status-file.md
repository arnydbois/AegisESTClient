# Status file

One UTF-8 JSON file for each service, replaced as a whole:

- Linux: `/var/lib/aegisest-client/status/<service>.json`
- Windows: `%ProgramData%\AegisESTClient\status\<service>.json`

Only the client writes it. On Linux, the group of the folder can read it: give the folder to the group of the monitoring tool once (`chgrp monitoring`, then `chmod g+s`), and the client keeps these rights. On Windows, give the tool the right to read the folder.

The fields are described by [`contract/status-1.0.schema.json`](../contract/status-1.0.schema.json). Dates follow RFC 3339, in UTC. Every field is always present, even null, except `action_required` and `last_error.http_status`.

## Rules for a reader

- Ignore unknown fields, and treat an unknown value as `unknown`. New ones raise the minor number of `contract_version`.
- Raise a critical alert when `operation_state` is `BlockedByGateway`, whatever `alert_level` says.
- Raise an alert when `written_at` is more than two passes old: the client no longer runs.

| `alert_level` | Part of the lifetime that has passed |
|---|---|
| `none` | Less than 80 %. The renewal begins at two thirds |
| `warning` | 80 %, or a person must act |
| `critical` | 90 %, or the gateway refused the service, or the service is down |
| `major` | 95 % |
| `expired` | 100 %. Only an enrollment with a new code can replace the certificate |

| `service_status` | Meaning |
|---|---|
| `ok` | At the last pass, the service presented the certificate in use |
| `degraded` | It works with the previous certificate, because the new one could not be installed, or because an administrator put it back. At least a warning |
| `down` | It does not answer, or presents another certificate. Critical |
| `unknown` | The client does not install the certificate itself, or there is none yet |
