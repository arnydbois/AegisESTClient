# AegisESTClient

Certificate renewal for the services of Windows and Linux servers, over EST (RFC 7030).

> **Project status: early development.** The client enrolls and renews certificates in automated tests, against the test server of [AegisEST](https://github.com/arnydbois/AegisEST). It installs them in rsyslog and IIS, and can be built as a Debian package and a Windows installer. Nothing has been published yet, and it has not run on a real server. See the [roadmap](docs/roadmap.md).

## What it does

- Creates an ECDSA P-384 key on the server itself, and a new one for each renewal.
- Enrolls with a one-time code, then renews alone with its current certificate.
- Installs the certificate in rsyslog or IIS, checks what the service really presents, and goes back if it does not work.
- Continues safely after a crash, a power cut or a lost answer, without asking for a second certificate.
- Stops when the gateway refuses it, until a person decides.
- Writes a [status file](docs/status-file.md) that any monitoring tool can read.

It runs periodically, without a resident service, an open port or Internet access. It is made for the AegisEST gateway and only speaks the standard protocol.

## Documentation

| Document | Content |
|---|---|
| [Usage](docs/usage.md) | Installation, configuration, commands and exit codes |
| [Architecture](docs/architecture.md) | Modules, operations, recovery and security choices |
| [Status file](docs/status-file.md) | Contract for the monitoring tools |
| [Roadmap](docs/roadmap.md) | Phases, and what is still to be proven |

## Repository layout

| Folder | Content |
|---|---|
| `src/` | One folder for each module |
| [`tests/`](tests/README.md) | Unit, protocol, recovery, security, service, integration and package tests |
| `contract/` | JSON schema of the status file |
| `packaging/` | Debian package and Windows installer, with their hourly task |
| `samples/` | Fictitious configuration |
| `docs/` | Documentation |

## Contributing

Start with the [contribution guide](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). To report a vulnerability, follow the [security policy](SECURITY.md) and do not open a public issue.

## License

AegisESTClient is released under the [Apache License 2.0](LICENSE).
