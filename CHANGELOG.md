# Changelog

## Unreleased

- EST enrollment with a one-time code, and renewal with a new P-384 key over mutual TLS.
- Operations that survive a stop, a power cut or a lost answer.
- Keys in CNG and the machine store on Windows, in protected files on Linux.
- Installation in rsyslog and in the HTTPS bindings of IIS, checked over TLS, with an automatic rollback. At most three attempts, one day apart.
- Debian package, with an hourly systemd timer.
- Windows installer (MSI), with an hourly task and messages in the event log.
- Commands `enroll`, `run`, `renew`, `rollback`, `unblock`, `check` and `status`.
- Status file for monitoring tools, contract 1.0.
