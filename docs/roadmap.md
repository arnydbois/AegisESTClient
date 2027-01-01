# Roadmap

| Phase | Content | Status |
|---|---|---|
| 1. EST base | Enrollment, rekey, keys, persistent operations, errors and recovery | Done |
| 2. Linux and rsyslog | Installation with rollback, `.deb` package, systemd timer, rsyslog adapter | Done |
| 3. TACACS+ | TLS 1.3 (RFC 9887), certificate and rollback | Blocked: the management interface considered cannot configure TLS |
| 4. Windows and IIS | MSI package, scheduled task, IIS adapter | In progress |
| 5. Monitoring | Trials of the status file with a monitoring tool | Planned |

An nginx adapter comes after the first version.

## Still to be proven

- Several weeks of real use of rsyslog and of IIS on trial servers.
- Applications behind IIS that open their own copy of the certificate, or that do not accept P-384.
- A complete cycle with a real AD CS authority. The tests use the real gateway, with a simulated authority.
- The behavior under an endpoint protection product.
- Signature of the program and of its packages.
