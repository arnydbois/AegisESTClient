# Usage

## Installation on Debian and Ubuntu

There is no published package yet. Build it with the .NET 10 SDK, then install it:

```
packaging/debian/build.sh package
apt install ./package/aegisest-client_*.deb
```

The package contains the .NET runtime (28 MB, 80 MB once installed) and starts a pass every hour. Nothing happens while `/etc/aegisest-client/config.json` does not exist. It is tested on Debian 13 and Ubuntu 24.04.

Removing the package never deletes the keys, because the services still use them.

## Installation on Windows Server

There is no published installer yet. Build it on Windows with the .NET 10 SDK, then run it as an administrator:

```
dotnet build packaging/windows -c Release
```

The MSI is in `packaging/windows/bin`, in English and in French. It is not signed. For an installation without a window, use `msiexec /i AegisESTClient.msi /quiet`, with `INSTALLFOLDER=D:\AegisESTClient` for another folder. It closes this folder to the other users.

It creates the task `AegisESTClient`, which runs as SYSTEM every hour and does nothing while `%ProgramData%\AegisESTClient\config.json` does not exist. The messages of the task are in the application event log. It is tested on Windows Server 2025.

An uninstallation keeps the keys and the certificates, because the services still use them.

## Other systems

Build the program with one of these commands, and start `run` every hour:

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

| `iis` | Installs the certificate in IIS, see below |
| `rsyslog` | Installs the certificate in rsyslog, see below. Without it, the client only keeps the files up to date |

The client refuses a configuration, or an authorities file, that an ordinary account could change.

## Commands

Run them as root or as an administrator.

| Command | Effect |
|---|---|
| `enroll <service>` | Asks for the first certificate. The code is typed, or read from the standard input. It is never stored, so it must be given again after an interruption |
| `run` | Finishes what was interrupted, then renews what is due. To be started every hour |
| `renew <service> --force` | Renews without waiting for the date. If a certificate waits for its installation, installs it instead. Blocks, delays and quotas still apply |
| `rollback <service>` | Puts the previous certificate back in the service, as long as it is kept. The gateway is not needed. The passes keep this choice, until `renew --force` brings the new one back |
| `unblock <service> --reason <text>` | Allows a new attempt after a refusal. It changes nothing on the gateway |
| `schedule` | Windows only: creates the hourly task. The installer does it |
| `check` | Checks the configuration, the rights, the keys, the gateway and the clock, without asking for a certificate. Also looks at the service |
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

## rsyslog

The administrator writes the TLS listener, without any certificate. For example, in `/etc/rsyslog.d/50-listener.conf`:

```
module(load="imtcp" streamDriver.name="ossl" streamDriver.mode="1" streamDriver.authMode="anon")
input(type="imtcp" port="6514")
```

Then add this to the service in `config.json`, and run `enroll`:

```
"rsyslog": { "port": 6514, "address": "127.0.0.1", "check_message": true }
```

These are the default values, so `"rsyslog": {}` is enough here.

- No other file may set `defaultNetstreamDriverKeyFile` or `defaultNetstreamDriverCertFile`: rsyslog accepts them only once.
- After each installation, the client sends a message and looks for it in `/var/log/aegisest-client-check.log`. Set `check_message` to `false` if the listener has its own rule set, or only accepts some names.
- Each installation restarts rsyslog. Senders over TCP connect again, and a few messages may be lost if they do not keep them.
- Use the `ossl` driver (package `rsyslog-openssl`) where rsyslog leaves the root account, as on Ubuntu. There, the `gtls` driver reads the key at each connection, without the right to do it.
- On Ubuntu, AppArmor limits what rsyslog reads, and the package allows `/var/lib/aegisest-client`. Debian 13 has no such profile. With another `data_directory`, add a rule in `/etc/apparmor.d/rsyslog.d/`.
- If a certificate was enrolled before `rsyslog` was added, run `renew --force` once to install it.

## IIS

Create the site in IIS first, with its HTTPS bindings and any certificate. Then add this to the service in `config.json`, and run `enroll`:

```
"iis": {
  "bindings": ["0.0.0.0:443", "www.example.com:443"],
  "restart_services": ["W3SVC"],
  "check_path": "/"
}
```

| Field | Meaning |
|---|---|
| `bindings` | Bindings that receive the certificate, as shown by `netsh http show sslcert`. A binding for all the addresses is `0.0.0.0:443`, and one with a required name (SNI) is `www.example.com:443`. The centralized certificate store is not supported |
| `restart_services` | Services to restart after each installation, by their short name and in the order of their start. Empty by default: IIS alone needs no restart. Some applications do |
| `check_path` | Page requested on each binding. Any answer below 500 is accepted. An empty text only checks the certificate |

- The site must work before the enrollment: the client checks it first, to recognize a failure caused by the new certificate.
- If the certificate was enrolled before `iis` was added, run `renew --force` once to install it.
- After an installation, the client waits up to two minutes for the site to answer. Then it puts the previous certificate back.

## After an installation that failed

`status` shows the cause. rsyslog works with its previous certificate (`degraded`), or needs help at once (`down`). Correct the cause, then run `renew <service> --force`: it installs the certificate already received.

## After a refusal

1. `status` shows `BlockedByGateway`. The certificate in place stays in place.
2. The administrator of the gateway looks for the cause in its audit log: the client only receives a general answer.
3. Once it is corrected, run `unblock`. A device whose ban was lifted also needs `enroll` with a new code.
