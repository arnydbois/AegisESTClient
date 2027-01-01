# Tests

| Folder | Content |
|---|---|
| `Unit` | Dates, names, checks, status file and configuration |
| `Protocol` | Enrollment and renewal over real HTTPS, with a simulated gateway |
| `Recovery` | Stop before and after each write, lost answers, delays, full disk |
| `Security` | Ban, wrong certificates, rights, secrets, dependencies |
| `Services` | Installation and rollback in a real rsyslog, without systemd, and in the HTTP service of Windows, without IIS. Each part is skipped on the other system |
| `Package` | Scripts: each package on a real system, with its service and the real gateway |
| `Integration` | The client as a program, with the real gateway of AegisEST and a simulated authority |
| `Lab` | Disposable authority, gateway, clock and machine shared by the tests |

The names of the tests begin with the numbers of the test plan: F for functions, R for recovery, S for security. Authorities and keys are created while the tests run.

## With the real gateway

The integration tests are skipped unless `AEGISEST_TEST_SERVER` gives the test server of [AegisEST](https://github.com/arnydbois/AegisEST):

```
dotnet build ../AegisEST/tests/TestServer
AEGISEST_TEST_SERVER=../AegisEST/tests/TestServer/bin/Debug/net10.0/AegisEST.TestServer.dll dotnet run --project tests/Integration
```

The package is tested in the same way. With an image, in a container:

```
packaging/debian/build.sh package
tests/Package/run.sh package/*.deb ../AegisEST/tests/TestServer/bin/Debug/net10.0/AegisEST.TestServer.dll debian:13
```

On a disposable Windows Server, `tests\Package\windows.ps1` installs IIS and the MSI, then follows a certificate.

The automated build runs all of them, with the commit named in `.github/workflows/build.yml`.
