# Tests

| Folder | Content |
|---|---|
| `Unit` | Dates, names, checks, status file and configuration |
| `Protocol` | Enrollment and renewal over real HTTPS, with a simulated gateway |
| `Recovery` | Stop before and after each write, lost answers, delays, full disk |
| `Security` | Ban, wrong certificates, rights, secrets, dependencies |
| `Integration` | The client as a program, with the real gateway of AegisEST and a simulated authority |
| `Lab` | Disposable authority, gateway, clock and machine shared by the tests |

The names of the tests begin with the numbers of the test plan: F for functions, R for recovery, S for security. Authorities and keys are created while the tests run.

## With the real gateway

The integration tests are skipped unless `AEGISEST_TEST_SERVER` gives the test server of [AegisEST](https://github.com/arnydbois/AegisEST):

```
dotnet build ../AegisEST/tests/TestServer
AEGISEST_TEST_SERVER=../AegisEST/tests/TestServer/bin/Debug/net10.0/AegisEST.TestServer.dll dotnet run --project tests/Integration
```

The automated build runs them on Linux and Windows, with the commit named in `.github/workflows/build.yml`.
