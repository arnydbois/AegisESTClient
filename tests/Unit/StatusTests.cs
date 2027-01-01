//===============================================================================================================
// Name        : StatusTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the status file and of the configuration.
// Description : The schema in the folder "contract" and the program must say the same thing.
// Usage       : dotnet run --project tests/Unit -- -class AegisESTClient.Tests.Unit.StatusTests
//===============================================================================================================

using System.Text.Json.Nodes;
using AegisESTClient.Cli;
using AegisESTClient.Contract;
using AegisESTClient.Core;
using AegisESTClient.Tests.Lab;

namespace AegisESTClient.Tests.Unit;

public sealed class StatusTests
{
    private static readonly DateTimeOffset Now = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact, Trait("Requirement", "CTR-01")]
    public void Document_and_schema_have_the_same_fields()
    {
        var schema = JsonNode.Parse(File.ReadAllText(FindRepositoryFile("contract/status-1.0.schema.json")))!;
        var written = JsonNode.Parse(StatusWriter.Describe("syslog", new(), Now).Write())!.AsObject();
        var required = schema["required"]!.AsArray().Select(n => (string)n!).ToList();
        Assert.Equal(required.Order(), written.Select(p => p.Key).Order());
        Assert.Equal(
            required.Append("action_required").Order(), schema["properties"]!.AsObject().Select(p => p.Key).Order());
        Assert.Equal(
            Enum.GetNames<OperationState>().Order(),
            schema["properties"]!["operation_state"]!["enum"]!.AsArray().Select(n => (string)n!).Order());
    }

    [Fact, Trait("Requirement", "CTR-01")]
    public void F11_field_of_a_later_version_is_ignored()
    {
        var document = JsonNode.Parse(StatusWriter.Describe("syslog", new(), Now).Write())!;
        document["contract_version"] = "1.1";
        document["new_field"] = new JsonObject { ["any"] = 1 };
        var read = StatusDocument.Read(System.Text.Encoding.UTF8.GetBytes(document.ToJsonString()))!;
        Assert.Equal("syslog", read.ServiceId);
        Assert.Equal(Now, read.WrittenAt);
    }

    [Theory]
    [InlineData("""{ "services": {} }""", "gateway")]
    [InlineData("""{ "gateway": { "url": "http://est.example.com", "trusted_authorities": "a" }, "services": {} }""", "https")]
    [InlineData("""{ "gateway": { "url": "https://est.example.com", "trusted_authorities": "a", "insecure": true }, "services": {} }""", "insecure")]
    [InlineData("""{ "gateway": { "url": "https://est.example.com", "trusted_authorities": "missing" }, "services": {} }""", "missing")]
    public void Wrong_configuration_is_explained(string content, string expected)
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var storage = ClientPlatform.CreateStorage();
            var configuration = Path.Combine(folder.FullName, "configuration");
            storage.CreateDirectory(configuration, FolderAccess.Private);
            var path = Path.Combine(configuration, "config.json");
            storage.Write(path, System.Text.Encoding.UTF8.GetBytes(content));
            var error = Assert.Throws<ConfigurationException>(() => ClientConfiguration.Load(path, storage));
            Assert.Contains(expected, error.Message, StringComparison.Ordinal);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Fact, Trait("Requirement", "INS-04")]
    public void Optional_fields_have_their_default_values()
    {
        using var authority = new LabAuthority();
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var storage = ClientPlatform.CreateStorage();
            var configuration = Path.Combine(folder.FullName, "configuration");
            storage.CreateDirectory(configuration, FolderAccess.Private);
            storage.Write(
                Path.Combine(configuration, "a.pem"),
                System.Text.Encoding.ASCII.GetBytes(authority.Root.ExportCertificatePem()));
            var path = Path.Combine(configuration, "config.json");
            storage.Write(path, """
                {
                  "gateway": { "url": "https://est.example.com:8443", "trusted_authorities": "a.pem" },
                  "services": { "syslog": { "device": "syslog-01", "subject": "CN=syslog.example.com" } }
                }
                """u8);
            var loaded = ClientConfiguration.Load(path, storage);
            var service = Assert.Single(loaded.Services);
            Assert.Equal(TimeSpan.FromDays(14), service.KeepPrevious);
            Assert.Equal("", service.Label);
            Assert.Empty(service.DnsNames);
            Assert.Empty(loaded.Rsyslog);
            Assert.Equal(ClientConfiguration.DefaultDataDirectory, loaded.DataDirectory);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Theory, Trait("Requirement", "INS-04")]
    [InlineData("{}", null)]
    [InlineData("""{ "port": 0 }""", "port")]
    [InlineData("""{ "address": "0.0.0.0" }""", "address")]
    public void Rsyslog_section_is_checked(string section, string? problem)
    {
        using var authority = new LabAuthority();
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var storage = ClientPlatform.CreateStorage();
            var configuration = Path.Combine(folder.FullName, "configuration");
            storage.CreateDirectory(configuration, FolderAccess.Private);
            storage.Write(
                Path.Combine(configuration, "a.pem"),
                System.Text.Encoding.ASCII.GetBytes(authority.Root.ExportCertificatePem()));
            var path = Path.Combine(configuration, "config.json");
            ClientConfiguration Load(string services)
            {
                storage.Write(path, System.Text.Encoding.UTF8.GetBytes($$"""
                    {
                      "gateway": { "url": "https://est.example.com:8443", "trusted_authorities": "a.pem" },
                      "services": { {{services}} }
                    }
                    """));
                return ClientConfiguration.Load(path, storage);
            }

            string Service(string id) =>
                $$""" "{{id}}": { "device": "{{id}}", "subject": "CN=syslog.example.com", "rsyslog": {{section}} } """;
            if (OperatingSystem.IsLinux() && problem is null)
            {
                var (id, settings) = Assert.Single(Load(Service("syslog")).Rsyslog);
                Assert.Equal(("syslog", "127.0.0.1:6514", true), (id, settings.EndPoint.ToString(), settings.ChecksMessage));
                Assert.Contains(
                    "only one certificate",
                    Assert.Throws<ConfigurationException>(() => Load(Service("a") + "," + Service("b"))).Message,
                    StringComparison.Ordinal);
                return;
            }

            var error = Assert.Throws<ConfigurationException>(() => Load(Service("syslog")));
            Assert.Contains(OperatingSystem.IsLinux() ? problem! : "only supported on Linux", error.Message, StringComparison.Ordinal);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Theory, Trait("Requirement", "INS-04")]
    [InlineData("""{ "bindings": ["0.0.0.0:443", "www.example.com:443"] }""", null)]
    [InlineData("""{ "bindings": [] }""", "at least one")]
    [InlineData("""{ "bindings": ["*:443"] }""", "*:443")]
    [InlineData("""{ "bindings": ["0.0.0.0:443"], "check_path": "index.html" }""", "check_path")]
    [InlineData("""{ "bindings": ["0.0.0.0:443", "0.0.0.0:443"] }""", "used twice")]
    public void Iis_section_is_checked(string section, string? problem)
    {
        using var authority = new LabAuthority();
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var storage = ClientPlatform.CreateStorage();
            var configuration = Path.Combine(folder.FullName, "configuration");
            storage.CreateDirectory(configuration, FolderAccess.Private);
            storage.Write(
                Path.Combine(configuration, "a.pem"),
                System.Text.Encoding.ASCII.GetBytes(authority.Root.ExportCertificatePem()));
            var path = Path.Combine(configuration, "config.json");
            storage.Write(path, System.Text.Encoding.UTF8.GetBytes($$"""
                {
                  "gateway": { "url": "https://est.example.com:8443", "trusted_authorities": "a.pem" },
                  "services": { "web": { "device": "web-01", "subject": "CN=www.example.com", "iis": {{section}} } }
                }
                """));
            if (OperatingSystem.IsWindows() && problem is null)
            {
                var settings = ClientConfiguration.Load(path, storage).Iis["web"];
                Assert.Equal(["0.0.0.0:443", "www.example.com:443"], settings.Bindings.Select(b => b.ToString()));
                Assert.Equal("/", settings.CheckPath);
                Assert.Empty(settings.RestartServices);
                return;
            }

            var error = Assert.Throws<ConfigurationException>(() => ClientConfiguration.Load(path, storage));
            Assert.Contains(OperatingSystem.IsWindows() ? problem! : "only supported on Windows", error.Message, StringComparison.Ordinal);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    private static string FindRepositoryFile(string name)
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
        {
            if (File.Exists(Path.Combine(folder.FullName, "AegisESTClient.slnx")))
            {
                return Path.Combine(folder.FullName, name);
            }
        }

        throw new FileNotFoundException(name);
    }
}
