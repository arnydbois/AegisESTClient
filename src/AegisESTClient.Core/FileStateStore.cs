//===============================================================================================================
// Name        : FileStateStore.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Stores the state of the services on the disk.
// Description : One JSON file for each service. A file that cannot be read stops the service instead of being replaced:
//               it may be the only trace of a certificate.
//===============================================================================================================

using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisESTClient.Core;

/// <summary>State files, in the folder of each service.</summary>
/// <param name="storage">Files of the system.</param>
/// <param name="dataDirectory">Folder of the client.</param>
public sealed class FileStateStore(IProtectedStorage storage, string dataDirectory) : IStateStore
{
    private const int Format = 1;

    /// <summary>Returns the folder of a service, where its keys also are.</summary>
    public static string ServiceDirectory(string dataDirectory, string service) =>
        ServiceDefinition.IsValidId(service)
            ? Path.Combine(dataDirectory, "services", service)
            : throw new ArgumentException("The service identifier is not valid.", nameof(service));

    /// <inheritdoc/>
    public ServiceState Load(string service)
    {
        var path = StatePath(service);
        byte[] content;
        try
        {
            content = File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return new();
        }

        try
        {
            var state = JsonSerializer.Deserialize(content, StateJson.Default.ServiceState);
            return state is { Format: Format }
                ? state
                : throw new InvalidDataException($"The state file {path} has an unknown format.");
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"The state file {path} cannot be read.", e);
        }
    }

    /// <inheritdoc/>
    public void Save(string service, ServiceState state)
    {
        storage.CreateDirectory(dataDirectory, FolderAccess.Traverse);
        storage.CreateDirectory(Path.Combine(dataDirectory, "services"), FolderAccess.Private);
        storage.CreateDirectory(ServiceDirectory(dataDirectory, service), FolderAccess.Private);
        storage.Write(StatePath(service), JsonSerializer.SerializeToUtf8Bytes(state, StateJson.Default.ServiceState));
    }

    private string StatePath(string service) => Path.Combine(ServiceDirectory(dataDirectory, service), "state.json");
}

/// <summary>Description of the state for the JSON serializer, generated at build time.</summary>
[JsonSourceGenerationOptions(
    WriteIndented = true, UseStringEnumConverter = true, PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ServiceState))]
internal sealed partial class StateJson : JsonSerializerContext;
