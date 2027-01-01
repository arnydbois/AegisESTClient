//===============================================================================================================
// Name        : MachineLock.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Lets only one client work at a time.
// Description : The system releases the lock when the process ends, even after a crash.
//===============================================================================================================

namespace AegisESTClient.Core;

/// <summary>Lock of the whole machine, held by an open file.</summary>
public sealed class MachineLock : IDisposable
{
    private readonly FileStream _file;

    private MachineLock(FileStream file) => _file = file;

    /// <summary>Takes the lock, or returns <see langword="null"/> if another client holds it.</summary>
    /// <param name="storage">Files of the system.</param>
    /// <param name="dataDirectory">Folder of the client.</param>
    public static MachineLock? TryTake(IProtectedStorage storage, string dataDirectory)
    {
        ArgumentNullException.ThrowIfNull(storage);
        storage.CreateDirectory(dataDirectory, FolderAccess.Traverse);
        var path = Path.Combine(dataDirectory, "services");
        storage.CreateDirectory(path, FolderAccess.Private);
        path = Path.Combine(path, ".lock");
        try
        {
            return new(new(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None));
        }
        catch (IOException) when (File.Exists(path))
        {
            return null;
        }
    }

    /// <inheritdoc/>
    public void Dispose() => _file.Dispose();
}
