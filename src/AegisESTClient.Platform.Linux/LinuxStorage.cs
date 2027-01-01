//===============================================================================================================
// Name        : LinuxStorage.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Files that only root can change.
// Description : The rights are set when the file is created, before its content. A file is replaced by renaming another one.
//===============================================================================================================

using System.Runtime.Versioning;
using AegisESTClient.Core;

[assembly: SupportedOSPlatform("linux")]

namespace AegisESTClient.Platform.Linux;

/// <summary>Protected files on Linux.</summary>
public sealed class LinuxStorage : IProtectedStorage
{
    private const UnixFileMode Owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode OwnerFolder = Owner | UnixFileMode.UserExecute;
    private const UnixFileMode WritableByOthers = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;

    /// <inheritdoc/>
    public void CreateDirectory(string path, FolderAccess access)
    {
        var mode = access switch
        {
            FolderAccess.Traverse => OwnerFolder | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute,
            FolderAccess.Group => OwnerFolder | UnixFileMode.GroupRead | UnixFileMode.GroupExecute,
            _ => OwnerFolder,
        };
        if (!Directory.Exists(path))
        {
            Directory.CreateDirectory(path, mode);
            NativeMethods.SynchronizeFolder(Path.GetDirectoryName(Path.GetFullPath(path)) ?? "/");
        }
        else if (access == FolderAccess.Private && File.GetUnixFileMode(path) != mode)
        {
            File.SetUnixFileMode(path, mode);
        }
    }

    /// <inheritdoc/>
    public void Write(string path, ReadOnlySpan<byte> content, FolderAccess access = FolderAccess.Private)
    {
        // The file left by an interrupted write is replaced. Only one client writes at a time.
        var temporary = path + ".new";
        File.Delete(temporary);
        try
        {
            using (var file = new FileStream(temporary, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                UnixCreateMode = access == FolderAccess.Group ? Owner | UnixFileMode.GroupRead : Owner,
            }))
            {
                file.Write(content);
                file.Flush(flushToDisk: true);
            }

            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }

        NativeMethods.SynchronizeFolder(Path.GetDirectoryName(Path.GetFullPath(path))!);
    }

    /// <inheritdoc/>
    public string? FindWeakness(string path)
    {
        var target = Path.GetFullPath(path);
        target = File.ResolveLinkTarget(target, returnFinalTarget: true)?.FullName ?? target;
        var user = NativeMethods.GetEffectiveUser();

        // Whoever can change one of the folders above can replace the file.
        for (var current = target; current is not null; current = Path.GetDirectoryName(current))
        {
            var (owner, mode) = NativeMethods.GetOwner(current);
            if (owner != 0 && owner != user)
            {
                return $"{current} belongs to an ordinary account.";
            }

            // In a folder such as /tmp, nobody can replace the files of another account.
            var isProtectedFolder = current != target && mode.HasFlag(UnixFileMode.StickyBit);
            if ((mode & WritableByOthers) != 0 && !isProtectedFolder)
            {
                return $"{current} can be changed by other accounts.";
            }
        }

        return null;
    }
}
