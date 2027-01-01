//===============================================================================================================
// Name        : NativeMethods.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Calls to the C library of Linux.
// Description : What .NET does not offer: the owner of a file, and the synchronization of a folder.
//===============================================================================================================

using System.Runtime.InteropServices;

namespace AegisESTClient.Platform.Linux;

/// <summary>Functions of the C library.</summary>
internal static partial class NativeMethods
{
    private const int CurrentDirectory = -100; // AT_FDCWD
    private const uint ModeAndOwner = 0x2 | 0x8; // STATX_MODE | STATX_UID
    private const int ReadOnlyFolder = 0x10000 | 0x80000; // O_RDONLY | O_DIRECTORY | O_CLOEXEC on x64

    /// <summary>Returns the owner and the rights of a file.</summary>
    public static (uint Owner, UnixFileMode Mode) GetOwner(string path)
    {
        // The layout of this structure is the same on every architecture, unlike the one of "stat".
        Span<byte> data = stackalloc byte[256];
        if (StatX(CurrentDirectory, path, 0, ModeAndOwner, data) != 0)
        {
            throw new IOException($"The rights of {path} cannot be read: {Marshal.GetLastPInvokeErrorMessage()}");
        }

        return (MemoryMarshal.Read<uint>(data[20..]), (UnixFileMode)(MemoryMarshal.Read<ushort>(data[28..]) & 0xFFF));
    }

    /// <summary>Returns the account of this process.</summary>
    [LibraryImport("libc", EntryPoint = "geteuid")]
    public static partial uint GetEffectiveUser();

    /// <summary>Writes the names of a folder to the disk, so that a renaming survives a power cut.</summary>
    public static void SynchronizeFolder(string path)
    {
        var folder = Open(path, ReadOnlyFolder);
        if (folder < 0)
        {
            throw new IOException($"The folder {path} cannot be opened: {Marshal.GetLastPInvokeErrorMessage()}");
        }

        try
        {
            if (Synchronize(folder) != 0)
            {
                throw new IOException($"The folder {path} cannot be written: {Marshal.GetLastPInvokeErrorMessage()}");
            }
        }
        finally
        {
            _ = Close(folder);
        }
    }

    [LibraryImport("libc", EntryPoint = "statx", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StatX(int folder, string path, int flags, uint mask, Span<byte> data);

    [LibraryImport("libc", EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static partial int Synchronize(int file);

    [LibraryImport("libc", EntryPoint = "close")]
    private static partial int Close(int file);
}
