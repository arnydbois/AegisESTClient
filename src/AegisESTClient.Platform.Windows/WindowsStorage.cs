//===============================================================================================================
// Name        : WindowsStorage.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Files that only the administrators can change.
// Description : A folder gets its own rights and no longer those of its parent. Its files receive the rights of the folder.
//===============================================================================================================

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using AegisESTClient.Core;

[assembly: SupportedOSPlatform("windows")]

namespace AegisESTClient.Platform.Windows;

/// <summary>Protected files on Windows.</summary>
public sealed class WindowsStorage : IProtectedStorage
{
    private const FileSystemRights ChangeRights =
        FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes
        | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    /// <summary>
    /// Rights on a folder that are enough to replace a folder in it. Creating others next to it is not: the ordinary
    /// accounts can do it in <c>C:\ProgramData</c>.
    /// </summary>
    private const FileSystemRights ReplaceRights =
        FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    /// <summary>"Generic" forms of the rights to write and to do everything, which some tools store as they are.</summary>
    private const int GenericChangeRights = 0x40000000 | GenericAll;

    private const int GenericAll = 0x10000000;

    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    /// <summary>Installer of Windows, which owns some system folders.</summary>
    private static readonly SecurityIdentifier TrustedInstaller =
        new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    /// <inheritdoc/>
    public void CreateDirectory(string path, FolderAccess access)
    {
        // The rights for a group are given by the administrator, and then kept. An existing private folder is corrected
        // only if needed: this runs at each write.
        var folder = new DirectoryInfo(path);
        if (folder.Exists && (access != FolderAccess.Private || folder.GetAccessControl().AreAccessRulesProtected))
        {
            return;
        }

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var account in new[] { System, Administrators })
        {
            security.AddAccessRule(new(
                account, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }

        if (folder.Exists)
        {
            folder.SetAccessControl(security);
        }
        else
        {
            folder.Create(security);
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
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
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
    }

    /// <inheritdoc/>
    public string? FindWeakness(string path)
    {
        var folder = new DirectoryInfo(path);
        if (folder.Exists)
        {
            folder = folder.ResolveLinkTarget(returnFinalTarget: true) as DirectoryInfo ?? folder;
            return FindWeakness(folder.FullName, folder.GetAccessControl())
                ?? (folder.Parent is { } parent
                    ? FindWeakness(parent.FullName, parent.GetAccessControl(), ReplaceRights, GenericAll) : null);
        }

        var file = new FileInfo(path);
        file = file.ResolveLinkTarget(returnFinalTarget: true) as FileInfo ?? file;
        return FindWeakness(file.FullName, file.GetAccessControl())
            ?? FindWeakness(file.DirectoryName!, file.Directory!.GetAccessControl());
    }

    private static string? FindWeakness(
        string path, FileSystemSecurity security, FileSystemRights refused = ChangeRights, int refusedGeneric = GenericChangeRights)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !IsTrusted(owner))
        {
            return $"{path} belongs to an ordinary account.";
        }

        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Allow
                && !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)
                && ((rule.FileSystemRights & refused) != 0 || ((int)rule.FileSystemRights & refusedGeneric) != 0)
                && !IsTrusted((SecurityIdentifier)rule.IdentityReference))
            {
                return $"{path} can be changed by other accounts.";
            }
        }

        return null;
    }

    /// <summary>Tells whether an account is an administrator, or the one that runs this program.</summary>
    private static bool IsTrusted(SecurityIdentifier account)
    {
        using var current = WindowsIdentity.GetCurrent();
        return account == System || account == Administrators || account == TrustedInstaller || account == current.User;
    }
}
