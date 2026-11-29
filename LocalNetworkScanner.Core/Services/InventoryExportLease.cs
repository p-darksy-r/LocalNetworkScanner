// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace LocalNetworkScanner.Core.Services;

/// <summary>Holds the desktop export's protected inventories read-only until the atomic writer has finished.</summary>
public sealed class InventoryExportLease : IDisposable
{
    private readonly List<SafeFileHandle> _handles = [];

    private InventoryExportLease(string destinationPath) => DestinationPath = destinationPath;

    public string DestinationPath { get; }

    public static InventoryExportLease Acquire(string destination, IEnumerable<InventoryFileSource> sources)
    {
        ArgumentNullException.ThrowIfNull(sources);
        InventoryFileSource[] protectedFiles = [.. sources.Distinct()];
        if (protectedFiles.Length == 0)
            return new(Path.GetFullPath(destination));

        InventoryExportLease? pending = null;
        try
        {
            string path = Path.GetFullPath(destination);
            if (protectedFiles.Any(source => string.Equals(source.FullPath, path, StringComparison.OrdinalIgnoreCase)))
                throw new InventoryExportProtectionException(true);
            if (!OperatingSystem.IsWindows() || !InventoryFileSource.IsRegularWindowsPath(path))
                throw new InventoryExportProtectionException(false);

            // Follow normal filesystem links: filenames or a resolved pathname cannot identify hard links.
            InventoryFileSource.FileIdentity? target = IdentifyExistingDestination(path);
            if (target.HasValue && protectedFiles.Any(source => source.Identity == target))
                throw new InventoryExportProtectionException(true);

            pending = new(path);
            foreach (InventoryFileSource source in protectedFiles)
            {
                if (source.Identity is not { } original)
                    throw new InventoryExportProtectionException(false);
                // Repeat the reader's local-file checks: the original pathname may have changed since import.
                string local = ScanSnapshotReader.GetLocalPath(source.FullPath);
                SafeFileHandle handle = File.OpenHandle(local, FileMode.Open, FileAccess.Read, FileShare.Read);
                pending._handles.Add(handle);
                if (InventoryFileSource.Identify(handle) != original)
                    throw new InventoryExportProtectionException(false);
            }
            // FileShare.Read denies write and DELETE on each actual source object. Even if the selected
            // destination changes after the checks, ReplaceFile cannot replace one of these sources.
            InventoryExportLease result = pending;
            pending = null;
            return result;
        }
        catch (Exception error) when (error is not InventoryExportProtectionException &&
            error is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or System.Security.SecurityException)
        {
            throw new InventoryExportProtectionException(false, error);
        }
        finally
        {
            pending?.Dispose();
        }
    }

    private static InventoryFileSource.FileIdentity? IdentifyExistingDestination(string path)
    {
        const uint readAttributes = 0x80, openExisting = 3, securitySqosPresent = 0x00100000;
        // Metadata only. Do not read contents, create the target, request write access or allow impersonation.
        using SafeFileHandle target = CreateFileW(path, readAttributes, FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, openExisting, securitySqosPresent, IntPtr.Zero);
        if (!target.IsInvalid)
            return InventoryFileSource.Identify(target) ?? throw new InventoryExportProtectionException(false);

        int error = Marshal.GetLastPInvokeError();
        if (error is 2 or 3) // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND, not access denied or a sharing violation.
            return null;
        throw new InventoryExportProtectionException(false, new Win32Exception(error));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string path, uint desiredAccess, FileShare shareMode,
        IntPtr securityAttributes, uint creationDisposition, uint flags, IntPtr templateFile);

    public void Dispose()
    {
        foreach (SafeFileHandle handle in _handles)
            handle.Dispose();
        _handles.Clear();
    }
}

/// <summary>No export should start after this error, even if the destination already contains data.</summary>
public sealed class InventoryExportProtectionException : IOException
{
    internal InventoryExportProtectionException(bool isSameFile, Exception? inner = null)
        : base(isSameFile ? "The destination is a protected inventory." : "The inventory file identity could not be verified.", inner)
        => IsSameFile = isSameFile;

    public bool IsSameFile { get; }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
