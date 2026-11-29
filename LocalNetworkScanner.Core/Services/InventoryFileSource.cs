// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace LocalNetworkScanner.Core.Services;

/// <summary>Path and, when supplied by the filesystem, the identity of the file read for an inventory.</summary>
public sealed class InventoryFileSource
{
    private InventoryFileSource(string fullPath, FileIdentity? identity) => (FullPath, Identity) = (fullPath, identity);

    public string FullPath { get; }
    internal FileIdentity? Identity { get; }

    internal static InventoryFileSource Capture(string fullPath, SafeFileHandle handle) => new(fullPath, Identify(handle));

    internal static FileIdentity? Identify(SafeFileHandle handle)
    {
        // FILE_ID_INFO: volume serial followed by all 128 bits of the file ID (including on ReFS).
        const int fileIdInfo = 18;
        if (!OperatingSystem.IsWindows() ||
            !GetFileInformationByHandleEx(handle, fileIdInfo, out NativeFileId info, (uint)Marshal.SizeOf<NativeFileId>()) ||
            (info.First | info.Second) == 0)
            return null;
        return new(info.Volume, info.First, info.Second);
    }

    internal readonly record struct FileIdentity(ulong Volume, ulong First, ulong Second);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileId
    {
        public ulong Volume;
        public ulong First;
        public ulong Second;
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass,
        out NativeFileId info, uint bufferSize);

    // Callers pass a fully qualified path. Never probe Win32 device namespaces, named pipes,
    // alternate streams or DOS device names (which are special even with an extension).
    internal static bool IsRegularWindowsPath(string path)
    {
        string? root = Path.GetPathRoot(path);
        if (root is null || path.Length <= root.Length || path.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            path.StartsWith(@"\\.\", StringComparison.Ordinal))
            return false;
        if (root.StartsWith(@"\\", StringComparison.Ordinal))
        {
            string[] share = root.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (share.Length != 2 || share.Any(part => part.Contains(':', StringComparison.Ordinal) ||
                    part.EndsWith(' ') || part.EndsWith('.')) ||
                share[1].Equals("PIPE", StringComparison.OrdinalIgnoreCase) ||
                share[1].Equals("MAILSLOT", StringComparison.OrdinalIgnoreCase) ||
                share[1].Equals("IPC$", StringComparison.OrdinalIgnoreCase))
                return false;
        }
        else if (root.Length != 3 || !char.IsAsciiLetter(root[0]) || root[1] != ':')
            return false;

        foreach (string component in path[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (component.Contains(':', StringComparison.Ordinal) || component.EndsWith('.') || component.EndsWith(' '))
                return false;
            ReadOnlySpan<char> name = component;
            int dot = name.IndexOf('.');
            if (dot >= 0)
                name = name[..dot].TrimEnd(' ');
            if (name.Equals("CON", StringComparison.OrdinalIgnoreCase) || name.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("PRN", StringComparison.OrdinalIgnoreCase) || name.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) || name.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("CLOCK$", StringComparison.OrdinalIgnoreCase))
                return false;
            if (name.Length == 4 && (name.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
                (char.IsAsciiDigit(name[3]) || name[3] is '¹' or '²' or '³'))
                return false;
        }
        return true;
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
