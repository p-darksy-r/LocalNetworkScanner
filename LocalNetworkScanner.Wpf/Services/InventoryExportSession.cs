// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using LocalNetworkScanner.Core.Services;

namespace LocalNetworkScanner.Wpf.Services;

// Scoped to one desktop workspace (inventory, topology and modeless comparison). These are
// observations, not open file handles: reading an archive does not lock it for the whole session.
internal sealed class InventoryExportSession
{
    public InventoryFileSource? Offline { get; set; }
    public InventoryFileSource? Before { get; set; }
    public InventoryFileSource? After { get; set; }

    private InventoryFileSource[] Capture() => new[] { Offline, Before, After }.OfType<InventoryFileSource>().ToArray();

    public async Task<InventoryExportLease?> ChooseAsync(Func<string?> picker, CancellationToken token = default)
    {
        // Capture both sides of the native picker's nested message loop on the UI thread.
        var initial = Capture();
        string? path = picker();
        if (string.IsNullOrWhiteSpace(path))
            return null;
        token.ThrowIfCancellationRequested();
        InventoryFileSource[] sources = [.. initial.Concat(Capture()).Distinct()];
        return await Task.Run(() => InventoryExportLease.Acquire(path, sources), token);
    }

    internal const string CannotVerify =
        "Exportação cancelada: não foi possível confirmar a identidade dos ficheiros. Verifica as permissões e volta a abrir os inventários se foram movidos ou substituídos.";
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
