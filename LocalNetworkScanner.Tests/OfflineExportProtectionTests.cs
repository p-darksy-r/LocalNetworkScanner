// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.IO;
using System.Text.Json;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Services;
using LocalNetworkScanner.Wpf.Infrastructure;
using LocalNetworkScanner.Wpf.Services;
using LocalNetworkScanner.Wpf.ViewModels;

internal static class OfflineExportProtectionTests
{
    public static async Task ProtectsOpenSourceAsync(NetworkScanResult fixture)
    {
        using TemporaryTestFile first = new("inventory.json");
        using TemporaryTestFile second = new("inventory.json");
        string directory = Path.GetDirectoryName(first.Path)!;
        string alternateName = Path.Combine(directory, "unused", "..", ".", "INVENTORY.JSON");
        var dialogs = new ExportTestDialogs();
        using MainViewModel model = new(dialogs, new DesktopActionService(),
            new UiSettingsService(Path.Combine(directory, "test.settings.json")));
        var exporter = new ExportService();
        await exporter.ExportJsonAsync(fixture, first.Path);
        await exporter.ExportJsonAsync(fixture, second.Path);
        byte[] original = await File.ReadAllBytesAsync(first.Path);
        await model.OpenSnapshotAsync(first.Path);

        AsyncRelayCommand[] exports = [model.ExportCsvCommand, model.ExportHtmlCommand,
            model.ExportSupportJsonCommand, model.ExportGraphMlCommand];
        foreach (var command in exports)
        {
            int picked = 0;
            dialogs.PickPath = _ => { picked++; return alternateName; };
            Require(command.CanExecute(null), "Each read-only export should still be available.");
            await command.ExecuteAsync();
            Require(picked == 1, "The test must exercise the actual save command.");
            byte[] afterAttempt = await File.ReadAllBytesAsync(first.Path);
            Require(original.AsSpan().SequenceEqual(afterAttempt), "The export overwrote its input.");
            Require(model.StatusMessage == LocalizationService.TranslateExact(
                "Escolhe um destino diferente do inventário JSON aberto. O ficheiro original não foi alterado."),
                "The window should explain why the destination was rejected.");
        }
        _ = await new ScanSnapshotReader().ReadAsync(first.Path);

        await model.OpenSnapshotAsync(second.Path);
        byte[] secondOriginal = await File.ReadAllBytesAsync(second.Path);
        // The same basename in a different directory is a different file. Protect the current source only.
        dialogs.PickPath = _ => first.Path;
        await model.ExportSupportJsonCommand.ExecuteAsync();
        using (JsonDocument support = JsonDocument.Parse(await File.ReadAllBytesAsync(first.Path)))
        {
            JsonElement root = support.RootElement;
            Require(root.GetProperty("reportType").GetString() == "LocalNetworkScanner.Support" &&
                root.GetProperty("devices").GetProperty("total").GetInt32() == fixture.Devices.Count,
                "The distinct destination should contain a support report with the aggregate device count.");
        }
        dialogs.PickPath = _ => second.Path;
        await model.ExportSupportJsonCommand.ExecuteAsync();
        byte[] afterSwitch = await File.ReadAllBytesAsync(second.Path);
        Require(secondOriginal.AsSpan().SequenceEqual(afterSwitch), "The newly opened source must be protected.");

        // A native save dialog uses a nested dispatcher loop: capture the source even if the archive closes meanwhile.
        dialogs.PickPath = _ =>
        {
            model.CloseSnapshotCommand.Execute(null);
            return second.Path;
        };
        await model.ExportSupportJsonCommand.ExecuteAsync();
        byte[] afterClose = await File.ReadAllBytesAsync(second.Path);
        Require(!model.IsOfflineSnapshot && secondOriginal.AsSpan().SequenceEqual(afterClose),
            "Returning to the live view must not allow a pending export to destroy its source.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
