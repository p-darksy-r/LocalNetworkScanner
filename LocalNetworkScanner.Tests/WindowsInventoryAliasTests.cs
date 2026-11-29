// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Services;
using LocalNetworkScanner.Wpf.Services;
using LocalNetworkScanner.Wpf.ViewModels;

internal static class WindowsInventoryAliasTests
{
    public static async Task OfflineAsync(NetworkScanResult fixture)
    {
        using TemporaryTestFile temporary = new("test.settings.json");
        string root = Path.GetDirectoryName(temporary.Path)!;
        string files = Directory.CreateDirectory(Path.Combine(root, "originals")).FullName;
        string source = Path.Combine(files, "inventory-before.json");
        await new ExportService().ExportJsonAsync(fixture, source);
        byte[] expected = await File.ReadAllBytesAsync(source);
        var dialogs = new ExportTestDialogs();
        using MainViewModel model = new(dialogs, new DesktopActionService(), new UiSettingsService(temporary.Path));
        await model.OpenSnapshotAsync(source);

        // No administrator privileges, symbolic-link policy changes or filesystem emulation.
        // The built-ins receive fixed relative names in a test-owned directory, never inventory data.
        RunCmd(root, @"mklink /h before-alias.json originals\inventory-before.json");
        RunCmd(root, "mklink /j junction originals");
        try
        {
            List<string> aliases = [Path.Combine(root, "before-alias.json"), Path.Combine(root, "junction", "inventory-before.json")];
            string shortPath = Path.GetFullPath(RunCmd(root, @"for %I in (originals\inventory-before.json) do @echo %~fsI"), root);
            // GetShortPathName semantics: when 8.3 generation is off, Windows can return the long spelling.
            if (!string.Equals(shortPath, source, StringComparison.OrdinalIgnoreCase))
                aliases.Add(shortPath);

            foreach (string alias in aliases)
            {
                Require(File.Exists(alias), "The test alias must resolve to the original inventory.");
                dialogs.PickPath = _ => alias;
                await model.ExportSupportJsonCommand.ExecuteAsync();
                Require(model.StatusMessage == LocalizationService.TranslateExact(
                    "Escolhe um destino diferente do inventário JSON aberto. O ficheiro original não foi alterado."),
                    "The offline export must explicitly reject an alias of its source.");
                AssertBytes(expected, source);
                // Atomic replacement can unlink a hard link without changing the original pathname's bytes.
                AssertBytes(expected, alias);
            }

            string copy = Path.Combine(root, "distinct.json");
            File.Copy(source, copy);
            dialogs.PickPath = _ => copy;
            await model.ExportSupportJsonCommand.ExecuteAsync();
            using JsonDocument support = JsonDocument.Parse(await File.ReadAllBytesAsync(copy));
            Require(support.RootElement.GetProperty("reportType").GetString() == "LocalNetworkScanner.Support",
                "An independent, byte-identical copy is a valid destination.");
            AssertBytes(expected, source);

            // The path is the same and the bytes are the same, but the file is no longer the one we read.
            string archived = Path.Combine(files, "archived.json");
            File.Move(source, archived);
            File.Copy(archived, source);
            byte[] sentinel = "previous export"u8.ToArray();
            await File.WriteAllBytesAsync(copy, sentinel);
            await model.ExportSupportJsonCommand.ExecuteAsync();
            AssertBytes(sentinel, copy);
            AssertBytes(expected, archived);
            AssertBytes(expected, source);
        }
        finally
        {
            // Remove only the junction itself before disposing the temporary directory.
            Directory.Delete(Path.Combine(root, "junction"), recursive: false);
        }
    }

    public static async Task LeaseLifetimeAsync(NetworkScanResult fixture)
    {
        using TemporaryTestFile temporary = new("inventory.json");
        string root = Path.GetDirectoryName(temporary.Path)!;
        string source = Path.Combine(Directory.CreateDirectory(Path.Combine(root, "originals")).FullName, "inventory.json");
        string lateJunction = Path.Combine(root, "late");
        string replacement = Path.Combine(root, "replacement.json");
        await new ExportService().ExportJsonAsync(fixture, source);
        byte[] expected = await File.ReadAllBytesAsync(source);
        OfflineScanSnapshot snapshot = await new ScanSnapshotReader().ReadAsync(source);
        byte[] other = "test replacement"u8.ToArray();
        await File.WriteAllBytesAsync(replacement, other);

        using (InventoryExportLease lease = InventoryExportLease.Acquire(Path.Combine(lateJunction, "inventory.json"), [snapshot.Source!]))
        {
            bool denied = false;
            try { File.Replace(replacement, source, destinationBackupFileName: null); }
            catch (IOException) { denied = true; }
            catch (UnauthorizedAccessException) { denied = true; }
            Require(denied, "Another writer must not replace the open inventory between the export check and commit.");
            AssertBytes(expected, source);

            // The destination did not exist at validation time. Retarget its parent afterwards,
            // then exercise the actual atomic writer, not just a second identity comparison.
            RunCmd(root, "mklink /j late originals");
            try
            {
                denied = false;
                try { await new ExportService().ExportSupportJsonAsync(fixture, lease.DestinationPath); }
                catch (IOException) { denied = true; }
                catch (UnauthorizedAccessException) { denied = true; }
                Require(denied, "Retargeting a destination after validation must not overwrite an open inventory.");
                AssertBytes(expected, source);
                AssertBytes(expected, lease.DestinationPath);
            }
            finally { Directory.Delete(lateJunction, recursive: false); }
        }

        File.Replace(replacement, source, destinationBackupFileName: null);
        AssertBytes(other, source);
    }

    public static async Task ComparisonAsync(NetworkScanResult fixture)
    {
        using TemporaryTestFile temporary = new("comparison.csv");
        string root = Path.GetDirectoryName(temporary.Path)!;
        string before = Path.Combine(root, "before.json"), after = Path.Combine(root, "after.json");
        var exporter = new ExportService();
        await exporter.ExportJsonAsync(fixture, before);
        fixture.Devices[0].Model = "A different model";
        await exporter.ExportJsonAsync(fixture, after);
        string current = Path.Combine(root, "current.json");
        File.Copy(before, current);
        var dialogs = new ExportTestDialogs();
        using MainViewModel main = new(dialogs, new DesktopActionService(),
            new UiSettingsService(Path.Combine(root, "settings.json")));
        await main.OpenSnapshotAsync(current);
        var model = new ScanComparisonViewModel(main.InventorySources);
        await model.CompareFilesAsync(before, after);
        Require(model.CanExportCsv, "The comparison fixture must contain a difference.");
        RunCmd(root, "mklink /h before.csv before.json");
        RunCmd(root, "mklink /h after.csv after.json");
        foreach ((string source, string alias) in new[] { (before, "before.csv"), (after, "after.csv") })
        {
            string destination = Path.Combine(root, alias);
            byte[] expected = await File.ReadAllBytesAsync(source);
            // Both names end in .csv: the extension filter alone cannot pass this test.
            await model.ExportVisibleCsvAsync(model.Rows, () => destination);
            Require(model.Status == LocalizationService.TranslateExact("Escolhe um destino diferente dos inventários JSON abertos."),
                "A CSV hard link to either side of the comparison must be rejected.");
            AssertBytes(expected, destination);
            AssertBytes(expected, source);
        }
        File.Copy(before, temporary.Path);
        await model.ExportVisibleCsvAsync(model.Rows, () => temporary.Path);
        string csv = await File.ReadAllTextAsync(temporary.Path);
        Require(csv.StartsWith("Status;Match;", StringComparison.Ordinal), "A separate copy must still accept the comparison CSV.");

        // Main and comparison windows share sources, not just path strings belonging to their own export action.
        RunCmd(root, "mklink /h current.csv current.json");
        string currentAlias = Path.Combine(root, "current.csv");
        byte[] currentBytes = await File.ReadAllBytesAsync(current);
        await model.ExportVisibleCsvAsync(model.Rows, () => currentAlias);
        AssertBytes(currentBytes, currentAlias);
        AssertBytes(currentBytes, current);

        RunCmd(root, "mklink /h support.json after.json");
        string crossAlias = Path.Combine(root, "support.json");
        byte[] comparisonBytes = await File.ReadAllBytesAsync(after);
        dialogs.PickPath = _ => crossAlias;
        await main.ExportSupportJsonCommand.ExecuteAsync();
        AssertBytes(comparisonBytes, crossAlias);
        AssertBytes(comparisonBytes, after);

        model.CloseComparison();
        await main.ExportSupportJsonCommand.ExecuteAsync();
        using JsonDocument support = JsonDocument.Parse(await File.ReadAllBytesAsync(crossAlias));
        Require(support.RootElement.GetProperty("reportType").GetString() == "LocalNetworkScanner.Support",
            "Closing the comparison should release its registrations without blocking unrelated exports.");
    }

    private static string RunCmd(string workingDirectory, string command)
    {
        ProcessStartInfo start = new(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /u /c " + command)
        {
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            StandardOutputEncoding = Encoding.Unicode
        };
        using Process process = Process.Start(start) ?? throw new InvalidOperationException("Unable to start cmd.exe.");
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        Require(process.ExitCode == 0, "Windows could not create or inspect the test alias: " + output);
        return output.Trim();
    }

    private static void AssertBytes(byte[] expected, string path) =>
        Require(expected.AsSpan().SequenceEqual(File.ReadAllBytes(path)), "The export altered the source or its alias.");

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
