// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Windows.Controls;
using System.Windows.Data;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Services;
using LocalNetworkScanner.Wpf.ViewModels;
using Microsoft.VisualBasic.FileIO;

internal static class ComparisonCsvTests
{
    private static readonly string[] Header =
        ["Status", "Match", "NameBefore", "NameAfter", "IpBefore", "IpAfter", "MacBefore", "MacAfter", "Field", "Before", "After"];

    public static async Task DirectionalFieldsAsync()
    {
        using TemporaryTestFile output = new("differences.csv");
        NetworkDevice old = Device(2, "  =OldAlias");
        NetworkDevice current = Device(2, "@NewAlias");
        const string originalModel = "Modelo; \"edição ç\"\r\nÉvora 東京";
        old.Model = originalModel;
        current.Model = "+new-model";
        current.Firmware = "-new-firmware";
        NetworkDevice added = Device(3, "Câmara");
        NetworkDevice removed = Device(4, "Impressora");
        NetworkDevice same = Device(5, "Not exported");
        var comparison = Compare([old, removed, same], [current, added, same]);

        await new ExportService().ExportComparisonCsvAsync(
            [.. comparison.Rows.OrderByDescending(row => (row.After ?? row.Before!).IpAddressText, StringComparer.Ordinal)], output.Path);
        byte[] bytes = await File.ReadAllBytesAsync(output.Path);
        Equal(true, bytes.AsSpan().StartsWith(Encoding.UTF8.GetPreamble()));
        List<string[]> rows = ReadCsv(output.Path);
        Equal(4, rows.Count);
        Sequence(["Disappeared", "None", "Impressora", "", "192.0.2.4", "", removed.MacAddress!, "", "Presence", "Observed", ""], rows[0]);
        Sequence(["Appeared", "None", "", "Câmara", "", "192.0.2.3", "", added.MacAddress!, "Presence", "", "Observed"], rows[1]);
        var changed = rows.Skip(2).ToDictionary(cells => cells[8], StringComparer.Ordinal);
        Sequence(["Changed", "UniqueMac", "'  =OldAlias", "'@NewAlias", "192.0.2.2", "192.0.2.2", old.MacAddress!, current.MacAddress!,
            "Model", originalModel, "'+new-model"], changed["Model"]);
        Sequence(["Changed", "UniqueMac", "'  =OldAlias", "'@NewAlias", "192.0.2.2", "192.0.2.2", old.MacAddress!, current.MacAddress!,
            "Firmware", "", "'-new-firmware"], changed["Firmware"]);
    }

    public static async Task FullValuesAsync()
    {
        using TemporaryTestFile output = new("lists.csv");
        NetworkDevice old = Device(2, "Printer");
        NetworkDevice current = Device(2, "Printer");
        string longLabel = new string('á', 700) + "-last";
        string[] removed = [.. Enumerable.Range(1000, 64).Select(n => FormattableString.Invariant($"{n}/tcp old-{longLabel}"))];
        string[] added = [.. Enumerable.Range(1000, 64).Select(n => FormattableString.Invariant($"{n}/tcp new-{longLabel}"))];
        old.Ports = [new() { Port = 443, ServiceName = "https" }, .. Enumerable.Range(1000, 64).Reverse()
            .Select(n => new PortScanResult { Port = n, ServiceName = "old-" + longLabel })];
        current.Ports = [new() { Port = 443, ServiceName = "HTTPS" }, .. Enumerable.Range(1000, 64).Reverse()
            .Select(n => new PortScanResult { Port = n, ServiceName = "new-" + longLabel })];
        old.MdnsNames = ["common.local", "old.local.", "OLD.local."];
        current.MdnsNames = ["COMMON.local.", "new.local."];
        old.Model = longLabel + "A";
        current.Model = longLabel + "B";

        await new ExportService().ExportComparisonCsvAsync(Compare([old], [current]).Rows, output.Path);
        var changed = ReadCsv(output.Path).ToDictionary(cells => cells[8], StringComparer.Ordinal);
        Equal(3, changed.Count);
        Equal(string.Join(Environment.NewLine, removed), changed["PortsAndServices"][9]);
        Equal(string.Join(Environment.NewLine, added), changed["PortsAndServices"][10]);
        Equal("old.local", changed["MdnsNames"][9]);
        Equal("new.local", changed["MdnsNames"][10]);
        Equal(old.Model, changed["Model"][9]);
        Equal(current.Model, changed["Model"][10]);
    }

    public static async Task AtomicOutputAsync()
    {
        using TemporaryTestFile output = new("previous.csv");
        byte[] previous = "previous export"u8.ToArray();
        NetworkDevice printer = Device(2, "Printer");
        var exporter = new ExportService();
        var unchanged = Compare([printer], [printer]).Rows;
        var difference = Compare([], [printer]).Rows;
        await exporter.ExportComparisonCsvAsync(unchanged, output.Path);
        Equal(false, File.Exists(output.Path));
        await File.WriteAllBytesAsync(output.Path, previous);
        await exporter.ExportComparisonCsvAsync(unchanged, output.Path);
        CheckPreserved();
        using CancellationTokenSource cancelled = new();
        cancelled.Cancel();
        await ThrowsAsync<OperationCanceledException>(() => exporter.ExportComparisonCsvAsync(difference, output.Path, cancelled.Token));
        CheckPreserved();

        // On Windows this handle rules out replacing the destination, even when the directory is writable.
        using (File.Open(output.Path, FileMode.Open, FileAccess.Read, FileShare.Read))
            await ThrowsAsync<IOException>(() => exporter.ExportComparisonCsvAsync(difference, output.Path));
        CheckPreserved();

        void CheckPreserved()
        {
            Sequence(previous, File.ReadAllBytes(output.Path));
            Sequence([output.Path], Directory.EnumerateFileSystemEntries(Path.GetDirectoryName(output.Path)!));
        }
    }

    public static async Task VisibleGridAsync()
    {
        using TemporaryTestFile before = new("before.json");
        using TemporaryTestFile after = new("after.json");
        using TemporaryTestFile output = new("grid.csv");
        NetworkDevice beta = Device(2, "Beta"), zulu = Device(4, "Zulu");
        beta.Model = zulu.Model = "Original";
        var exporter = new ExportService();
        await exporter.ExportJsonAsync(Inventory(beta, Device(3, "Theta"), zulu, Device(5, "Omega")), before.Path);
        beta.Model = zulu.Model = "Replacement";
        await exporter.ExportJsonAsync(Inventory(beta, Device(3, "Theta"), zulu, Device(6, "Delta")), after.Path);

        ScanComparisonViewModel model = new();
        DataGrid grid = new() { IsReadOnly = true, CanUserAddRows = false };
        grid.SetBinding(ItemsControl.ItemsSourceProperty, new Binding(nameof(ScanComparisonViewModel.Rows)) { Source = model });
        await model.CompareFilesAsync(before.Path, after.Path);
        Equal(4, model.VisibleDifferenceCount);
        Equal(true, model.CanExportCsv);
        model.FilterIndex = 1; // All includes Theta, but even this view must never export an unchanged observation.
        grid.Items.SortDescriptions.Add(new SortDescription(nameof(ComparisonDisplayRow.Name), ListSortDirection.Descending));
        Sequence(["Zulu", "Theta", "Omega", "Delta", "Beta"], grid.Items.Cast<ComparisonDisplayRow>().Select(row => row.Name));
        await model.ExportVisibleCsvAsync(grid.Items.Cast<ComparisonDisplayRow>(), () =>
        {
            // A nested dispatcher frame can change both sort and filter while the dialog is open.
            grid.Items.SortDescriptions.Clear();
            model.FilterIndex = 4;
            return output.Path;
        });
        Sequence(["Zulu", "Omega", "Delta", "Beta"], ExportedNames());

        Equal(2, model.VisibleDifferenceCount);
        await model.ExportVisibleCsvAsync(grid.Items.Cast<ComparisonDisplayRow>(), () => output.Path);
        Sequence(["Beta", "Zulu"], ExportedNames());
        await model.ExportVisibleCsvAsync(grid.Items.Cast<ComparisonDisplayRow>(), () => null);
        Sequence(["Beta", "Zulu"], ExportedNames());
        foreach (string source in new[] { before.Path, after.Path })
        {
            byte[] json = await File.ReadAllBytesAsync(source);
            await model.ExportVisibleCsvAsync(grid.Items.Cast<ComparisonDisplayRow>(),
                () => Path.Combine(Path.GetDirectoryName(source)!, ".", Path.GetFileName(source)));
            Sequence(json, await File.ReadAllBytesAsync(source));
        }

        await ThrowsAsync<OperationCanceledException>(() => model.ExportVisibleCsvAsync(grid.Items.Cast<ComparisonDisplayRow>(), () =>
        {
            model.Cancel();
            return output.Path;
        }));
        Equal(false, model.IsBusy);
        Equal(true, model.CanExportCsv);
        Sequence(["Beta", "Zulu"], ExportedNames());
        model.FilterIndex = 5; // Unchanged only, i.e. a nonempty grid with zero differences.
        Equal(1, grid.Items.Count);
        await CheckNoExportAsync();
        await model.CompareFilesAsync(before.Path, before.Path); // Default filter now yields a genuinely empty grid.
        Equal(0, grid.Items.Count);
        await CheckNoExportAsync();

        IEnumerable<string> ExportedNames() => ReadCsv(output.Path).Select(cells => cells[3].Length == 0 ? cells[2] : cells[3]);

        async Task CheckNoExportAsync()
        {
            Equal(0, model.VisibleDifferenceCount);
            Equal(false, model.CanExportCsv);
            await model.ExportVisibleCsvAsync(grid.Items.Cast<ComparisonDisplayRow>(),
                () => throw new InvalidOperationException("An empty export must not open a picker."));
            Sequence(["Beta", "Zulu"], ExportedNames());
        }
    }

    public static async Task SearchBothInventoriesAsync()
    {
        using TemporaryTestFile before = new("before.json");
        using TemporaryTestFile after = new("after.json");
        NetworkDevice old = Device(60, "OldAlias"), updated = Device(17, "NewAlias");
        updated.MacAddress = old.MacAddress;
        old.Hostname = "record-before.test";
        updated.Hostname = "record-after.test";
        old.FriendlyName = "Archive Printer";
        updated.NetBiosName = "REVISED";
        old.Manufacturer = "ExampleCorp";
        updated.Model = "Press 2026";
        var exporter = new ExportService();
        await exporter.ExportJsonAsync(Inventory(old, Device(37, "Removed"), Device(50, "Untouched")), before.Path);
        await exporter.ExportJsonAsync(Inventory(updated, Device(97, "Added"), Device(50, "Untouched")), after.Path);
        ScanComparisonViewModel model = new();
        await model.CompareFilesAsync(before.Path, after.Path);

        var updatedRow = model.Rows.Single(row => row.Name == "NewAlias");
        model.SelectedRow = model.Rows.Single(row => row.Name == "Removed");
        foreach (string text in new[] {
            "OldAlias newAlias", "archive REVISED", "record-before record-after",
            "press EXAMPLEcorp 192.0.2.60 192.0.2.17",
            "00:11:22:33:44:3C", "00-11-22-33-44-3c", "0011.2233.443C", "00112233443c"
        })
        {
            model.SearchText = text;
            Equal(true, model.HasSearchText);
            Equal(updatedRow, model.Rows.Single());
            Equal(updatedRow, model.SelectedRow);
            Equal(1, model.VisibleDifferenceCount);
        }
        model.FilterIndex = 2; // Appeared: text alone matches, but this device changed.
        Equal(0, model.Rows.Count);
        Equal(null, model.SelectedRow);
        Equal(false, model.CanExportCsv);
        model.SearchText = "added";
        Equal("Added", model.Rows.Single().Name);
        model.SearchText = "added missing"; // All terms are required on the same device.
        Equal(true, model.IsFilterEmpty);
        Equal(0, model.Details.Count);
        model.SearchText = string.Empty;
        Equal(false, model.HasSearchText);
        Equal("Added", model.Rows.Single().Name); // Clearing text leaves the category alone.
        model.FilterIndex = 3;
        model.SearchText = "001122334425"; // Removed device has no After observation.
        Equal("Removed", model.Rows.Single().Name);
        model.FilterIndex = 1;
        model.SearchText = "untouched";
        Equal("Untouched", model.Rows.Single().Name);
        Equal(0, model.VisibleDifferenceCount);
        Equal(false, model.CanExportCsv);
    }

    public static async Task SearchAndSortCsvAsync()
    {
        using TemporaryTestFile before = new("before.json");
        using TemporaryTestFile after = new("after.json");
        using TemporaryTestFile output = new("sorted.csv");
        NetworkDevice low = Device(2, "Office B"), high = Device(100, "Office A"), mid = Device(10, "Office C");
        NetworkDevice movedUp = Device(100, "Office B"), movedDown = Device(2, "Office A");
        movedUp.MacAddress = low.MacAddress;
        movedDown.MacAddress = high.MacAddress;
        var exporter = new ExportService();
        await exporter.ExportJsonAsync(Inventory(high, low, Device(20, "Removed"), mid, Device(8, "Office D")), before.Path);
        mid.Firmware = "2";
        await exporter.ExportJsonAsync(Inventory(movedDown, movedUp, Device(11, "Added"), mid, Device(8, "Office D")), after.Path);
        ScanComparisonViewModel model = new();
        DataGrid grid = new() { IsReadOnly = true, CanUserAddRows = false };
        grid.SetBinding(ItemsControl.ItemsSourceProperty, new Binding(nameof(ScanComparisonViewModel.Rows)) { Source = model });
        await model.CompareFilesAsync(before.Path, after.Path);
        model.FilterIndex = 1;
        grid.Items.SortDescriptions.Add(new SortDescription(nameof(ComparisonDisplayRow.BeforeIpSortKey), ListSortDirection.Ascending));
        IEnumerable<ComparisonDisplayRow> Items() => grid.Items.Cast<ComparisonDisplayRow>();
        Sequence(["Added", "Office B", "Office D", "Office C", "Removed", "Office A"], Items().Select(row => row.Name));

        model.SearchText = "office";
        Equal(3, model.VisibleDifferenceCount);
        Sequence(["Office B", "Office D", "Office C", "Office A"], Items().Select(row => row.Name));
        await model.ExportVisibleCsvAsync(Items(), () => output.Path);
        Sequence(["192.0.2.2", "192.0.2.10", "192.0.2.100"], ReadCsv(output.Path).Select(row => row[4]));
        model.FilterIndex = 4;
        Sequence(["Office B", "Office C", "Office A"], Items().Select(row => row.Name));
        grid.Items.SortDescriptions.Clear();
        grid.Items.SortDescriptions.Add(new SortDescription(nameof(ComparisonDisplayRow.AfterIpSortKey), ListSortDirection.Ascending));
        model.SearchText = string.Empty;
        model.FilterIndex = 1;
        Sequence(["Removed", "Office A", "Office D", "Office C", "Added", "Office B"], Items().Select(row => row.Name));
    }

    private static ScanComparisonResult Compare(NetworkDevice[] before, NetworkDevice[] after)
    {
        return new ScanComparisonService().Compare(Snapshot(before), Snapshot(after));

        static OfflineScanSnapshot Snapshot(NetworkDevice[] devices)
        {
            NetworkScanResult scan = Inventory(devices);
            return new(scan, new NetworkTopologyMapService().Build(scan));
        }
    }

    private static NetworkDevice Device(int suffix, string alias) => new()
    {
        IpAddress = IPAddress.Parse(FormattableString.Invariant($"192.0.2.{suffix}")),
        MacAddress = FormattableString.Invariant($"00:11:22:33:44:{suffix:X2}"),
        Alias = alias,
        IsOnline = true,
        FirstSeen = DateTimeOffset.UnixEpoch,
        LastSeen = DateTimeOffset.UnixEpoch
    };

    private static NetworkScanResult Inventory(params NetworkDevice[] devices) => new()
    {
        StartedAt = DateTimeOffset.UnixEpoch,
        CompletedAt = DateTimeOffset.UnixEpoch,
        AddressesScanned = 16,
        NetworkInterface = new()
        {
            Id = "qa",
            Name = "QA Ethernet",
            Description = "Fixture",
            IpAddress = IPAddress.Parse("192.0.2.1"),
            SubnetMask = IPAddress.Parse("255.255.255.0"),
            MacAddress = "02:00:00:00:00:01",
            InterfaceType = NetworkInterfaceType.Ethernet
        },
        Devices = devices
    };

    // Parse records, not physical lines: quoted device values can contain a semicolon, quotes or CRLF.
    private static List<string[]> ReadCsv(string path)
    {
        using TextFieldParser parser = new(path, Encoding.UTF8, detectEncoding: true)
        {
            TextFieldType = FieldType.Delimited,
            HasFieldsEnclosedInQuotes = true,
            TrimWhiteSpace = false
        };
        parser.SetDelimiters(";");
        Sequence(Header, parser.ReadFields()!);
        List<string[]> records = [];
        while (!parser.EndOfData)
        {
            string[] row = parser.ReadFields()!;
            Equal(Header.Length, row.Length);
            records.Add(row);
        }
        return records;
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected '{expected}' but got '{actual}'.");
    }

    private static void Sequence<T>(IEnumerable<T> expected, IEnumerable<T> actual)
    {
        if (!expected.SequenceEqual(actual))
            throw new InvalidOperationException($"Expected [{string.Join(", ", expected)}] but got [{string.Join(", ", actual)}].");
    }

    private static async Task ThrowsAsync<T>(Func<Task> action) where T : Exception
    {
        try
        {
            await action();
        }
        catch (T)
        {
            return;
        }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
