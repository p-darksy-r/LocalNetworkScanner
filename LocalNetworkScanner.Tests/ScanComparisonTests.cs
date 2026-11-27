// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Net;
using System.Net.NetworkInformation;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Services;

internal static class ScanComparisonTests
{
    private const string GlobalMac = "00:11:22:33:44:50";
    private const string OtherMac = "00:11:22:33:44:51";
    private const string LocalMac = "02:11:22:33:44:50";
    private static readonly DateTimeOffset ReferenceTime = new(2026, 7, 21, 10, 0, 0, TimeSpan.Zero);

    public static void MacBeforeIp()
    {
        NetworkDevice moved = Device("192.168.1.2", GlobalMac);
        NetworkDevice lost = Device("192.168.1.9", OtherMac);
        NetworkDevice arrived = Device("192.168.1.2", "00:11:22:33:44:52");
        NetworkDevice movedAfter = Device("192.168.1.9", "0011.2233.4450");
        ScanComparisonResult diff = Compare(Snapshot([moved, lost]), Snapshot([arrived, movedAfter]));
        Equal(3, diff.Rows.Count);
        DeviceComparisonRow changed = diff.Rows.Single(row => row.Status == ComparisonStatus.Changed);
        Equal(ComparisonMatch.UniqueMac, changed.Match);
        Equal(moved, changed.Before);
        Equal(movedAfter, changed.After);
        Equal(ComparisonField.IpAddress, changed.Changes.Single().Field);
        Equal(lost, diff.Rows.Single(row => row.Status == ComparisonStatus.Disappeared).Before);
        Equal(arrived, diff.Rows.Single(row => row.Status == ComparisonStatus.Appeared).After);

        // Pairing and presentation must not depend on the ordering of the exported devices.
        var shuffled = Compare(Snapshot([lost, moved]), Snapshot([movedAfter, arrived]));
        Equal(true, diff.Rows.Select(row => (row.Status, row.Before, row.After))
            .SequenceEqual(shuffled.Rows.Select(row => (row.Status, row.Before, row.After))));
    }

    public static void WeakIdentity()
    {
        NetworkDevice gainedMac = Device("192.168.1.22", null);
        NetworkDevice repeated = Device("192.168.1.3", LocalMac);
        NetworkDevice repeatedLost = Device("192.168.1.6", LocalMac);
        NetworkDevice invalid = Device("192.168.1.10", "FF:FF:FF:FF:FF:FF");
        var diff = Compare(Snapshot([gainedMac, repeatedLost, repeated, invalid]), Snapshot([
            Device("192.168.1.3", LocalMac), Device("192.168.1.22", GlobalMac),
            Device("192.168.1.11", "FF:FF:FF:FF:FF:FF")]));
        Equal(true, diff.HasDuplicateMacs);
        DeviceComparisonRow inferred = diff.Rows.Single(row => row.Before == gainedMac);
        Equal(ComparisonMatch.SameIp, inferred.Match);
        Equal(ComparisonStatus.Changed, inferred.Status);
        Equal(ComparisonField.MacAddress, inferred.Changes.Single().Field);
        Equal(null, inferred.Changes.Single().Before);
        var atOriginalIp = diff.Rows.Single(row => row.Before == repeated);
        Equal(ComparisonMatch.SameIp, atOriginalIp.Match);
        Equal(ComparisonStatus.Unchanged, atOriginalIp.Status);
        Equal(ComparisonStatus.Disappeared, diff.Rows.Single(row => row.Before == repeatedLost).Status);
        Equal(ComparisonStatus.Disappeared, diff.Rows.Single(row => row.Before == invalid).Status);
        Equal(1, diff.Rows.Count(row => row.Status == ComparisonStatus.Appeared));

        var local = Compare(Snapshot([Device("192.168.1.2", LocalMac)]), Snapshot([Device("192.168.1.3", LocalMac)]));
        Equal(ComparisonMatch.LocalMac, local.Rows.Single().Match);
        var noMac = Compare(Snapshot([Device("192.168.1.2", null)]), Snapshot([Device("192.168.1.2", null)]));
        Equal(ComparisonMatch.SameIp, noMac.Rows.Single().Match);
        Equal(ComparisonStatus.Unchanged, noMac.Rows.Single().Status);
    }

    public static void DifferentNetworks()
    {
        var before = Snapshot([
            Device("192.168.1.20", GlobalMac), Device("192.168.1.21", LocalMac), Device("192.168.1.22", null)]);
        // Overlapping prefixes keep the IPv4 addresses identical even though the report scopes differ.
        var after = Snapshot([
            Device("192.168.1.20", GlobalMac), Device("192.168.1.21", LocalMac), Device("192.168.1.22", null)],
            mask: "255.255.0.0");
        ScanComparisonResult diff = Compare(before, after);
        Equal(false, diff.SameNetworkCidr);
        Equal(ComparisonMatch.UniqueMac, diff.Rows.Single(row => row.Status == ComparisonStatus.Unchanged).Match);
        Equal(2, diff.Rows.Count(row => row.Status == ComparisonStatus.Appeared));
        Equal(2, diff.Rows.Count(row => row.Status == ComparisonStatus.Disappeared));

        OfflineScanSnapshot sameCidr = Snapshot([.. after.Result.Devices]);
        before.Result.NetworkInterface.Ssid = "Office";
        sameCidr.Result.NetworkInterface.Ssid = "office"; // SSIDs are case-sensitive.
        ScanComparisonResult differentWifi = Compare(before, sameCidr);
        Equal(true, differentWifi.SameNetworkCidr);
        Equal(true, differentWifi.DifferentKnownSsids);
        Equal(ComparisonMatch.UniqueMac, differentWifi.Rows.Single(row => row.Status == ComparisonStatus.Unchanged).Match);
        Equal(2, differentWifi.Rows.Count(row => row.Status == ComparisonStatus.Appeared));
        Equal(2, differentWifi.Rows.Count(row => row.Status == ComparisonStatus.Disappeared));

        sameCidr.Result.NetworkInterface.Ssid = "Office";
        before.Result.NetworkInterface.Bssid = "02:00:00:00:00:01";
        sameCidr.Result.NetworkInterface.Bssid = "02:00:00:00:00:02";
        ScanComparisonResult roaming = Compare(before, sameCidr);
        Equal(false, roaming.DifferentKnownSsids);
        Equal(3, roaming.Rows.Count(row => row.Status == ComparisonStatus.Unchanged));
        Equal(1, roaming.Rows.Count(row => row.Match == ComparisonMatch.LocalMac));
        Equal(1, roaming.Rows.Count(row => row.Match == ComparisonMatch.SameIp));
    }

    public static void StableEvidence()
    {
        NetworkDevice before = Device("192.168.1.20", GlobalMac);
        before.Ports = [Port(631, "ipp"), Port(443, "https")];
        before.MdnsNames = ["printer.local", "office.local"];
        before.ResponseTimeMs = 8;
        before.IsFavorite = true;
        before.Alias = "Friendly alias";
        before.Notes = "Notes only in the first file";
        NetworkDevice after = Device("192.168.1.20", "00-11-22-33-44-50");
        after.Ports = [Port(443, "HTTPS"), Port(631, "ipp")];
        after.MdnsNames = ["OFFICE.local.", "printer.local"];
        after.LastSeen = ReferenceTime.AddHours(1);
        after.ResponseTimeMs = 200;
        after.ReplyTtl = 64;
        after.WifiSignalDbm = -80;
        var diff = Compare(Snapshot([before]), Snapshot([after]));
        DeviceComparisonRow row = diff.Rows.Single();
        Equal(ComparisonStatus.Unchanged, row.Status);
        Equal(0, row.Changes.Count);
        Equal(631, before.Ports[0].Port);
        Equal("OFFICE.local.", after.MdnsNames[0]);

        // A shortened display preview must not hide changes beyond its first entries.
        before.Ports = [.. Enumerable.Range(1000, 80).Select(number => Port(number, "service"))];
        after.Ports = [.. Enumerable.Range(1000, 79).Select(number => Port(number, "service")), Port(1079, "changed")];
        DeviceFieldChange last = Compare(Snapshot([before]), Snapshot([after])).Rows.Single().Changes.Single();
        Equal(ComparisonField.PortsAndServices, last.Field);
        Equal("1079/tcp service", last.Before);
        Equal("1079/tcp changed", last.After);
    }

    public static void EmptyAndCancelled()
    {
        OfflineScanSnapshot empty = Snapshot([]);
        Equal(0, Compare(empty, empty).Rows.Count);
        OfflineScanSnapshot one = Snapshot([Device("192.168.1.4", null)]);
        Equal(ComparisonStatus.Appeared, Compare(empty, one).Rows.Single().Status);
        Equal(ComparisonStatus.Disappeared, Compare(one, empty).Rows.Single().Status);
        using CancellationTokenSource cancelled = new();
        cancelled.Cancel();
        try
        {
            _ = new ScanComparisonService().Compare(one, one, cancelled.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        throw new InvalidOperationException("Expected cancellation before returning a comparison result.");
    }

    public static async Task JsonRoundTripAsync()
    {
        using TemporaryTestFile first = new("before.json");
        using TemporaryTestFile second = new("after.json");
        NetworkDevice old = Device("192.168.1.4", GlobalMac);
        old.Hostname = "old-printer.local";
        old.Manufacturer = "QA vendor";
        old.Model = "Model A";
        old.Topology.VlanId = 4;
        old.Topology.SwitchAddress = "192.168.1.100";
        old.Topology.SwitchName = "QA switch";
        old.Topology.SwitchPort = 4;
        old.Topology.SwitchInterface = "Gi1/4";
        old.WifiAccessPoint = "QA AP 1";
        old.WifiAccessPointMacAddress = "00:11:22:33:44:60";
        old.Ports = [Port(631, "ipp")];
        old.MdnsServices = [new() { InstanceName = "QA._ipp._tcp.local", ServiceType = "_ipp._tcp.local", EvidenceSource = "fixture" }];
        NetworkDevice current = Device("192.168.1.7", GlobalMac);
        current.Hostname = "new-printer.local";
        current.Manufacturer = "QA vendor";
        current.Model = "Model B";
        current.Topology.VlanId = 7;
        current.Topology.SwitchAddress = "192.168.1.101";
        current.Topology.SwitchName = "QA switch";
        current.Topology.SwitchPort = 7;
        current.Topology.SwitchInterface = "Gi1/7";
        current.WifiAccessPoint = "QA AP 2";
        current.WifiAccessPointMacAddress = "0011.2233.4460";
        current.Ports = [Port(631, "custom-print")];
        ExportService exporter = new();
        await exporter.ExportJsonAsync(Snapshot([old, Device("192.168.1.2", OtherMac)]).Result, first.Path);
        await exporter.ExportJsonAsync(Snapshot([current, Device("192.168.1.2", LocalMac)], partial: true).Result, second.Path);
        ScanSnapshotReader reader = new();
        OfflineScanSnapshot before = await reader.ReadAsync(first.Path);
        OfflineScanSnapshot after = await reader.ReadAsync(second.Path);
        ScanComparisonResult diff = Compare(before, after);
        Equal(1, diff.Rows.Count(row => row.Status == ComparisonStatus.Appeared));
        Equal(1, diff.Rows.Count(row => row.Status == ComparisonStatus.Disappeared));
        DeviceComparisonRow changed = diff.Rows.Single(row => row.Status == ComparisonStatus.Changed);
        var fields = changed.Changes.ToDictionary(change => change.Field);
        Equal(("192.168.1.4", "192.168.1.7"), (fields[ComparisonField.IpAddress].Before, fields[ComparisonField.IpAddress].After));
        Equal(("old-printer.local", "new-printer.local"), (fields[ComparisonField.Hostname].Before, fields[ComparisonField.Hostname].After));
        Equal(("Model A", "Model B"), (fields[ComparisonField.Model].Before, fields[ComparisonField.Model].After));
        Equal(("4", "7"), (fields[ComparisonField.VlanId].Before, fields[ComparisonField.VlanId].After));
        Equal(("4", "7"), (fields[ComparisonField.SwitchPort].Before, fields[ComparisonField.SwitchPort].After));
        Equal(("Gi1/4", "Gi1/7"), (fields[ComparisonField.SwitchInterface].Before, fields[ComparisonField.SwitchInterface].After));
        Equal(("192.168.1.100", "192.168.1.101"), (fields[ComparisonField.SwitchAddress].Before, fields[ComparisonField.SwitchAddress].After));
        Equal(("QA AP 1", "QA AP 2"), (fields[ComparisonField.WifiAccessPoint].Before, fields[ComparisonField.WifiAccessPoint].After));
        Equal(false, fields.ContainsKey(ComparisonField.WifiAccessPointMacAddress));
        Equal(false, fields.ContainsKey(ComparisonField.SwitchName));
        Equal(true, fields[ComparisonField.PortsAndServices].Before?.Contains("ipp", StringComparison.OrdinalIgnoreCase));
        Equal(true, fields[ComparisonField.PortsAndServices].After?.Contains("custom-print", StringComparison.OrdinalIgnoreCase));
        Equal(true, fields[ComparisonField.MdnsServices].Before?.Contains("_ipp._tcp", StringComparison.OrdinalIgnoreCase));
        Equal(null, fields[ComparisonField.MdnsServices].After);
        Equal(false, fields.ContainsKey(ComparisonField.Manufacturer));
        DeviceFieldChange reverseIp = Compare(after, before).Rows.Single(row => row.Status == ComparisonStatus.Changed)
            .Changes.Single(field => field.Field == ComparisonField.IpAddress);
        Equal("192.168.1.7", reverseIp.Before);
        Equal("192.168.1.4", reverseIp.After);
    }

    private static ScanComparisonResult Compare(OfflineScanSnapshot a, OfflineScanSnapshot b) =>
        new ScanComparisonService().Compare(a, b);

    private static OfflineScanSnapshot Snapshot(NetworkDevice[] devices, string mask = "255.255.255.0", bool partial = false)
    {
        LocalNetworkInterface adapter = new()
        {
            Id = "qa-ethernet",
            Name = "QA Ethernet",
            Description = "Fixture",
            IpAddress = IPAddress.Parse("192.168.1.1"),
            SubnetMask = IPAddress.Parse(mask),
            MacAddress = "02:00:00:00:00:01",
            InterfaceType = NetworkInterfaceType.Ethernet
        };
        NetworkScanResult result = new()
        {
            NetworkInterface = adapter,
            Devices = devices,
            StartedAt = ReferenceTime.AddSeconds(-1),
            CompletedAt = ReferenceTime,
            AddressesScanned = 32,
            IsPartial = partial
        };
        return new OfflineScanSnapshot(result, new NetworkTopologyMapService().Build(result));
    }

    private static NetworkDevice Device(string ip, string? mac) => new()
    {
        IpAddress = IPAddress.Parse(ip),
        MacAddress = mac,
        Hostname = "shared-name.local",
        IsOnline = true,
        FirstSeen = ReferenceTime,
        LastSeen = ReferenceTime
    };

    private static PortScanResult Port(int number, string service) => new() { Port = number, ServiceName = service };

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected '{expected}' but got '{actual}'.");
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
