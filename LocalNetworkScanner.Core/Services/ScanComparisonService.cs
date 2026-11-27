// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Utilities;

namespace LocalNetworkScanner.Core.Services;

/// <summary>Compares recorded observations only; neither inventory nor its history is modified.</summary>
public sealed class ScanComparisonService
{
    private const int MaxPreviewEntries = 32;
    private const int MaxEntryLength = 512;
    private static readonly StringComparer TextComparer = StringComparer.OrdinalIgnoreCase;

    public ScanComparisonResult Compare(
        OfflineScanSnapshot before,
        OfflineScanSnapshot after,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);
        cancellationToken.ThrowIfCancellationRequested();
        LocalNetworkInterface previousAdapter = before.Result.NetworkInterface;
        LocalNetworkInterface currentAdapter = after.Result.NetworkInterface;
        bool sameCidr = previousAdapter.NetworkCidr == currentAdapter.NetworkCidr;
        // SSIDs are case-sensitive. Unlike BSSIDs, a different known SSID is evidence
        // against reusing an address-only identity across overlapping private networks.
        bool differentKnownSsids = !string.IsNullOrWhiteSpace(previousAdapter.Ssid) &&
            !string.IsNullOrWhiteSpace(currentAdapter.Ssid) &&
            !string.Equals(previousAdapter.Ssid, currentAdapter.Ssid, StringComparison.Ordinal);
        bool allowNetworkScopedMatch = sameCidr && !differentKnownSsids;
        Index previous = new(before.Result.Devices, cancellationToken);
        Index current = new(after.Result.Devices, cancellationToken);
        List<DeviceComparisonRow> rows = [];

        // Reserve every strong identity first; an address-only observation must never steal a DHCP mover.
        foreach (Entry old in previous.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (old.Mac is not { } mac || previous.ByMac[mac] is null ||
                !current.ByMac.TryGetValue(mac, out Entry? next) || next is null)
                continue;
            bool local = (byte.Parse(mac.AsSpan(0, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture) & 2) != 0;
            if (!local || allowNetworkScopedMatch)
                Pair(old, next, local ? ComparisonMatch.LocalMac : ComparisonMatch.UniqueMac);
        }

        foreach (Entry old in previous.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (old.Paired)
                continue;
            if (allowNetworkScopedMatch && previous.ByIp[old.Ip] is not null &&
                current.ByIp.TryGetValue(old.Ip, out Entry? next) && next is { Paired: false } &&
                (old.Mac is null || next.Mac is null || old.Mac == next.Mac))
            {
                Pair(old, next, ComparisonMatch.SameIp);
            }
            else
            {
                rows.Add(new(ComparisonStatus.Disappeared, ComparisonMatch.None, old.Device, null, []));
            }
        }
        foreach (Entry next in current.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!next.Paired)
                rows.Add(new(ComparisonStatus.Appeared, ComparisonMatch.None, null, next.Device, []));
        }
        var ordered = rows.OrderBy(row => IpAddressHelper.ToUInt32((row.After ?? row.Before!).IpAddress))
            .ThenBy(row => row.Status).ToArray();
        cancellationToken.ThrowIfCancellationRequested();
        return new(ordered, sameCidr, previous.HasDuplicateMacs || current.HasDuplicateMacs, differentKnownSsids);

        void Pair(Entry old, Entry next, ComparisonMatch match)
        {
            old.Paired = next.Paired = true;
            IReadOnlyList<DeviceFieldChange> changes = FindChanges(old, next, cancellationToken);
            rows.Add(new(changes.Count == 0 ? ComparisonStatus.Unchanged : ComparisonStatus.Changed,
                match, old.Device, next.Device, changes));
        }
    }

    private sealed class Entry(NetworkDevice device)
    {
        internal NetworkDevice Device { get; } = device;
        internal uint Ip { get; } = IpAddressHelper.ToUInt32(device.IpAddress);
        internal string? Mac { get; } = MacAddressService.TryNormalizeDeviceAddress(device.MacAddress, out string mac)
            ? mac : null;
        internal bool Paired { get; set; }
    }

    private sealed class Index
    {
        internal List<Entry> Entries { get; } = [];
        internal Dictionary<uint, Entry?> ByIp { get; } = [];
        internal Dictionary<string, Entry?> ByMac { get; } = new(StringComparer.Ordinal);
        internal bool HasDuplicateMacs { get; }

        internal Index(IReadOnlyList<NetworkDevice> devices, CancellationToken token)
        {
            foreach (NetworkDevice device in devices)
            {
                token.ThrowIfCancellationRequested();
                Entry entry = new(device);
                Entries.Add(entry);
                if (!ByIp.TryAdd(entry.Ip, entry))
                    ByIp[entry.Ip] = null;
                if (entry.Mac is { } mac && !ByMac.TryAdd(mac, entry))
                {
                    ByMac[mac] = null;
                    HasDuplicateMacs = true;
                }
            }
        }
    }

    private static List<DeviceFieldChange> FindChanges(Entry old, Entry next, CancellationToken token)
    {
        NetworkDevice previous = old.Device;
        NetworkDevice current = next.Device;
        List<DeviceFieldChange> differences = [];
        AddText(ComparisonField.IpAddress, previous.IpAddressText, current.IpAddressText);
        AddText(ComparisonField.MacAddress, old.Mac, next.Mac);
        AddText(ComparisonField.Hostname, DnsName(previous.Hostname), DnsName(current.Hostname), TextComparer);
        AddText(ComparisonField.FriendlyName, previous.FriendlyName, current.FriendlyName);
        AddText(ComparisonField.Manufacturer, previous.Manufacturer, current.Manufacturer, TextComparer);
        AddText(ComparisonField.Model, previous.Model, current.Model);
        AddText(ComparisonField.SerialNumber, previous.SerialNumber, current.SerialNumber);
        AddText(ComparisonField.Firmware, previous.Firmware, current.Firmware);
        AddText(ComparisonField.DeviceType, previous.DeviceType, current.DeviceType);
        AddText(ComparisonField.VlanId, previous.Topology.VlanId?.ToString(CultureInfo.InvariantCulture),
            current.Topology.VlanId?.ToString(CultureInfo.InvariantCulture));
        // Recorded infrastructure observations, not proof of a physical cable path. PVID is not VLAN ID.
        AddText(ComparisonField.SwitchAddress, SwitchIp(previous.Topology.SwitchAddress), SwitchIp(current.Topology.SwitchAddress));
        AddText(ComparisonField.SwitchName, previous.Topology.SwitchName, current.Topology.SwitchName, TextComparer);
        AddText(ComparisonField.SwitchPort, previous.Topology.SwitchPort?.ToString(CultureInfo.InvariantCulture),
            current.Topology.SwitchPort?.ToString(CultureInfo.InvariantCulture));
        AddText(ComparisonField.SwitchInterface, previous.Topology.SwitchInterface, current.Topology.SwitchInterface, TextComparer);
        AddText(ComparisonField.WifiAccessPoint, AccessPoint(previous.WifiAccessPoint), AccessPoint(current.WifiAccessPoint));
        AddText(ComparisonField.WifiAccessPointMacAddress, Mac(previous.WifiAccessPointMacAddress), Mac(current.WifiAccessPointMacAddress));
        AddSet(ComparisonField.PortsAndServices);
        AddSet(ComparisonField.MdnsNames);
        AddSet(ComparisonField.MdnsServices);
        return differences;

        void AddText(ComparisonField field, string? left, string? right, StringComparer? comparer = null)
        {
            left = Clean(left);
            right = Clean(right);
            if (!(comparer ?? StringComparer.Ordinal).Equals(left, right))
                differences.Add(new(field, left, right));
        }

        void AddSet(ComparisonField field)
        {
            if (GetSetDifferences(field, previous, current, token) is not { } changes)
                return;
            string? removed = Preview(changes.Removed);
            string? added = Preview(changes.Added);
            if (removed is not null || added is not null)
                differences.Add(new(field, removed, added));
        }
    }

    // Keep one definition of an observation for both the bounded UI preview and the complete export.
    internal static (IEnumerable<string> Removed, IEnumerable<string> Added)? GetSetDifferences(
        ComparisonField field, NetworkDevice previous, NetworkDevice current, CancellationToken token)
    {
        (IEnumerable<string?>? left, IEnumerable<string?>? right) = field switch
        {
            ComparisonField.PortsAndServices => (previous.Ports.Select(Port), current.Ports.Select(Port)),
            ComparisonField.MdnsNames => (previous.MdnsNames.Select(DnsName), current.MdnsNames.Select(DnsName)),
            ComparisonField.MdnsServices => (previous.MdnsServices.Select(Service), current.MdnsServices.Select(Service)),
            _ => (null, null)
        };
        if (left is null || right is null)
            return null;

        SortedSet<string> a = Load(left);
        SortedSet<string> b = Load(right);
        return (Except(a, b), Except(b, a));

        IEnumerable<string> Except(SortedSet<string> source, SortedSet<string> exclude)
        {
            foreach (string value in source)
            {
                token.ThrowIfCancellationRequested();
                if (!exclude.Contains(value))
                    yield return value;
            }
        }

        SortedSet<string> Load(IEnumerable<string?> values)
        {
            SortedSet<string> set = new(TextComparer);
            foreach (string? value in values)
            {
                token.ThrowIfCancellationRequested();
                if (!string.IsNullOrEmpty(value))
                    set.Add(value);
            }
            return set;
        }
    }

    private static string? Preview(IEnumerable<string> differences)
    {
        List<string> first = [];
        int total = 0;
        foreach (string entry in differences)
        {
            if (total++ < MaxPreviewEntries)
                first.Add(entry.Length <= MaxEntryLength ? entry : string.Concat(entry.AsSpan(0, MaxEntryLength), "…"));
        }
        if (total > MaxPreviewEntries)
            first.Add(FormattableString.Invariant($"… (+{total - MaxPreviewEntries})"));
        return first.Count == 0 ? null : string.Join(Environment.NewLine, first);
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    private static string? DnsName(string? value) => Clean(value)?.TrimEnd('.');
    private static string? Mac(string? value) =>
        MacAddressService.TryNormalizeDeviceAddress(value, out string mac) ? mac : null;
    private static string? AccessPoint(string? value) => Mac(value) ?? Clean(value);
    private static string? SwitchIp(string? value) =>
        IPAddress.TryParse(Clean(value), out IPAddress? ip) && ip.AddressFamily == AddressFamily.InterNetwork
            ? ip.ToString() : null;

    private static string Port(PortScanResult port) =>
        FormattableString.Invariant($"{port.Port}/{port.Protocol.Trim().ToLowerInvariant()} {port.ServiceName.Trim()}").TrimEnd();

    private static string Service(MdnsServiceObservation service) =>
        string.Join(" · ", new[] { DnsName(service.InstanceName), DnsName(service.ServiceType),
            Clean(service.Transport), service.Port?.ToString(CultureInfo.InvariantCulture), Clean(service.Endpoint) }
            .Where(value => value is not null));
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
