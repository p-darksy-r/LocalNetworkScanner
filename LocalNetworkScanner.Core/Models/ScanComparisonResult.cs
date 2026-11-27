// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

namespace LocalNetworkScanner.Core.Models;

public enum ComparisonStatus { Appeared, Disappeared, Changed, Unchanged }
public enum ComparisonMatch { None, UniqueMac, LocalMac, SameIp }

public enum ComparisonField
{
    IpAddress,
    MacAddress,
    Hostname,
    FriendlyName,
    Manufacturer,
    Model,
    SerialNumber,
    Firmware,
    DeviceType,
    VlanId,
    PortsAndServices,
    MdnsNames,
    MdnsServices,
    SwitchAddress,
    SwitchName,
    SwitchPort,
    SwitchInterface,
    WifiAccessPoint,
    WifiAccessPointMacAddress
}

/// <summary>For sets of observations, Before and After show only removals and additions respectively.</summary>
public sealed record DeviceFieldChange(ComparisonField Field, string? Before, string? After);

public sealed record DeviceComparisonRow(
    ComparisonStatus Status,
    ComparisonMatch Match,
    NetworkDevice? Before,
    NetworkDevice? After,
    IReadOnlyList<DeviceFieldChange> Changes);

public sealed record ScanComparisonResult(
    IReadOnlyList<DeviceComparisonRow> Rows,
    bool SameNetworkCidr,
    bool HasDuplicateMacs,
    bool DifferentKnownSsids);

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
