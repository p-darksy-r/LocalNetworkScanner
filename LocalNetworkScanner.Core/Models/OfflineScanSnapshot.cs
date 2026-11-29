// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using LocalNetworkScanner.Core.Services;

namespace LocalNetworkScanner.Core.Models;

/// <summary>Historical inventory and the actual graph stored alongside it.</summary>
public sealed record OfflineScanSnapshot(NetworkScanResult Result, NetworkMap TopologyMap)
{
    // In-memory only; model fixtures and exports need not have an associated file.
    [System.Text.Json.Serialization.JsonIgnore]
    public InventoryFileSource? Source { get; init; }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
