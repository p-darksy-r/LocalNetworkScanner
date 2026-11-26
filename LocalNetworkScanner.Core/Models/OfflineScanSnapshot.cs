// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

namespace LocalNetworkScanner.Core.Models;

/// <summary>Historical inventory and the actual graph stored alongside it.</summary>
public sealed record OfflineScanSnapshot(NetworkScanResult Result, NetworkMap TopologyMap);

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
