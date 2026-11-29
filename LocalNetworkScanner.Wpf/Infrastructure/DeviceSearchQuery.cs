// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using LocalNetworkScanner.Core.Services;

namespace LocalNetworkScanner.Wpf.Infrastructure;

internal sealed class DeviceSearchQuery
{
    private readonly (string Text, string? NormalizedMac)[] _terms;

    public DeviceSearchQuery(string query)
    {
        _terms = query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
            .Select(term => (term, MacAddressService.TryNormalizeDeviceAddress(term, out string mac) ? mac : null))
            .ToArray();
    }

    public bool IsEmpty => _terms.Length == 0;

    public bool MatchesAll(Func<string, string?, bool> matchesTerm)
    {
        foreach ((string text, string? normalizedMac) in _terms)
            if (!matchesTerm(text, normalizedMac))
                return false;
        return true;
    }

    public bool Matches(string searchable, string? macAddress, Func<string, bool>? matchesAdditionalField = null)
    {
        foreach ((string text, string? normalizedMac) in _terms)
        {
            if (searchable.Contains(text, StringComparison.CurrentCultureIgnoreCase))
                continue;

            if (normalizedMac is not null &&
                MacAddressService.TryNormalizeDeviceAddress(macAddress, out string deviceMac) &&
                string.Equals(normalizedMac, deviceMac, StringComparison.Ordinal))
                continue;

            if (matchesAdditionalField?.Invoke(text) != true)
                return false;
        }
        return true;
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
