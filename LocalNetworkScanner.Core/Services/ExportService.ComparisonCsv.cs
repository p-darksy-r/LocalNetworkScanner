// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Text;
using LocalNetworkScanner.Core.Models;

namespace LocalNetworkScanner.Core.Services;

public sealed partial class ExportService
{
    /// <summary>
    /// Writes only the supplied differences, in view order. An empty selection leaves the destination untouched.
    /// For collection changes, the Before/After cells contain all removed/added observations, not UI previews.
    /// </summary>
    public async Task ExportComparisonCsvAsync(
        IReadOnlyList<DeviceComparisonRow> orderedRows,
        string path,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(orderedRows);
        cancellationToken.ThrowIfCancellationRequested();
        if (!orderedRows.Any(IsDifference))
            return;

        using AtomicExportDestination destination = new(path, cancellationToken);
        FileStreamOptions options = new()
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous
        };
        await using (StreamWriter writer = new(destination.TemporaryPath, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), options))
        {
            const string header = "Status;Match;NameBefore;NameAfter;IpBefore;IpAfter;MacBefore;MacAfter;Field;Before;After";
            await writer.WriteLineAsync(header.AsMemory(), cancellationToken);
            foreach (DeviceComparisonRow row in orderedRows)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!IsDifference(row))
                    continue;

                string?[] identity = [row.Status.ToString(), row.Match.ToString(), row.Before?.IdentityDisplay,
                    row.After?.IdentityDisplay, row.Before?.IpAddressText, row.After?.IpAddressText,
                    row.Before?.MacAddress, row.After?.MacAddress];
                string prefix = string.Join(';', identity.Select(value => EscapeCsv(value ?? string.Empty))) + ";";
                if (row.Status is ComparisonStatus.Appeared or ComparisonStatus.Disappeared)
                {
                    bool appeared = row.Status == ComparisonStatus.Appeared;
                    await WriteChangeAsync("Presence", appeared ? [] : ["Observed"], appeared ? ["Observed"] : []);
                    continue;
                }

                if (row.Before is not { } previous || row.After is not { } current)
                    throw new ArgumentException("A changed device requires both observations.", nameof(orderedRows));
                foreach (DeviceFieldChange change in row.Changes)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var sets = ScanComparisonService.GetSetDifferences(change.Field, previous, current, cancellationToken);
                    await WriteChangeAsync(change.Field.ToString(),
                        sets?.Removed ?? [change.Before ?? string.Empty], sets?.Added ?? [change.After ?? string.Empty]);
                }

                async Task WriteChangeAsync(string field, IEnumerable<string> before, IEnumerable<string> after)
                {
                    await writer.WriteAsync(prefix.AsMemory(), cancellationToken);
                    await writer.WriteAsync(EscapeCsv(field).AsMemory(), cancellationToken);
                    await writer.WriteAsync(";".AsMemory(), cancellationToken);
                    await WriteComparisonCellAsync(writer, before, cancellationToken);
                    await writer.WriteAsync(";".AsMemory(), cancellationToken);
                    await WriteComparisonCellAsync(writer, after, cancellationToken);
                    await writer.WriteLineAsync(ReadOnlyMemory<char>.Empty, cancellationToken);
                }
            }
        }
        destination.Commit(cancellationToken);

        static bool IsDifference(DeviceComparisonRow row) => row.Status is ComparisonStatus.Appeared or ComparisonStatus.Disappeared ||
            (row.Status == ComparisonStatus.Changed && row.Changes.Count > 0);
    }

    private static async Task WriteComparisonCellAsync(StreamWriter writer, IEnumerable<string> entries, CancellationToken token)
    {
        await writer.WriteAsync("\"".AsMemory(), token);
        bool first = true;
        foreach (string entry in entries)
        {
            if (!first)
                await writer.WriteAsync(Environment.NewLine.AsMemory(), token);
            await writer.WriteAsync(EscapeCsvContent(entry, atStartOfCell: first).AsMemory(), token);
            first = false;
        }
        await writer.WriteAsync("\"".AsMemory(), token);
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
