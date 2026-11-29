// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.IO;
using System.Text;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Services;
using LocalNetworkScanner.Core.Utilities;
using LocalNetworkScanner.Wpf.Infrastructure;
using LocalNetworkScanner.Wpf.Services;

namespace LocalNetworkScanner.Wpf.ViewModels;

/// <summary>A read-only comparison. It does not hold the live scan or any network services.</summary>
public sealed class ScanComparisonViewModel : ObservableObject
{
    private readonly InventoryExportSession _sources;

    public ScanComparisonViewModel() : this(new InventoryExportSession()) { }

    internal ScanComparisonViewModel(InventoryExportSession sources) => _sources = sources;

    private CancellationTokenSource? _operation;
    private string _beforePath = string.Empty;
    private string _afterPath = string.Empty;
    private string _status = "Escolhe os inventários Antes e Depois.";
    private string? _errorSide;
    private int _filterIndex;
    private string _searchText = string.Empty;
    private DeviceSearchQuery _query = new(string.Empty);
    private readonly VisibleRows _visible = [];
    private CompositeFormat _visibleCountFormat = CreateVisibleCountFormat();
    private ComparisonDisplayRow? _selectedRow;
    private ComparisonDisplayRow[] _allRows = [];
    private ScanStamp? _beforeStamp;
    private ScanStamp? _afterStamp;

    public ScanComparisonResult? Result { get; private set; }
    public IReadOnlyList<ComparisonDisplayRow> Rows => _visible;
    public bool IsBusy => _operation is not null;
    public bool CanChoose => !IsBusy;
    public bool CanCompare => CanChoose && BeforePath.Length > 0 && AfterPath.Length > 0;
    public bool IsFilterEmpty => Result is not null && Rows.Count == 0;
    public string EmptyMessage => _query.IsEmpty ? L("Nenhum dispositivo nesta categoria.")
        : L("Nenhum dispositivo corresponde à pesquisa nesta categoria.");
    public string VisibleCountDescription => Result is null ? string.Empty
        : string.Format(LocalizationService.CurrentCulture, _visibleCountFormat, Rows.Count, _allRows.Length);

    private static CompositeFormat CreateVisibleCountFormat() => CompositeFormat.Parse(L("Visíveis: {0:N0} de {1:N0}"));
    public bool HasSearchText => _searchText.Length != 0;
    public string SearchText
    {
        get => _searchText;
        set
        {
            if (!SetProperty(ref _searchText, value ?? string.Empty))
                return;
            _query = new(_searchText);
            OnPropertyChanged(nameof(HasSearchText));
            RefreshRows();
        }
    }
    public int VisibleDifferenceCount { get; private set; }
    public bool CanExportCsv => !IsBusy && VisibleDifferenceCount > 0;
    public string ExportCsvLabel =>
        $"{L("Exportar diferenças visíveis para CSV, pela ordem da grelha")} ({VisibleDifferenceCount:N0})";
    public string BeforePath => _beforePath;
    public string AfterPath => _afterPath;
    public string BeforeCaption => Caption(BeforePath, _beforeStamp);
    public string AfterCaption => Caption(AfterPath, _afterStamp);
    public string Status => _errorSide is null ? L(_status) : $"{L(_errorSide)}: {L(_status)}";
    public string Warnings
    {
        get
        {
            if (Result is null || _beforeStamp is not { } before || _afterStamp is not { } after)
                return string.Empty;
            List<string> warnings = [];
            if (before.IsPartial || after.IsPartial)
                warnings.Add(L("Um dos scans é parcial. Podem faltar dispositivos ou serviços."));
            if (!Result.SameNetworkCidr || !string.Equals(before.InterfaceName, after.InterfaceName, StringComparison.OrdinalIgnoreCase))
                warnings.Add(L("A rede ou a interface registada é diferente. Os inventários podem não abranger os mesmos dispositivos."));
            if (Result.DifferentKnownSsids)
                warnings.Add(L("Os nomes das redes Wi-Fi são diferentes. A comparação só associa dispositivos por MAC global único."));
            if (before.CompletedAt > after.CompletedAt)
                warnings.Add(L("O scan Antes terminou depois do scan Depois. Foi mantida a ordem escolhida."));
            if (Result.HasDuplicateMacs)
                warnings.Add(L("Há MACs repetidos. Esses endereços não identificam um único dispositivo."));
            if (_allRows.Any(row => row.Entry.Match == ComparisonMatch.SameIp))
                warnings.Add(L("Um IP igual é apenas um indício de identidade: o endereço pode ter sido reutilizado."));
            return string.Join(Environment.NewLine, warnings);
        }
    }

    public string Summary => Result is null ? string.Empty : string.Join("   ·   ",
        Enum.GetValues<ComparisonStatus>().Select(status =>
            $"{ComparisonDisplayRow.StatusText(status)}: {_allRows.Count(row => row.Entry.Status == status):N0}"));

    public int FilterIndex
    {
        get => _filterIndex;
        set
        {
            if (value >= 0 && SetProperty(ref _filterIndex, value))
                RefreshRows();
        }
    }

    public ComparisonDisplayRow? SelectedRow
    {
        get => _selectedRow;
        set
        {
            if (SetProperty(ref _selectedRow, value))
                OnPropertyChanged(nameof(Details));
        }
    }

    public IReadOnlyList<ComparisonDisplayChange> Details => SelectedRow?.GetDetails() ?? [];

    public void SelectFile(bool before, string path)
    {
        if (IsBusy || string.IsNullOrWhiteSpace(path) ||
            string.Equals(before ? _beforePath : _afterPath, path, StringComparison.Ordinal))
            return;
        if (before)
            _beforePath = path;
        else
            _afterPath = path;
        ClearResult();
        _status = CanCompare ? "Pronto a comparar." : "Escolhe os inventários Antes e Depois.";
        OnAllPropertiesChanged();
    }

    public async Task CompareFilesAsync(string beforePath, string afterPath, CancellationToken cancellationToken = default)
    {
        if (IsBusy)
            throw new InvalidOperationException("A comparison is already running.");
        _beforePath = beforePath;
        _afterPath = afterPath;
        ClearResult();
        using CancellationTokenSource reading = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _operation = reading;
        _status = "A ler e comparar os inventários…";
        OnAllPropertiesChanged();
        try
        {
            // Even path/attribute checks in the reader may be slow. All file access and CPU work stay off the UI.
            var data = await Task.Run(async () =>
            {
                ScanSnapshotReader reader = new();
                OfflineScanSnapshot before = await ReadSideAsync(reader, beforePath, "Antes", reading.Token).ConfigureAwait(false);
                OfflineScanSnapshot after = await ReadSideAsync(reader, afterPath, "Depois", reading.Token).ConfigureAwait(false);
                ScanComparisonResult result = new ScanComparisonService().Compare(before, after, reading.Token);
                return (Result: result, Before: ScanStamp.From(before.Result), After: ScanStamp.From(after.Result),
                    BeforeSource: before.Source, AfterSource: after.Source);
            }, reading.Token);
            reading.Token.ThrowIfCancellationRequested();
            Result = data.Result;
            (_sources.Before, _sources.After) = (data.BeforeSource, data.AfterSource);
            _beforeStamp = data.Before;
            _afterStamp = data.After;
            _allRows = [.. Result.Rows.Select(row => new ComparisonDisplayRow(row))];
            _filterIndex = 0;
            RefreshRows();
            _status = _allRows.Any(row => row.Entry.Status != ComparisonStatus.Unchanged)
                ? "Comparação concluída." : "Sem diferenças nos campos comparados.";
        }
        catch (OperationCanceledException)
        {
            _status = "Comparação cancelada.";
            throw;
        }
        catch (Exception exception)
        {
            _errorSide = exception.Data[nameof(ScanComparisonViewModel)] as string;
            _status = exception switch
            {
                InvalidDataException { Message: ScanSnapshotReader.LocalFileRequiredMessage or ScanSnapshotReader.LocalCopyRequiredMessage } =>
                    "Escolhe uma cópia do inventário num disco local, sem ligações simbólicas nem caminhos de rede.",
                InvalidDataException { Message: ScanSnapshotReader.InvalidLengthMessage } =>
                    "O ficheiro está vazio ou excede 32 MiB. Escolhe um inventário mais pequeno.",
                InvalidDataException { Message: ScanSnapshotReader.UnsupportedSchemaMessage } =>
                    "Escolhe um inventário JSON exportado com schema 8. Os relatórios de suporte não contêm a lista de dispositivos.",
                InvalidDataException => "O inventário está incompleto, contém dados incompatíveis ou excede os limites de leitura.",
                IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException =>
                    "Não foi possível ler o ficheiro. Confirma que existe num disco local e que tens permissão para o ler.",
                _ => "Não foi possível concluir a comparação."
            };
            throw;
        }
        finally
        {
            _operation = null;
            OnAllPropertiesChanged();
        }
    }

    private static async Task<OfflineScanSnapshot> ReadSideAsync(ScanSnapshotReader reader, string path, string side, CancellationToken token)
    {
        try
        {
            return await reader.ReadAsync(path, token).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            exception.Data[nameof(ScanComparisonViewModel)] = side;
            throw;
        }
    }

    public async Task ExportVisibleCsvAsync(IEnumerable<ComparisonDisplayRow> gridRows, Func<string?> chooseDestination,
        CancellationToken cancellationToken = default)
    {
        if (!CanExportCsv)
            return;
        ArgumentNullException.ThrowIfNull(gridRows);
        ArgumentNullException.ThrowIfNull(chooseDestination);
        // The DataGrid's ItemCollection includes off-screen rows, honours column sorting and excludes filtered rows.
        // Snapshot before opening the picker; never export the shortened strings from the detail preview.
        DeviceComparisonRow[] differences = [.. gridRows.Select(row => row.Entry)
            .Where(entry => entry.Status != ComparisonStatus.Unchanged)];
        if (differences.Length == 0)
            return;

        using CancellationTokenSource writing = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _operation = writing;
        OnAllPropertiesChanged();
        try
        {
            writing.Token.ThrowIfCancellationRequested();
            using InventoryExportLease? lease = await _sources.ChooseAsync(chooseDestination, writing.Token);
            if (lease is null)
                return;
            string destination = lease.DestinationPath;
            if (!string.Equals(Path.GetExtension(destination), ".csv", StringComparison.OrdinalIgnoreCase))
            {
                _status = "Escolhe um ficheiro de destino com a extensão .csv.";
                return;
            }
            _status = "A exportar as diferenças visíveis…";
            OnPropertyChanged(nameof(Status));
            await Task.Run(() => new ExportService().ExportComparisonCsvAsync(differences, destination, writing.Token), writing.Token);
            _status = "Diferenças guardadas em CSV.";
        }
        catch (InventoryExportProtectionException exception)
        {
            _status = exception.IsSameFile ? "Escolhe um destino diferente dos inventários JSON abertos." : InventoryExportSession.CannotVerify;
        }
        catch (OperationCanceledException)
        {
            _status = "Exportação CSV cancelada.";
            throw;
        }
        catch (Exception exception) when (IsExportError(exception))
        {
            _status = "Não foi possível guardar o CSV. Confirma o destino e a permissão de escrita.";
            throw;
        }
        finally
        {
            _operation = null;
            OnAllPropertiesChanged();
        }
    }

    internal static bool IsExportError(Exception exception) => exception is IOException or UnauthorizedAccessException
        or ArgumentException or InvalidOperationException or NotSupportedException or System.Security.SecurityException
        or System.Runtime.InteropServices.ExternalException;

    public void Cancel() => _operation?.Cancel();

    internal void CloseComparison()
    {
        Cancel();
        (_sources.Before, _sources.After) = (null, null);
    }

    public void RefreshLanguage()
    {
        _visibleCountFormat = CreateVisibleCountFormat();
        foreach (ComparisonDisplayRow row in Rows)
            row.RefreshLanguage();
        OnAllPropertiesChanged();
    }

    private void RefreshRows()
    {
        bool InCategory(ComparisonStatus status) => FilterIndex switch
        {
            1 => true,
            2 => status == ComparisonStatus.Appeared,
            3 => status == ComparisonStatus.Disappeared,
            4 => status == ComparisonStatus.Changed,
            5 => status == ComparisonStatus.Unchanged,
            _ => status != ComparisonStatus.Unchanged
        };
        ComparisonDisplayRow? previous = SelectedRow;
        _visible.Replace(_allRows.Where(row => InCategory(row.Entry.Status) && (_query.IsEmpty || row.Matches(_query))));
        VisibleDifferenceCount = Rows.Count(row => row.Entry.Status != ComparisonStatus.Unchanged);
        OnPropertyChanged(nameof(IsFilterEmpty));
        OnPropertyChanged(nameof(EmptyMessage));
        OnPropertyChanged(nameof(VisibleCountDescription));
        OnPropertyChanged(nameof(VisibleDifferenceCount));
        OnPropertyChanged(nameof(CanExportCsv));
        OnPropertyChanged(nameof(ExportCsvLabel));
        SelectedRow = previous is not null && Rows.Contains(previous) ? previous : Rows.Count > 0 ? Rows[0] : null;
    }

    // Replacing ItemsSource makes DataGrid discard the user's column sort. Keep it stable and
    // notify just once, even when a query matches thousands of devices.
    private sealed class VisibleRows : ObservableCollection<ComparisonDisplayRow>
    {
        public void Replace(IEnumerable<ComparisonDisplayRow> rows)
        {
            CheckReentrancy();
            Items.Clear();
            foreach (ComparisonDisplayRow row in rows)
                Items.Add(row);
            OnPropertyChanged(new(nameof(Count)));
            OnPropertyChanged(new("Item[]"));
            OnCollectionChanged(new(NotifyCollectionChangedAction.Reset));
        }
    }

    private void ClearResult()
    {
        (_sources.Before, _sources.After) = (null, null);
        Result = null;
        _errorSide = null;
        _beforeStamp = _afterStamp = null;
        _allRows = [];
        _visible.Replace([]);
        _searchText = string.Empty;
        _query = new(string.Empty);
        VisibleDifferenceCount = 0;
        SelectedRow = null;
    }

    private static string Caption(string path, ScanStamp? stamp) => path.Length == 0 ? L("Nenhum ficheiro escolhido") :
        stamp is null ? Preview(Path.GetFileName(path)) :
        $"{Preview(Path.GetFileName(path))} · {stamp.CompletedAt.ToLocalTime():g} · {Preview(stamp.InterfaceName)} · {stamp.NetworkCidr}" +
        (stamp.IsPartial ? $" · {L("Resultado parcial")}" : string.Empty);

    // The engine compares complete values. Bound WPF layout work for data supplied by report files.
    internal static string Preview(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "—";
        if (value.Length > 512)
        {
            int head = char.IsHighSurrogate(value[383]) ? 383 : 384;
            int tail = char.IsLowSurrogate(value[^120]) ? 119 : 120;
            value = string.Concat(value.AsSpan(0, head), " … ", value.AsSpan(value.Length - tail));
        }
        if (!value.Any(char.IsControl))
            return value;
        return string.Create(value.Length, value, static (target, source) =>
        {
            for (int i = 0; i < target.Length; i++)
                target[i] = char.IsControl(source[i]) ? ' ' : source[i];
        });
    }

    private sealed record ScanStamp(string InterfaceName, string NetworkCidr, DateTimeOffset CompletedAt, bool IsPartial)
    {
        public static ScanStamp From(NetworkScanResult scan) =>
            new(scan.NetworkInterface.Name, scan.NetworkInterface.NetworkCidr, scan.CompletedAt, scan.IsPartial);
    }

    internal static string L(string source) => LocalizationService.TranslateExact(source);
}

public sealed class ComparisonDisplayRow(DeviceComparisonRow entry) : ObservableObject
{
    public DeviceComparisonRow Entry { get; } = entry;
    public string Status => StatusText(Entry.Status);
    public string Name => ScanComparisonViewModel.Preview((Entry.After ?? Entry.Before)?.IdentityDisplay);
    public string BeforeIp { get; } = entry.Before?.IpAddressText ?? "—";
    public string AfterIp { get; } = entry.After?.IpAddressText ?? "—";
    public long BeforeIpSortKey { get; } = entry.Before is { } before ? IpAddressHelper.ToUInt32(before.IpAddress) : -1L;
    public long AfterIpSortKey { get; } = entry.After is { } after ? IpAddressHelper.ToUInt32(after.IpAddress) : -1L;
    private readonly string? _beforeMac = Normalize(entry.Before?.MacAddress);
    private readonly string? _afterMac = Normalize(entry.After?.MacAddress);

    internal bool Matches(DeviceSearchQuery query) => query.MatchesAll(MatchesTerm);

    private bool MatchesTerm(string term, string? mac) =>
        (mac is not null && (mac == _beforeMac || mac == _afterMac)) ||
        InObservation(Entry.Before, BeforeIp, term) || InObservation(Entry.After, AfterIp, term);

    private static bool InObservation(NetworkDevice? device, string ip, string term) => device is not null &&
        (Contains(ip, term) || Contains(device.MacAddress, term) || Contains(device.Alias, term) ||
        Contains(device.Hostname, term) || Contains(device.FriendlyName, term) || Contains(device.NetBiosName, term) ||
        Contains(device.Manufacturer, term) || Contains(device.Model, term));

    private static bool Contains(string? value, string term) => value?.Contains(term, StringComparison.OrdinalIgnoreCase) == true;
    private static string? Normalize(string? mac) => MacAddressService.TryNormalizeDeviceAddress(mac, out string value) ? value : null;
    public string Match => ScanComparisonViewModel.L(Entry.Match switch
    {
        ComparisonMatch.UniqueMac => "MAC único",
        ComparisonMatch.LocalMac => "MAC local único",
        ComparisonMatch.SameIp => "Só IP (indício)",
        _ => "Sem associação"
    });

    internal static string StatusText(ComparisonStatus status) => ScanComparisonViewModel.L(status switch
    {
        ComparisonStatus.Appeared => "Apareceram",
        ComparisonStatus.Disappeared => "Desapareceram",
        ComparisonStatus.Changed => "Mudaram",
        _ => "Sem alteração"
    });

    internal void RefreshLanguage() => OnAllPropertiesChanged();

    internal IReadOnlyList<ComparisonDisplayChange> GetDetails()
    {
        if (Entry.Changes.Count > 0)
            return Entry.Changes.Select(change => new ComparisonDisplayChange(FieldLabel(change.Field),
                change.Before ?? "—", change.After ?? "—")).ToArray();
        // With only one observation (or no changes), show useful identifiers without inventing any changes.
        return
        [
            new("IP", BeforeIp, AfterIp),
            new("MAC", Entry.Before?.MacDisplay ?? "—", Entry.After?.MacDisplay ?? "—"),
            new(FieldLabel(ComparisonField.Hostname), Entry.Before?.HostnameDisplay ?? "—", Entry.After?.HostnameDisplay ?? "—"),
            new(FieldLabel(ComparisonField.Manufacturer), Entry.Before?.Manufacturer ?? "—", Entry.After?.Manufacturer ?? "—"),
            new(FieldLabel(ComparisonField.Model), Entry.Before?.Model ?? "—", Entry.After?.Model ?? "—")
        ];
    }

    private static string FieldLabel(ComparisonField field) => ScanComparisonViewModel.L(field switch
    {
        ComparisonField.IpAddress => "IP",
        ComparisonField.MacAddress => "MAC",
        ComparisonField.Hostname => "Hostname",
        ComparisonField.FriendlyName => "Nome amigável",
        ComparisonField.Manufacturer => "Fabricante",
        ComparisonField.Model => "Modelo",
        ComparisonField.SerialNumber => "Número de série",
        ComparisonField.Firmware => "Firmware",
        ComparisonField.DeviceType => "Tipo de dispositivo",
        ComparisonField.VlanId => "VLAN",
        ComparisonField.PortsAndServices => "Portas e serviços observados",
        ComparisonField.MdnsNames => "Nomes mDNS",
        ComparisonField.MdnsServices => "Serviços mDNS",
        ComparisonField.SwitchAddress => "IP do switch observado",
        ComparisonField.SwitchName => "Nome do switch observado",
        ComparisonField.SwitchPort => "Porta do switch observada",
        ComparisonField.SwitchInterface => "Interface do switch observada",
        ComparisonField.WifiAccessPoint => "Ponto de acesso Wi-Fi registado",
        ComparisonField.WifiAccessPointMacAddress => "MAC do ponto de acesso Wi-Fi",
        _ => field.ToString()
    });
}

public sealed class ComparisonDisplayChange(string field, string before, string after)
{
    public string Field { get; } = field;
    public string Before { get; } = ScanComparisonViewModel.Preview(before);
    public string After { get; } = ScanComparisonViewModel.Preview(after);
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
