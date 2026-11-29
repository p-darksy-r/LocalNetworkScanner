// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.ComponentModel;
using System.Globalization;
using System.IO;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Services;
using LocalNetworkScanner.Wpf.Infrastructure;

namespace LocalNetworkScanner.Wpf.ViewModels;

public sealed partial class MainViewModel
{
    private CancellationTokenSource? _snapshotCancellation;
    private string? _offlineSourcePath;
    private LiveScanView? _suspendedLiveView;

    public AsyncRelayCommand OpenSnapshotCommand { get; }
    public RelayCommand CloseSnapshotCommand { get; }
    public bool IsOfflineSnapshot => _offlineSourcePath is not null;
    public bool IsOpeningSnapshot => _snapshotCancellation is not null;
    public bool AllowLiveActions => !IsOfflineSnapshot && !IsOpeningSnapshot;
    public bool ShowOnboardingBanner => AllowLiveActions && IsOnboardingVisible;
    public string OfflineSnapshotSummary => !IsOfflineSnapshot || _lastResult is null ? string.Empty :
        $"{Path.GetFileName(_offlineSourcePath)} · {_lastResult.NetworkInterface.NetworkCidr} · {_lastResult.CompletedAt.ToLocalTime():g}" +
        (_lastResult.IsPartial ? $" · {L("Resultado parcial")}" : string.Empty);

    private bool CanOpenSnapshot() => !IsOpeningSnapshot && !IsScanning && !IsLoadingInterfaces &&
        !IsSavingDeviceMetadata && !UpdateOuiDatabaseCommand.IsExecuting &&
        !DeleteHistoryCommand.IsExecuting && !WakeOnLanCommand.IsExecuting;

    private void OnLiveOperationChanged(object? sender, EventArgs e) => OpenSnapshotCommand.RaiseCanExecuteChanged();

    private async Task ChooseSnapshotAsync()
    {
        string? path = _dialogs.ChooseSnapshotPath();
        if (path is null)
            return;

        try
        {
            await OpenSnapshotAsync(path);
        }
        catch (OperationCanceledException)
        {
            // The picker/import was cancelled or the window closed. Keep the previous view.
        }
        catch (Exception exception) when (exception is IOException or InvalidDataException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            string message = exception switch
            {
                InvalidDataException { Message: ScanSnapshotReader.LocalFileRequiredMessage or ScanSnapshotReader.LocalCopyRequiredMessage } =>
                    "Escolhe uma cópia do inventário num disco local, sem ligações simbólicas nem caminhos de rede.",
                InvalidDataException { Message: ScanSnapshotReader.InvalidLengthMessage } =>
                    "O ficheiro está vazio ou excede 32 MiB. Escolhe um inventário mais pequeno.",
                InvalidDataException { Message: ScanSnapshotReader.UnsupportedSchemaMessage } =>
                    "Escolhe um inventário JSON exportado com schema 8. Os relatórios de suporte não contêm a lista de dispositivos.",
                InvalidDataException =>
                    "O inventário está incompleto, contém dados incompatíveis ou excede os limites de leitura.",
                _ => "Não foi possível ler o ficheiro. Confirma que existe num disco local e que tens permissão para o ler."
            };
            _dialogs.ShowError("Não foi possível abrir o inventário", message);
        }
    }

    public async Task OpenSnapshotAsync(string path, CancellationToken cancellationToken = default)
    {
        if (!CanOpenSnapshot())
            throw new InvalidOperationException(L("Conclui a operação atual antes de abrir um inventário."));

        cancellationToken.ThrowIfCancellationRequested();
        using CancellationTokenSource reading = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _snapshotCancellation = reading;
        NotifySnapshotStateChanged();
        try
        {
            string fullPath = Path.GetFullPath(path);
            OfflineScanSnapshot snapshot = await new ScanSnapshotReader().ReadAsync(fullPath, reading.Token);
            reading.Token.ThrowIfCancellationRequested();
            ApplySnapshot(snapshot, fullPath);
        }
        finally
        {
            _snapshotCancellation = null;
            NotifySnapshotStateChanged();
        }
    }

    private void ApplySnapshot(OfflineScanSnapshot snapshot, string path)
    {
        // Do not copy the archived adapter/CIDR into live settings or run enrichment, history or metadata services.
        _suspendedLiveView ??= new LiveScanView(this);
        ClearResultsCore();
        SearchText = string.Empty;
        SelectedFilter = Filters[0];
        _offlineSourcePath = path;
        _lastResult = snapshot.Result;
        IsScanConfigurationExpanded = false;
        ReplaceDevices(snapshot.Result.Devices);
        TopologyMap = snapshot.TopologyMap;
        ScannedCount = snapshot.Result.AddressesScanned;
        RefreshSummaryCounts();
        TimeSpan duration = snapshot.Result.Duration;
        ElapsedText = duration.TotalDays >= 1 ? duration.ToString(@"d\.hh\:mm\:ss", CultureInfo.InvariantCulture) :
            duration.ToString(duration.TotalHours >= 1 ? @"hh\:mm\:ss" : @"mm\:ss", CultureInfo.InvariantCulture);
        LoadDiagnostics(snapshot.Result);
        ProgressPhase = "Inventário offline";
        StatusMessage = "Inventário aberto em modo de leitura. Não foi iniciada uma pesquisa de rede.";
    }

    private void CloseSnapshot()
    {
        if (!IsOfflineSnapshot || IsOpeningSnapshot || _suspendedLiveView is not { } liveView)
            return;

        ClearResultsCore();
        _offlineSourcePath = null;
        liveView.Restore(this);
        _suspendedLiveView = null;
        NotifySnapshotStateChanged();
    }

    private string? ChooseInventoryExportPath(string title, string defaultName, string filter) =>
        ChooseInventoryExportPath(() => _dialogs.ChooseExportPath(title, defaultName, filter));

    internal string? ChooseInventoryExportPath(Func<string?> pickPath, Action<string>? reportBlocked = null)
    {
        // SaveFileDialog runs a nested dispatcher loop. Protect both the archive the export started from and
        // any archive that became current while the picker was open. The output type alone isn't enough:
        // support reports and full inventories both have a .json extension.
        string? source = _offlineSourcePath;
        string? destination = pickPath();
        if (destination is null || (source is null && _offlineSourcePath is null))
            return destination;

        string fullPath = Path.GetFullPath(destination);
        if (!string.Equals(fullPath, source, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(fullPath, _offlineSourcePath, StringComparison.OrdinalIgnoreCase))
            return fullPath;

        const string message = "Escolhe um destino diferente do inventário JSON aberto. O ficheiro original não foi alterado.";
        StatusMessage = message;
        reportBlocked?.Invoke(message);
        return null;
    }

    // Keep the original rows, including draft metadata and partial results that may have no exportable result yet.
    // Only one live view is retained, even if the user opens several different archives.
    private sealed class LiveScanView(MainViewModel live)
    {
        public DeviceRowViewModel[] Rows { get; } = [.. live.Devices];
        private readonly NetworkScanResult? _result = live._lastResult;
        private readonly NetworkMap? _map = live.TopologyMap;
        private readonly DeviceRowViewModel? _device = live.SelectedDevice;
        private readonly NetworkMapNode? _node = live.SelectedTopologyNode;
        private readonly string _search = live.SearchText;
        private readonly string _filterKey = live.SelectedFilter.Key;
        private readonly SortDescription[] _sort = [.. live.DevicesView.SortDescriptions];
        private readonly DiagnosticRowViewModel[] _diagnostics = [.. live.Diagnostics];
        private readonly string[] _warnings = [.. live._warningSources];
        private readonly bool _settingsExpanded = live.IsScanConfigurationExpanded;
        private readonly string _status = live._statusMessage;
        private readonly string _phase = live._progressPhase;
        private readonly string _elapsed = live.ElapsedText;
        private readonly double _progress = live.ProgressPercentage;
        private readonly (int Scanned, int Online, int New, int Risk) _counts =
            (live.ScannedCount, live.OnlineCount, live.NewCount, live.RiskCount);

        public void Restore(MainViewModel view)
        {
            view._lastResult = _result;
            view.SearchText = _search;
            // Resolve the key again: changing language rebuilds the localized filter options.
            view.SelectedFilter = view.Filters.First(filter => filter.Key == _filterKey);
            if (!view.DevicesView.SortDescriptions.SequenceEqual(_sort))
            {
                using (view.DevicesView.DeferRefresh())
                {
                    view.DevicesView.SortDescriptions.Clear();
                    foreach (SortDescription sort in _sort)
                        view.DevicesView.SortDescriptions.Add(sort);
                }
            }

            foreach (DeviceRowViewModel row in Rows)
            {
                view._devicesByIp.Add(row.IpAddress, row);
                view.Devices.Add(row);
            }
            view.UpdateVisibleDeviceCount();
            view.TopologyMap = _map;
            bool deviceVisible = _device is not null && view.DevicesView.Contains(_device);
            view.SelectedDevice = deviceVisible ? _device : null;
            view.SelectedTopologyNode = _device is null || deviceVisible ? _node : null;

            foreach (DiagnosticRowViewModel diagnostic in _diagnostics)
                view.Diagnostics.Add(diagnostic);
            view._warningSources.AddRange(_warnings);
            foreach (string warning in _warnings)
                view.Warnings.Add(L(warning));
            view.OnPropertyChanged(nameof(HasDiagnostics));
            view.OnPropertyChanged(nameof(DiagnosticSummary));
            view.OnPropertyChanged(nameof(HasWarnings));
            (view.ScannedCount, view.OnlineCount, view.NewCount, view.RiskCount) = _counts;
            view.ProgressPercentage = _progress;
            view.ElapsedText = _elapsed;
            view.ProgressPhase = _phase;
            view.StatusMessage = _status;
            view.IsScanConfigurationExpanded = _settingsExpanded;
        }
    }

    private void NotifySnapshotStateChanged()
    {
        OnPropertyChanged(nameof(IsOfflineSnapshot));
        OnPropertyChanged(nameof(IsOpeningSnapshot));
        OnPropertyChanged(nameof(OfflineSnapshotSummary));
        OnPropertyChanged(nameof(AllowLiveActions));
        OnPropertyChanged(nameof(ShowOnboardingBanner));
        OnPropertyChanged(nameof(CanEditScanSettings));
        OnPropertyChanged(nameof(CanEditSelectedDeviceMetadata));
        NotifyEmptyStateChanged();
        RaiseAllCanExecuteChanged();
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
