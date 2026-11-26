// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Globalization;
using System.IO;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Services;
using LocalNetworkScanner.Wpf.Infrastructure;

namespace LocalNetworkScanner.Wpf.ViewModels;

public sealed partial class MainViewModel
{
    private CancellationTokenSource? _snapshotCancellation;
    private string? _offlineFileName;

    public AsyncRelayCommand OpenSnapshotCommand { get; }
    public RelayCommand CloseSnapshotCommand { get; }
    public bool IsOfflineSnapshot => _offlineFileName is not null;
    public bool IsOpeningSnapshot => _snapshotCancellation is not null;
    public bool AllowLiveActions => !IsOfflineSnapshot && !IsOpeningSnapshot;
    public bool ShowOnboardingBanner => AllowLiveActions && IsOnboardingVisible;
    public string OfflineSnapshotSummary => !IsOfflineSnapshot || _lastResult is null ? string.Empty :
        $"{_offlineFileName} · {_lastResult.NetworkInterface.NetworkCidr} · {_lastResult.CompletedAt.ToLocalTime():g}" +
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

        bool discardChanges = HasUnsavedDeviceMetadata;
        if (discardChanges && !_dialogs.Confirm("Alterações por guardar",
                "Abrir o inventário substitui a lista atual e as alterações por guardar. Continuar sem guardar?"))
            return;

        try
        {
            await OpenSnapshotCoreAsync(path, discardChanges, CancellationToken.None);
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

    public Task OpenSnapshotAsync(string path, CancellationToken cancellationToken = default) =>
        OpenSnapshotCoreAsync(path, discardChanges: false, cancellationToken);

    private async Task OpenSnapshotCoreAsync(string path, bool discardChanges, CancellationToken cancellationToken)
    {
        if (!CanOpenSnapshot() || (HasUnsavedDeviceMetadata && !discardChanges))
            throw new InvalidOperationException(L("Conclui a operação atual e guarda as alterações antes de abrir um inventário."));

        cancellationToken.ThrowIfCancellationRequested();
        using CancellationTokenSource reading = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _snapshotCancellation = reading;
        NotifySnapshotStateChanged();
        try
        {
            OfflineScanSnapshot snapshot = await new ScanSnapshotReader().ReadAsync(path, reading.Token);
            reading.Token.ThrowIfCancellationRequested();
            ApplySnapshot(snapshot, path);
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
        ClearResultsCore();
        SearchText = string.Empty;
        SelectedFilter = Filters[0];
        _offlineFileName = Path.GetFileName(path);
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
        if (!IsOfflineSnapshot || IsOpeningSnapshot)
            return;

        ClearResultsCore();
        _offlineFileName = null;
        SearchText = string.Empty;
        SelectedFilter = Filters[0];
        IsScanConfigurationExpanded = true;
        ProgressPhase = "Pronto";
        StatusMessage = "Inventário fechado. Pronto para um novo scan.";
        ElapsedText = "00:00";
        NotifySnapshotStateChanged();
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
