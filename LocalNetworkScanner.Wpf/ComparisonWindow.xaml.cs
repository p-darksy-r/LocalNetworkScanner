// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Input;
using System.Windows.Threading;
using LocalNetworkScanner.Wpf.Infrastructure;
using LocalNetworkScanner.Wpf.Services;
using LocalNetworkScanner.Wpf.ViewModels;

namespace LocalNetworkScanner.Wpf;

public partial class ComparisonWindow : Window
{
    private bool _countAnnouncementPending;

    public ScanComparisonViewModel Model { get; }

    public ComparisonWindow() : this(new InventoryExportSession()) { }

    internal ComparisonWindow(InventoryExportSession sources)
    {
        Model = new ScanComparisonViewModel(sources);
        InitializeComponent();
        DataContext = Model;
        LocalizationService.LanguageChanged += OnLanguageChanged;
        Model.PropertyChanged += OnStateChanged;
        LocalizeColumnHeaders();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        Rect area = SystemParameters.WorkArea;
        if (area.Width > 0 && area.Height > 0)
        {
            MinWidth = Math.Min(MinWidth, area.Width);
            MinHeight = Math.Min(MinHeight, area.Height);
            Width = Math.Min(Width, area.Width);
            Height = Math.Min(Height, area.Height);
        }
        BeforeFileButton.Focus();
    }

    private void OnStateChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (IsLoaded && (string.IsNullOrEmpty(e.PropertyName) || e.PropertyName == nameof(Model.Status)))
        {
            AutomationPeer? peer = UIElementAutomationPeer.FromElement(ComparisonStatusText) ??
                UIElementAutomationPeer.CreatePeerForElement(ComparisonStatusText);
            peer?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }
        if (IsLoaded && e.PropertyName == nameof(Model.VisibleCountDescription) && !_countAnnouncementPending &&
            AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged))
        {
            // Let the binding show the latest count before announcing it; coalesce rapid edits.
            _countAnnouncementPending = true;
            _ = Dispatcher.BeginInvoke(DispatcherPriority.ContextIdle, new Action(() =>
            {
                _countAnnouncementPending = false;
                if (!IsLoaded)
                    return;
                AutomationPeer? peer = UIElementAutomationPeer.FromElement(ComparisonVisibleCountText) ??
                    UIElementAutomationPeer.CreatePeerForElement(ComparisonVisibleCountText);
                peer?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
            }));
        }
    }

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        Model.RefreshLanguage();
        LocalizeColumnHeaders();
    }

    private void LocalizeColumnHeaders()
    {
        string[] deviceHeaders = ["Estado", "Dispositivo", "IP antes", "IP depois", "Associação"];
        string[] detailHeaders = ["Campo", "Antes", "Depois"];
        for (int index = 0; index < deviceHeaders.Length; index++)
            ComparisonDevicesGrid.Columns[index].Header = LocalizationService.TranslateExact(deviceHeaders[index]);
        for (int index = 0; index < detailHeaders.Length; index++)
            ComparisonDetailsGrid.Columns[index].Header = LocalizationService.TranslateExact(detailHeaders[index]);
    }
    private void OnBeforeClick(object sender, RoutedEventArgs e) => ChooseFile(before: true);
    private void OnAfterClick(object sender, RoutedEventArgs e) => ChooseFile(before: false);

    private void ChooseFile(bool before)
    {
        string? file = UserDialogService.ChooseInventoryPath(this,
            before ? "Escolher inventário Antes" : "Escolher inventário Depois");
        if (file is not null)
            Model.SelectFile(before, file);
    }

    private void OnSwapClick(object sender, RoutedEventArgs e)
    {
        if (!Model.CanCompare)
            return;
        string formerBefore = Model.BeforePath;
        Model.SelectFile(true, Model.AfterPath);
        Model.SelectFile(false, formerBefore);
    }

    private async void OnCompareClick(object sender, RoutedEventArgs e)
    {
        if (!Model.CanCompare)
            return;
        try
        {
            await Model.CompareFilesAsync(Model.BeforePath, Model.AfterPath);
        }
        catch (Exception exception) when (exception is OperationCanceledException or InvalidDataException or IOException
            or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // Errors, including which file failed, and cancellation are reported in the accessible status.
        }
    }

    private void OnCancelClick(object sender, RoutedEventArgs e) => Model.Cancel();

    private void OnClearSearchClick(object sender, RoutedEventArgs e) => ClearSearch();

    private void ClearSearch()
    {
        Model.SearchText = string.Empty;
        ComparisonSearchTextBox.Focus();
    }

    private async void OnExportCsvClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await Model.ExportVisibleCsvAsync(ComparisonDevicesGrid.Items.OfType<ComparisonDisplayRow>(), () =>
                UserDialogService.ChooseExportPath(this, Model.ExportCsvLabel,
                    $"LocalNetworkScanner-comparison-{DateTime.Now:yyyyMMdd-HHmmss}.csv",
                    LocalizationService.TranslateExact("Ficheiro CSV (*.csv)|*.csv")));
        }
        catch (Exception exception) when (exception is OperationCanceledException || ScanComparisonViewModel.IsExportError(exception))
        {
            // The accessible status explains the outcome; the comparison, filter and selection stay available.
        }
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control)
        {
            ComparisonSearchTextBox.Focus();
            ComparisonSearchTextBox.SelectAll();
            e.Handled = true;
            return;
        }
        if (e.Key != Key.Escape || Keyboard.Modifiers != ModifierKeys.None ||
            (!ComparisonSearchTextBox.IsKeyboardFocusWithin && KeyboardInteractionGuard.ShouldDeferEscape(e)))
            return;
        if (Model.IsBusy)
            Model.Cancel();
        else if (Model.HasSearchText)
            ClearSearch();
        else
            Close();
        e.Handled = true;
    }

    protected override void OnClosed(EventArgs e)
    {
        Model.CloseComparison();
        LocalizationService.LanguageChanged -= OnLanguageChanged;
        Model.PropertyChanged -= OnStateChanged;
        base.OnClosed(e);
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
