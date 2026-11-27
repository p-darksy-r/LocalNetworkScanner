// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using LocalNetworkScanner.Core.Models;

namespace LocalNetworkScanner.Wpf.Services;

public class UserDialogService
{
    public virtual string? ChooseSnapshotPath() => ChooseInventoryPath(Application.Current.MainWindow, "Abrir inventário JSON");

    internal static string? ChooseInventoryPath(Window owner, string title)
    {
        OpenFileDialog dialog = new()
        {
            Title = L(title),
            Filter = L("Inventário JSON (*.json)|*.json"),
            CheckFileExists = false,
            CheckPathExists = false,
            DereferenceLinks = false,
            Multiselect = false,
            AddToRecent = false
        };
        return dialog.ShowDialog(owner) == true ? dialog.FileName : null;
    }

    public virtual string? ChooseExportPath(string title, string defaultFileName, string filter) =>
        ChooseExportPath(Application.Current.MainWindow, title, defaultFileName, filter);

    internal static string? ChooseExportPath(Window owner, string title, string defaultFileName, string filter)
    {
        SaveFileDialog dialog = new()
        {
            Title = title,
            FileName = defaultFileName,
            Filter = filter,
            AddExtension = true,
            OverwritePrompt = true,
            CheckPathExists = true
        };

        return dialog.ShowDialog(owner) == true
            ? dialog.FileName
            : null;
    }

    public bool Confirm(string title, string message) =>
        MessageBox.Show(
            Application.Current.MainWindow,
            LocalizationService.Translate(message),
            LocalizationService.Translate(title),
            MessageBoxButton.YesNo,
            MessageBoxImage.Question,
            MessageBoxResult.No) == MessageBoxResult.Yes;

    public void ShowError(string title, string message) =>
        MessageBox.Show(
            Application.Current.MainWindow,
            LocalizationService.Translate(message),
            LocalizationService.Translate(title),
            MessageBoxButton.OK,
            MessageBoxImage.Error);

    public void ShowDiagnostic(string title, ScanDiagnostic diagnostic) =>
        ShowDiagnostic(Application.Current.MainWindow, title, diagnostic);

    public void ShowDiagnostic(Window? owner, string title, ScanDiagnostic diagnostic)
    {
        ArgumentNullException.ThrowIfNull(diagnostic);
        LocalizedDiagnosticText localized = DiagnosticLocalizationService.GetText(diagnostic);

        StringBuilder message = new();
        message.Append('[').Append(diagnostic.Code).Append("] ")
            .Append(L(GetCategoryLabel(diagnostic.Category))).Append(" · ")
            .AppendLine(L(GetSeverityLabel(diagnostic.Severity)))
            .AppendLine()
            .AppendLine(localized.Message)
            .AppendLine()
            .Append(L("O que fazer: ")).Append(localized.RecommendedAction);
        if (!string.IsNullOrWhiteSpace(diagnostic.Target))
            message.AppendLine().Append(L("Alvo: ")).Append(diagnostic.Target);

        MessageBox.Show(
            owner,
            L(message.ToString()),
            L(title),
            MessageBoxButton.OK,
            diagnostic.Severity is DiagnosticSeverity.Information
                ? MessageBoxImage.Information
                : diagnostic.Severity is DiagnosticSeverity.Warning
                    ? MessageBoxImage.Warning
                    : MessageBoxImage.Error);
    }

    public bool TryCopyText(string text)
    {
        try
        {
            Clipboard.SetText(text);
            return true;
        }
        catch (Exception exception) when (
            exception is COMException or ExternalException)
        {
            return false;
        }
    }

    private static string GetCategoryLabel(DiagnosticCategory category) => category switch
    {
        DiagnosticCategory.User => "Utilizador",
        DiagnosticCategory.Network => "Rede",
        DiagnosticCategory.Device => "Dispositivo/dados",
        DiagnosticCategory.Application => "Aplicação",
        _ => "Desconhecida"
    };

    private static string L(string? value) => LocalizationService.Translate(value);

    private static string GetSeverityLabel(DiagnosticSeverity severity) => severity switch
    {
        DiagnosticSeverity.Information => "Informação",
        DiagnosticSeverity.Warning => "Aviso",
        DiagnosticSeverity.Error => "Erro",
        DiagnosticSeverity.Critical => "Erro crítico",
        _ => "Desconhecido"
    };
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
