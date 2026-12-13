using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using WinCenter.Core.Defender;
using WinCenter.Modules.Contracts;

namespace WinCenter.Gui.Views
{
    internal sealed class DefenderFindingRow
    {
        public DefenderFinding Source { get; set; }
        public bool IsSelectedForFix
        {
            get { return Source.IsSelectedForFix; }
            set
            {
                if (Source.CanAutoFix)
                {
                    Source.IsSelectedForFix = value;
                }
            }
        }

        public bool CanAutoFix { get { return Source.CanAutoFix; } }
        public string SeverityText { get { return Source.Severity.ToString(); } }
        public string Layer { get { return Source.Layer; } }
        public string Name { get { return Source.Name; } }
        public string Expected { get { return Source.Expected; } }
        public string Actual { get { return Source.Actual; } }
        public string Notes { get { return Source.Notes; } }
    }

    internal sealed class DefenderTab : UserControl
    {
        private readonly WinCenterSession _session;
        private readonly Action<string> _setStatus;
        private readonly Action _onChanged;

        private readonly TextBlock _summaryText;
        private readonly CheckBox _onlyIssuesCheck;
        private readonly CheckBox _onlyExclusionsCheck;
        private readonly DataGrid _findingsGrid;
        private readonly TextBox _logBox;
        private readonly Button _auditBtn;
        private readonly Button _fixBtn;
        private readonly Button _updateSigsBtn;
        private readonly Button _quickScanBtn;
        private readonly Button _cancelMpBtn;

        private CancellationTokenSource _mpCts;
        private DefenderAuditReport _lastReport;
        private List<DefenderFindingRow> _rows = new List<DefenderFindingRow>();

        public DefenderTab(WinCenterSession session, Action<string> setStatus, Action onChanged)
        {
            _session = session;
            _setStatus = setStatus;
            _onChanged = onChanged;

            var root = new Grid { Margin = new Thickness(12) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(2, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Top summary & actions
            var topStack = new StackPanel();
            _summaryText = new TextBlock
            {
                Text = "Click 'Run Full Audit' to inspect Defender services, service SDDLs, policy/registry keys, exclusions, IFEO blocks, and tasks.",
                Foreground = ThemePalette.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            };
            topStack.Children.Add(_summaryText);

            var btnRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            _auditBtn = ThemePalette.CreateButton("Run Full Audit", ThemePalette.Brush("#0284C7"));
            _auditBtn.Click += async (s, e) => await RunAuditAsync();

            _fixBtn = ThemePalette.CreateButton("Backup & Fix Selected", ThemePalette.Brush("#B45309"));
            _fixBtn.IsEnabled = false;
            _fixBtn.Click += async (s, e) => await RunFixAsync();

            _updateSigsBtn = ThemePalette.CreateButton("Update Signatures");
            _updateSigsBtn.Click += async (s, e) => await RunMpTaskAsync(
                "Updating Defender signatures...",
                (onLine, ct) => _session.Defender.UpdateSignaturesAsync(onLine, ct));

            _quickScanBtn = ThemePalette.CreateButton("Quick Scan");
            _quickScanBtn.Click += async (s, e) => await RunMpTaskAsync(
                "Running Defender Quick Scan...",
                (onLine, ct) => _session.Defender.RunQuickScanAsync(onLine, ct));

            _cancelMpBtn = ThemePalette.CreateButton("Cancel Scan/Update", ThemePalette.Brush("#991B1B"));
            _cancelMpBtn.IsEnabled = false;
            _cancelMpBtn.Click += (s, e) =>
            {
                if (_mpCts != null)
                {
                    _mpCts.Cancel();
                }
            };

            Button selectIssuesBtn = ThemePalette.CreateButton("Select Issues");
            selectIssuesBtn.Click += (s, e) => SetSelectionForAll(true);

            Button clearSelBtn = ThemePalette.CreateButton("Clear Selection");
            clearSelBtn.Click += (s, e) => SetSelectionForAll(false);

            _onlyIssuesCheck = new CheckBox
            {
                Content = "Issues & Exclusions Only",
                IsChecked = false,
                Foreground = ThemePalette.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(6, 0, 12, 0)
            };
            _onlyIssuesCheck.Checked += (s, e) => ApplyFilter();
            _onlyIssuesCheck.Unchecked += (s, e) => ApplyFilter();

            _onlyExclusionsCheck = new CheckBox
            {
                Content = "Exclusions Only",
                IsChecked = false,
                Foreground = ThemePalette.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            };
            _onlyExclusionsCheck.Checked += (s, e) => ApplyFilter();
            _onlyExclusionsCheck.Unchecked += (s, e) => ApplyFilter();

            btnRow.Children.Add(_auditBtn);
            btnRow.Children.Add(_fixBtn);
            btnRow.Children.Add(_updateSigsBtn);
            btnRow.Children.Add(_quickScanBtn);
            btnRow.Children.Add(_cancelMpBtn);
            btnRow.Children.Add(selectIssuesBtn);
            btnRow.Children.Add(clearSelBtn);
            btnRow.Children.Add(_onlyIssuesCheck);
            btnRow.Children.Add(_onlyExclusionsCheck);
            topStack.Children.Add(btnRow);

            Border topCard = ThemePalette.CreateCard(topStack);
            Grid.SetRow(topCard, 0);
            root.Children.Add(topCard);

            // Findings grid
            _findingsGrid = ThemePalette.CreateStyledGrid();
            _findingsGrid.IsReadOnly = false;

            var checkCol = new DataGridCheckBoxColumn
            {
                Header = "Fix",
                Binding = new Binding("IsSelectedForFix") { UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged },
                Width = 45
            };
            _findingsGrid.Columns.Add(checkCol);
            _findingsGrid.Columns.Add(new DataGridTextColumn { Header = "Severity", Binding = new Binding("SeverityText"), Width = 80, IsReadOnly = true });
            _findingsGrid.Columns.Add(new DataGridTextColumn { Header = "Layer", Binding = new Binding("Layer"), Width = 120, IsReadOnly = true });
            _findingsGrid.Columns.Add(new DataGridTextColumn { Header = "Check", Binding = new Binding("Name"), Width = 220, IsReadOnly = true });
            _findingsGrid.Columns.Add(new DataGridTextColumn { Header = "Expected", Binding = new Binding("Expected"), Width = 140, IsReadOnly = true });
            _findingsGrid.Columns.Add(new DataGridTextColumn { Header = "Actual", Binding = new Binding("Actual"), Width = 175, IsReadOnly = true });
            _findingsGrid.Columns.Add(new DataGridTextColumn { Header = "Notes", Binding = new Binding("Notes"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), IsReadOnly = true });

            var rowStyle = new Style(typeof(DataGridRow));
            rowStyle.Triggers.Add(CreateSeverityTrigger("Critical", ThemePalette.Brush("#450A0A"), ThemePalette.Brush("#FCA5A5")));
            rowStyle.Triggers.Add(CreateSeverityTrigger("Warning", ThemePalette.Brush("#451A03"), ThemePalette.Brush("#FCD34D")));
            _findingsGrid.RowStyle = rowStyle;

            Border gridCard = ThemePalette.CreateCard(_findingsGrid, new Thickness(0, 0, 0, 10));
            Grid.SetRow(gridCard, 1);
            root.Children.Add(gridCard);

            // Remediation output log
            var logDock = new DockPanel();
            var logTitle = new TextBlock
            {
                Text = "Defender Audit & Remediation Output",
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            };
            DockPanel.SetDock(logTitle, Dock.Top);
            logDock.Children.Add(logTitle);

            _logBox = ThemePalette.CreateInputBox(readOnly: true);
            _logBox.AcceptsReturn = true;
            _logBox.FontFamily = new FontFamily("Consolas");
            _logBox.FontSize = 12;
            _logBox.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            logDock.Children.Add(_logBox);

            Border logCard = ThemePalette.CreateCard(logDock, new Thickness(0));
            Grid.SetRow(logCard, 2);
            root.Children.Add(logCard);

            Content = root;
        }

        private async System.Threading.Tasks.Task RunAuditAsync()
        {
            SetBusy(true);
            _setStatus("Running multi-layer Windows Defender audit...");
            try
            {
                _lastReport = await _session.Defender.RunAuditAsync();
                _rows = _lastReport.Findings.Select(f => new DefenderFindingRow { Source = f }).ToList();
                ApplyFilter();

                string rtp = _lastReport.Runtime.WmiAvailable
                    ? (_lastReport.Runtime.RealTimeProtectionEnabled == true ? "ON" : "OFF")
                    : "Unavailable";
                string tamper = _lastReport.Runtime.WmiAvailable
                    ? (_lastReport.Runtime.IsTamperProtected == true ? "ON" : "OFF")
                    : "Unknown";
                string sigAge = _lastReport.Runtime.SignatureAgeDays.HasValue
                    ? _lastReport.Runtime.SignatureAgeDays.Value + "d"
                    : "?";

                _summaryText.Text = string.Format(
                    "Last Audit ({0}): Critical={1}  |  Warnings={2}  |  Exclusions={3}  |  RTP={4}  |  TamperProtection={5}  |  SigAge={6}",
                    _lastReport.AuditedUtc,
                    _lastReport.CriticalCount,
                    _lastReport.WarningCount,
                    _lastReport.ExclusionCount,
                    rtp,
                    tamper,
                    sigAge);

                _logBox.AppendText(string.Format("[Audit] Critical={0}, Warning={1}, Exclusions={2}{3}",
                    _lastReport.CriticalCount, _lastReport.WarningCount, _lastReport.ExclusionCount, Environment.NewLine));
                _fixBtn.IsEnabled = _lastReport.Findings.Any(f => f.CanAutoFix);
                _setStatus("Defender audit complete.");
                if (_onChanged != null) _onChanged();
            }
            catch (Exception ex)
            {
                _logBox.AppendText("[Audit Error] " + ex.Message + Environment.NewLine);
                _setStatus("Defender audit failed.");
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async System.Threading.Tasks.Task RunFixAsync()
        {
            if (_lastReport == null)
            {
                return;
            }

            _findingsGrid.CommitEdit(DataGridEditingUnit.Row, true);
            List<DefenderFinding> selected = _lastReport.Findings
                .Where(f => f.CanAutoFix && f.IsSelectedForFix)
                .ToList();

            if (selected.Count == 0)
            {
                MessageBox.Show("No auto-fixable findings are selected.", "WinCenter Defender", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            MessageBoxResult confirm = MessageBox.Show(
                string.Format(
                    "Back up affected keys/SDDLs and apply fixes for {0} selected item(s)?\n\nNote: Direct registry fixes require Administrator or SYSTEM privileges.",
                    selected.Count),
                "Confirm Defender Remediation",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (confirm != MessageBoxResult.Yes)
            {
                return;
            }

            SetBusy(true);
            _setStatus("Backing up and applying Defender fixes...");
            try
            {
                DefenderRemediationResult res = await _session.Defender.ApplySelectedFixesAsync(selected);
                foreach (string msg in res.Messages)
                {
                    _logBox.AppendText(msg + Environment.NewLine);
                }
                _logBox.AppendText(string.Format("--- Completed: {0} succeeded, {1} failed ---{2}",
                    res.SucceededCount, res.FailedCount, Environment.NewLine));
                _logBox.ScrollToEnd();

                await RunAuditAsync();
                _setStatus(string.Format("Defender fixes completed ({0} succeeded, {1} failed).",
                    res.SucceededCount, res.FailedCount));
            }
            catch (Exception ex)
            {
                _logBox.AppendText("[Fix Error] " + ex.Message + Environment.NewLine);
                _setStatus("Defender remediation error.");
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task RunMpTaskAsync(
            string statusText,
            Func<Action<string>, CancellationToken, Task<string>> operation)
        {
            if (_mpCts != null)
            {
                return;
            }

            _mpCts = new CancellationTokenSource();
            SetBusy(true, cancellableMpTask: true);
            _setStatus(statusText);
            AppendLogLine("--- " + statusText + " ---");

            try
            {
                await operation(
                    line => Dispatcher.BeginInvoke(new Action(() => AppendLogLine(line))),
                    _mpCts.Token);
                AppendLogLine("--- Completed ---");
                _setStatus("MpCmdRun finished.");
                if (_onChanged != null) _onChanged();
            }
            catch (OperationCanceledException)
            {
                AppendLogLine("[Cancelled] MpCmdRun operation stopped.");
                _setStatus("MpCmdRun cancelled.");
                if (_onChanged != null) _onChanged();
            }
            catch (Exception ex)
            {
                AppendLogLine("[MpCmdRun Error] " + ex.Message);
                _setStatus("MpCmdRun failed.");
            }
            finally
            {
                if (_mpCts != null)
                {
                    _mpCts.Dispose();
                    _mpCts = null;
                }
                SetBusy(false);
            }
        }

        private void AppendLogLine(string line)
        {
            _logBox.AppendText(line + Environment.NewLine);
            _logBox.ScrollToEnd();
        }

        private void ApplyFilter()
        {
            IEnumerable<DefenderFindingRow> filtered = _rows;
            if (_onlyExclusionsCheck.IsChecked == true)
            {
                filtered = filtered.Where(r => r.Layer == "Exclusion");
            }
            else if (_onlyIssuesCheck.IsChecked == true)
            {
                filtered = filtered.Where(r =>
                    r.Source.Severity != DefenderSeverity.Ok || r.Layer == "Exclusion");
            }

            _findingsGrid.ItemsSource = filtered.ToList();
        }

        private void SetSelectionForAll(bool selected)
        {
            foreach (DefenderFindingRow r in _rows)
            {
                if (r.CanAutoFix)
                {
                    r.IsSelectedForFix = selected && r.Source.Severity != DefenderSeverity.Ok;
                }
            }
            ApplyFilter();
        }

        private void SetBusy(bool busy, bool cancellableMpTask = false)
        {
            _auditBtn.IsEnabled = !busy;
            _updateSigsBtn.IsEnabled = !busy;
            _quickScanBtn.IsEnabled = !busy;
            _cancelMpBtn.IsEnabled = busy && cancellableMpTask;
            _fixBtn.IsEnabled = !busy && _lastReport != null && _lastReport.Findings.Any(f => f.CanAutoFix);
        }

        private static DataTrigger CreateSeverityTrigger(string severity, Brush bg, Brush fg)
        {
            var trigger = new DataTrigger
            {
                Binding = new Binding("SeverityText"),
                Value = severity
            };
            trigger.Setters.Add(new Setter(Control.BackgroundProperty, bg));
            trigger.Setters.Add(new Setter(Control.ForegroundProperty, fg));
            return trigger;
        }
    }
}
