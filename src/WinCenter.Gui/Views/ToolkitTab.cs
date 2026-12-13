using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using WinCenter.Core.Tools;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Toolkit;

namespace WinCenter.Gui.Views
{
    internal sealed class ToolkitRowViewModel
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Category { get; set; }
        public string SizeText { get; set; }
        public string DeliveryMethod { get; set; }
        public string StatusText { get; set; }
        public string PathText { get; set; }
        public string ActionLabel { get; set; }
        public bool IsInstalled { get; set; }
    }

    internal sealed class ToolkitTab : UserControl
    {
        private readonly WinCenterSession _session;
        private readonly Action<string> _setStatus;
        private readonly Action _onToolkitChanged;

        private readonly TextBox _rootDirBox;
        private readonly ComboBox _categoryCombo;
        private readonly TextBox _searchBox;
        private readonly CheckBox _launchAdminCheck;
        private readonly DataGrid _toolsGrid;
        private readonly ProgressBar _progressBar;
        private readonly TextBlock _progressLabel;

        private readonly Button _fetchJjBtn;
        private readonly Button _fetchTriageBtn;
        private readonly Button _fetchAllBtn;
        private readonly Button _cancelBtn;

        private CancellationTokenSource _downloadCts;

        public ToolkitTab(WinCenterSession session, Action<string> setStatus, Action onToolkitChanged)
        {
            _session = session;
            _setStatus = setStatus;
            _onToolkitChanged = onToolkitChanged;

            var root = new Grid { Margin = new Thickness(12) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // Top bar: Destination + bulk actions + filters
            var topStack = new StackPanel();
            var destRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 8), VerticalAlignment = VerticalAlignment.Center };
            destRow.Children.Add(new TextBlock
            {
                Text = "Toolkit Root:",
                Foreground = ThemePalette.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0)
            });

            _rootDirBox = ThemePalette.CreateInputBox(_session.Toolkit.RootDir);
            _rootDirBox.Width = 220;
            _rootDirBox.Margin = new Thickness(0, 0, 8, 0);
            destRow.Children.Add(_rootDirBox);

            Button applyDirBtn = ThemePalette.CreateButton("Apply / Refresh");
            applyDirBtn.Click += (s, e) =>
            {
                if (!string.IsNullOrWhiteSpace(_rootDirBox.Text))
                {
                    _session.Toolkit.RootDir = _rootDirBox.Text.Trim();
                }
                RefreshList();
            };
            destRow.Children.Add(applyDirBtn);

            _fetchJjBtn = ThemePalette.CreateButton("Fetch jj.exe", ThemePalette.Brush("#0284C7"));
            _fetchJjBtn.Click += async (s, e) => await RunDownloadAsync(
                "Fetching jj.exe...",
                (prog, ct) => _session.Toolkit.FetchSingleToolAsync("jj-cli", prog, ct));
            destRow.Children.Add(_fetchJjBtn);

            _fetchTriageBtn = ThemePalette.CreateButton("Fetch Triage Pack", ThemePalette.Brush("#0F766E"));
            _fetchTriageBtn.Click += async (s, e) => await RunDownloadAsync(
                "Fetching Quick Triage Pack...",
                (prog, ct) => _session.Toolkit.FetchPackAsync("triage-pack", prog, ct));
            destRow.Children.Add(_fetchTriageBtn);

            _fetchAllBtn = ThemePalette.CreateButton("Fetch Full Win_Condition.zip", ThemePalette.Brush("#1D4ED8"));
            _fetchAllBtn.Click += async (s, e) => await OnFetchFullBundleClickAsync();
            destRow.Children.Add(_fetchAllBtn);

            _cancelBtn = ThemePalette.CreateButton("Cancel", ThemePalette.Brush("#991B1B"), new Thickness(0));
            _cancelBtn.IsEnabled = false;
            _cancelBtn.Click += (s, e) =>
            {
                if (_downloadCts != null)
                {
                    _downloadCts.Cancel();
                }
            };
            destRow.Children.Add(_cancelBtn);
            topStack.Children.Add(destRow);

            var filterRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            filterRow.Children.Add(new TextBlock
            {
                Text = "Category:",
                Foreground = ThemePalette.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0)
            });

            _categoryCombo = ThemePalette.CreateComboBox(
                150,
                "All", "Core", "Sysinternals", "Network", "ActiveDirectory", "Forensics", "SIEM", "Scripts", "Utilities");
            _categoryCombo.Margin = new Thickness(0, 0, 12, 0);
            _categoryCombo.SelectionChanged += (s, e) => RefreshList();
            filterRow.Children.Add(_categoryCombo);

            filterRow.Children.Add(new TextBlock
            {
                Text = "Search:",
                Foreground = ThemePalette.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0)
            });

            _searchBox = ThemePalette.CreateInputBox();
            _searchBox.Width = 200;
            _searchBox.Margin = new Thickness(0, 0, 12, 0);
            _searchBox.TextChanged += (s, e) => RefreshList();
            filterRow.Children.Add(_searchBox);

            _launchAdminCheck = new CheckBox
            {
                Content = "Launch tools as Administrator",
                IsChecked = true,
                Foreground = ThemePalette.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            };
            filterRow.Children.Add(_launchAdminCheck);
            topStack.Children.Add(filterRow);

            Border topCard = ThemePalette.CreateCard(topStack);
            Grid.SetRow(topCard, 0);
            root.Children.Add(topCard);

            // Tool table
            _toolsGrid = ThemePalette.CreateStyledGrid();
            _toolsGrid.Columns.Add(new DataGridTextColumn { Header = "Tool", Binding = new Binding("Name"), Width = 175 });
            _toolsGrid.Columns.Add(new DataGridTextColumn { Header = "Category", Binding = new Binding("Category"), Width = 115 });
            _toolsGrid.Columns.Add(new DataGridTextColumn { Header = "Size", Binding = new Binding("SizeText"), Width = 80 });
            _toolsGrid.Columns.Add(new DataGridTextColumn { Header = "Delivery", Binding = new Binding("DeliveryMethod"), Width = 105 });
            _toolsGrid.Columns.Add(new DataGridTextColumn { Header = "Status", Binding = new Binding("StatusText"), Width = 95 });
            _toolsGrid.Columns.Add(new DataGridTextColumn { Header = "Path", Binding = new Binding("PathText"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });

            var actionColumn = new DataGridTemplateColumn { Header = "Action", Width = 110 };
            var buttonFactory = new FrameworkElementFactory(typeof(Button));
            buttonFactory.SetBinding(Button.ContentProperty, new Binding("ActionLabel"));
            buttonFactory.SetValue(Button.PaddingProperty, new Thickness(8, 3, 8, 3));
            buttonFactory.SetValue(Button.BackgroundProperty, ThemePalette.ElevatedBg);
            buttonFactory.SetValue(Button.ForegroundProperty, ThemePalette.TextPrimary);
            buttonFactory.SetValue(Button.BorderBrushProperty, ThemePalette.BorderBrushColor);
            buttonFactory.SetValue(Button.BorderThicknessProperty, new Thickness(1));
            buttonFactory.SetValue(FrameworkElement.StyleProperty, ThemePalette.CreateFlatButtonStyle());
            buttonFactory.AddHandler(Button.ClickEvent, new RoutedEventHandler(OnRowActionClick));
            actionColumn.CellTemplate = new DataTemplate { VisualTree = buttonFactory };
            _toolsGrid.Columns.Add(actionColumn);

            Border gridCard = ThemePalette.CreateCard(_toolsGrid, new Thickness(0, 0, 0, 10));
            Grid.SetRow(gridCard, 1);
            root.Children.Add(gridCard);

            // Bottom progress card
            var progStack = new StackPanel();
            _progressLabel = new TextBlock
            {
                Text = "Ready. Individual tools pull via direct URL or selective ZIP extraction; full bundle pulls Win_Condition.zip.",
                Foreground = ThemePalette.TextMuted,
                Margin = new Thickness(0, 0, 0, 6)
            };
            _progressBar = new ProgressBar
            {
                Height = 14,
                Minimum = 0,
                Maximum = 100,
                Value = 0,
                Background = ThemePalette.ConsoleBg,
                Foreground = ThemePalette.Accent,
                BorderBrush = ThemePalette.BorderBrushColor
            };
            progStack.Children.Add(_progressLabel);
            progStack.Children.Add(_progressBar);

            Border progCard = ThemePalette.CreateCard(progStack, new Thickness(0));
            Grid.SetRow(progCard, 2);
            root.Children.Add(progCard);

            Content = root;
            RefreshList();
        }

        public void RefreshList()
        {
            string selectedCat = _categoryCombo.SelectedItem as string ?? "All";
            string query = (_searchBox.Text ?? string.Empty).Trim();

            IList<ToolStatusItem> items = _session.Toolkit.GetToolStatuses();
            var rows = new List<ToolkitRowViewModel>();
            foreach (ToolStatusItem item in items)
            {
                if (!selectedCat.Equals("All", StringComparison.OrdinalIgnoreCase) &&
                    !item.Entry.category.Equals(selectedCat, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!string.IsNullOrEmpty(query) &&
                    item.Entry.name.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0 &&
                    item.Entry.id.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    continue;
                }

                rows.Add(new ToolkitRowViewModel
                {
                    Id = item.Entry.id,
                    Name = item.Entry.name,
                    Category = item.Entry.category,
                    SizeText = FormatBytes(item.Entry.sizeBytes),
                    DeliveryMethod = item.DeliveryMethod,
                    StatusText = item.IsInstalled ? "Installed" : "Missing",
                    PathText = item.ResolvedPath ?? _session.Toolkit.ResolveDestinationPath(item.Entry),
                    ActionLabel = item.IsInstalled ? "Launch" : "Download",
                    IsInstalled = item.IsInstalled
                });
            }

            _toolsGrid.ItemsSource = rows;
        }

        private async Task OnFetchFullBundleClickAsync()
        {
            if (!string.IsNullOrWhiteSpace(_rootDirBox.Text))
            {
                _session.Toolkit.RootDir = _rootDirBox.Text.Trim();
            }

            BundlePresenceReport presence = _session.Toolkit.InspectBundlePresence("win-condition-full");
            if (presence.IsComplete)
            {
                MessageBoxResult confirmFull = MessageBox.Show(
                    string.Format(
                        "Win_Condition is already present at {0} ({1}/{2} manifest tools detected).\n\nDo you want to re-download and overwrite existing files?",
                        presence.TargetDir,
                        presence.InstalledToolCount,
                        presence.TotalToolCount),
                    "Win_Condition Already Present",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question,
                    MessageBoxResult.No);

                if (confirmFull != MessageBoxResult.Yes)
                {
                    _setStatus("Skipped full Win_Condition download (already present).");
                    return;
                }
            }
            else if (presence.HasAnyExistingContent)
            {
                MessageBoxResult confirmPartial = MessageBox.Show(
                    string.Format(
                        "{0}/{1} Win_Condition tools or existing files are already present at {2}.\n\nDownloading the full Win_Condition.zip will overwrite existing files. Continue? (Or select No to download missing tools individually.)",
                        presence.InstalledToolCount,
                        presence.TotalToolCount,
                        presence.TargetDir),
                    "Existing Toolkit Files Detected",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question,
                    MessageBoxResult.No);

                if (confirmPartial != MessageBoxResult.Yes)
                {
                    _setStatus("Cancelled full Win_Condition download.");
                    return;
                }
            }

            await RunDownloadAsync(
                "Downloading & extracting Win_Condition.zip...",
                (prog, ct) => _session.Toolkit.FetchFullBundleAsync("win-condition-full", prog, ct));
        }

        private async void OnRowActionClick(object sender, RoutedEventArgs e)
        {
            var btn = sender as Button;
            var row = btn != null ? btn.DataContext as ToolkitRowViewModel : null;
            if (row == null)
            {
                return;
            }

            if (row.IsInstalled)
            {
                try
                {
                    _session.Toolkit.LaunchTool(row.Id, _launchAdminCheck.IsChecked == true);
                    _setStatus("Launched " + row.Name);
                    if (_onToolkitChanged != null)
                    {
                        _onToolkitChanged();
                    }
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Failed to launch " + row.Name + ": " + ex.Message, "WinCenter", MessageBoxButton.OK, MessageBoxImage.Error);
                }
                return;
            }

            await RunDownloadAsync(
                "Fetching " + row.Name + "...",
                (prog, ct) => _session.Toolkit.FetchSingleToolAsync(row.Id, prog, ct));
        }

        private async Task RunDownloadAsync(
            string initialMessage,
            Func<IProgress<DownloadProgressInfo>, CancellationToken, Task> operation)
        {
            if (_downloadCts != null)
            {
                MessageBox.Show("A download operation is already in progress.", "WinCenter", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            if (!string.IsNullOrWhiteSpace(_rootDirBox.Text))
            {
                _session.Toolkit.RootDir = _rootDirBox.Text.Trim();
            }

            SetBusyState(true);
            _progressBar.IsIndeterminate = true;
            _progressLabel.Text = initialMessage;
            _setStatus(initialMessage);
            _downloadCts = new CancellationTokenSource();

            var progress = new Progress<DownloadProgressInfo>(info =>
            {
                if (!string.IsNullOrWhiteSpace(info.Message))
                {
                    _progressLabel.Text = info.Message;
                }
                if (info.PercentComplete.HasValue)
                {
                    _progressBar.IsIndeterminate = false;
                    _progressBar.Value = info.PercentComplete.Value;
                }
            });

            try
            {
                await operation(progress, _downloadCts.Token);
                _progressBar.IsIndeterminate = false;
                _progressBar.Value = 100;
                _progressLabel.Text = "Completed successfully.";
                _setStatus("Toolkit download completed.");
            }
            catch (OperationCanceledException)
            {
                _progressBar.IsIndeterminate = false;
                _progressBar.Value = 0;
                _progressLabel.Text = "Download cancelled.";
                _setStatus("Download cancelled.");
            }
            catch (Exception ex)
            {
                _progressBar.IsIndeterminate = false;
                _progressBar.Value = 0;
                _progressLabel.Text = "Error: " + ex.Message;
                _setStatus("Download failed.");
                MessageBox.Show("Toolkit download error:\n\n" + ex.Message, "WinCenter", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            finally
            {
                if (_downloadCts != null)
                {
                    _downloadCts.Dispose();
                    _downloadCts = null;
                }
                SetBusyState(false);
                RefreshList();
                if (_onToolkitChanged != null)
                {
                    _onToolkitChanged();
                }
            }
        }

        private void SetBusyState(bool busy)
        {
            _fetchJjBtn.IsEnabled = !busy;
            _fetchTriageBtn.IsEnabled = !busy;
            _fetchAllBtn.IsEnabled = !busy;
            _cancelBtn.IsEnabled = busy;
        }

        private static string FormatBytes(long bytes)
        {
            if (bytes <= 0)
            {
                return "-";
            }
            if (bytes < 1024 * 1024)
            {
                return string.Format("{0:F0} KB", bytes / 1024.0);
            }
            return string.Format("{0:F1} MB", bytes / (1024.0 * 1024.0));
        }
    }
}
