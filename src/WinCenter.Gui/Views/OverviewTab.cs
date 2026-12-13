using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Toolkit;

namespace WinCenter.Gui.Views
{
    internal sealed class OverviewTab : UserControl
    {
        private readonly WinCenterSession _session;
        private readonly TextBlock _summaryText;
        private readonly DataGrid _logGrid;

        public OverviewTab(WinCenterSession session)
        {
            _session = session;

            var root = new Grid { Margin = new Thickness(12) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var headerPanel = new StackPanel();
            headerPanel.Children.Add(new TextBlock
            {
                Text = "Host Environment & Session Summary",
                FontSize = 15,
                FontWeight = FontWeights.Bold,
                Foreground = ThemePalette.TextPrimary,
                Margin = new Thickness(0, 0, 0, 8)
            });

            _summaryText = new TextBlock
            {
                FontFamily = new System.Windows.Media.FontFamily("Consolas"),
                FontSize = 12,
                Foreground = ThemePalette.TextMuted,
                TextWrapping = TextWrapping.Wrap
            };
            headerPanel.Children.Add(_summaryText);

            var buttonRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 10, 0, 0) };
            Button refreshBtn = ThemePalette.CreateButton("Refresh Host Info");
            refreshBtn.Click += (s, e) => Refresh();

            Button openDataBtn = ThemePalette.CreateButton("Open Logs / Data Folder");
            openDataBtn.Click += (s, e) => OpenFolder(_session.Paths.DataRoot);

            buttonRow.Children.Add(refreshBtn);
            buttonRow.Children.Add(openDataBtn);
            headerPanel.Children.Add(buttonRow);

            Border summaryCard = ThemePalette.CreateCard(headerPanel);
            Grid.SetRow(summaryCard, 0);
            root.Children.Add(summaryCard);

            var logPanel = new DockPanel();
            var logHeader = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            logHeader.Children.Add(new TextBlock
            {
                Text = "Recent Action Trail",
                FontSize = 14,
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            Button refreshLogsBtn = ThemePalette.CreateButton("Reload Log", margin: new Thickness(0));
            DockPanel.SetDock(refreshLogsBtn, Dock.Right);
            refreshLogsBtn.Click += (s, e) => LoadLogs();
            logHeader.Children.Add(refreshLogsBtn);

            DockPanel.SetDock(logHeader, Dock.Top);
            logPanel.Children.Add(logHeader);

            _logGrid = ThemePalette.CreateStyledGrid();
            _logGrid.Columns.Add(new DataGridTextColumn { Header = "UTC Time", Binding = new Binding("TimestampUtc"), Width = 155 });
            _logGrid.Columns.Add(new DataGridTextColumn { Header = "Tier", Binding = new Binding("PrivilegeTier"), Width = 100 });
            _logGrid.Columns.Add(new DataGridTextColumn { Header = "Module", Binding = new Binding("Module"), Width = 80 });
            _logGrid.Columns.Add(new DataGridTextColumn { Header = "Action", Binding = new Binding("Action"), Width = 95 });
            _logGrid.Columns.Add(new DataGridTextColumn { Header = "Target", Binding = new Binding("Target"), Width = 150 });
            _logGrid.Columns.Add(new DataGridTextColumn { Header = "Status", Binding = new Binding("Status"), Width = 80 });
            _logGrid.Columns.Add(new DataGridTextColumn { Header = "Details", Binding = new Binding("Details"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });

            logPanel.Children.Add(_logGrid);
            Border logCard = ThemePalette.CreateCard(logPanel, new Thickness(0));
            Grid.SetRow(logCard, 1);
            root.Children.Add(logCard);

            Content = root;
            Refresh();
        }

        public void Refresh()
        {
            _session.RefreshHost();
            HostContext h = _session.Host;
            IList<ToolStatusItem> toolItems = _session.Toolkit.GetToolStatuses();
            int installedTools = 0;
            foreach (ToolStatusItem item in toolItems)
            {
                if (item.IsInstalled)
                {
                    installedTools++;
                }
            }

            _summaryText.Text = string.Format(
                "Hostname: {0}   |   User: {1} ({2})\n" +
                "OS: {3} (Build {4}, Version {5})   |   Domain Role: {6} ({7})\n" +
                "jj.exe: {8}   |   Toolkit Installed: {9}/{10} ({11})\n" +
                "Action Log: {12}",
                h.Hostname,
                h.CurrentUser,
                h.PrivilegeTier,
                h.OsProductName,
                h.OsBuild,
                h.OsVersion,
                h.DomainRole,
                h.PartOfDomain ? h.DomainName : "Workgroup",
                h.JjExePath ?? "Not installed",
                installedTools,
                toolItems.Count,
                _session.Toolkit.RootDir,
                _session.AuditTrail.GetMarkdownLogPath());

            LoadLogs();
        }

        public void LoadLogs()
        {
            _logGrid.ItemsSource = _session.AuditTrail.ReadRecent(100);
        }

        private static void OpenFolder(string path)
        {
            try
            {
                System.IO.Directory.CreateDirectory(path);
                Process.Start(new ProcessStartInfo { FileName = path, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not open folder: " + ex.Message, "WinCenter", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
    }
}
