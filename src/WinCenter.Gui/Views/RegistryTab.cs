using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Microsoft.Win32;
using WinCenter.Core.Registry;
using WinCenter.Modules.Contracts;

namespace WinCenter.Gui.Views
{
    internal sealed class RegistryNodeTag
    {
        public string Hive { get; set; }
        public string SubKeyPath { get; set; }
        public RegistryView View { get; set; }
        public bool LoadedChildren { get; set; }
    }

    internal sealed class RegistryTab : UserControl
    {
        private readonly WinCenterSession _session;
        private readonly Action<string> _setStatus;
        private readonly Action _onChanged;

        private readonly TabControl _modeTabs;

        // Hotspots & Diff controls
        private readonly ComboBox _categoryCombo;
        private readonly ComboBox _hotspotViewCombo;
        private readonly CheckBox _onlyRiskCheck;
        private readonly DataGrid _hotspotsGrid;
        private readonly DataGrid _diffGrid;
        private readonly TextBlock _hotspotSummary;
        private IList<RegistryHotspotFinding> _hotspotFindings = new List<RegistryHotspotFinding>();

        // Hive Browser & Search controls
        private readonly ComboBox _browserHiveCombo;
        private readonly ComboBox _browserViewCombo;
        private readonly TextBox _addressBox;
        private readonly TextBox _searchBox;
        private readonly TreeView _hiveTree;
        private readonly TextBlock _aclLabel;
        private readonly DataGrid _valuesGrid;
        private readonly DataGrid _searchResultsGrid;

        private CancellationTokenSource _searchCts;
        private string _selectedHive = "HKLM";
        private string _selectedSubKey = string.Empty;
        private RegistryView _selectedView = RegistryView.Registry64;

        public RegistryTab(WinCenterSession session, Action<string> setStatus, Action onChanged)
        {
            _session = session;
            _setStatus = setStatus;
            _onChanged = onChanged;

            _modeTabs = new TabControl
            {
                Background = ThemePalette.WindowBg,
                BorderBrush = ThemePalette.BorderBrushColor,
                Margin = new Thickness(10)
            };

            // Sub-tab 1: Security Hotspots & Snapshot Diff
            var hotspotsRoot = new Grid { Margin = new Thickness(8) };
            hotspotsRoot.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            hotspotsRoot.RowDefinitions.Add(new RowDefinition { Height = new GridLength(2, GridUnitType.Star) });
            hotspotsRoot.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var hotspotTop = new StackPanel();
            var hControls = new WrapPanel { Margin = new Thickness(0, 0, 0, 8), VerticalAlignment = VerticalAlignment.Center };

            hControls.Children.Add(new TextBlock { Text = "Category:", Foreground = ThemePalette.TextMuted, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) });
            _categoryCombo = ThemePalette.CreateComboBox(130, "All", "Persistence", "Policies", "IFEO", "LSA", "Services", "Winlogon");
            _categoryCombo.Margin = new Thickness(0, 0, 10, 0);
            _categoryCombo.SelectionChanged += (s, e) => FilterHotspots();
            hControls.Children.Add(_categoryCombo);

            _hotspotViewCombo = ThemePalette.CreateComboBox(120, "64 + 32-bit", "64-bit Only", "32-bit Only");
            _hotspotViewCombo.Margin = new Thickness(0, 0, 10, 0);
            hControls.Children.Add(_hotspotViewCombo);

            Button scanBtn = ThemePalette.CreateButton("Scan Hotspots", ThemePalette.Brush("#0284C7"));
            scanBtn.Click += async (s, e) => await ScanHotspotsAsync();
            hControls.Children.Add(scanBtn);

            Button snapBtn = ThemePalette.CreateButton("Save Snapshot");
            snapBtn.Click += OnSaveSnapshotClick;
            hControls.Children.Add(snapBtn);

            Button diffBtn = ThemePalette.CreateButton("Diff vs Snapshot...");
            diffBtn.Click += OnDiffSnapshotClick;
            hControls.Children.Add(diffBtn);

            Button jumpFromHotspotBtn = ThemePalette.CreateButton("Open in Browser");
            jumpFromHotspotBtn.Click += (s, e) => JumpSelectedHotspotToBrowser();
            hControls.Children.Add(jumpFromHotspotBtn);

            _onlyRiskCheck = new CheckBox
            {
                Content = "Warnings/Critical Only",
                Foreground = ThemePalette.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            };
            _onlyRiskCheck.Checked += (s, e) => FilterHotspots();
            _onlyRiskCheck.Unchecked += (s, e) => FilterHotspots();
            hControls.Children.Add(_onlyRiskCheck);

            hotspotTop.Children.Add(hControls);
            _hotspotSummary = new TextBlock
            {
                Text = "Click 'Scan Hotspots' to probe Persistence, Policies, IFEO, LSA, Winlogon, and Service keys across 64-bit and 32-bit views.",
                Foreground = ThemePalette.TextMuted
            };
            hotspotTop.Children.Add(_hotspotSummary);

            Border hTopCard = ThemePalette.CreateCard(hotspotTop);
            Grid.SetRow(hTopCard, 0);
            hotspotsRoot.Children.Add(hTopCard);

            _hotspotsGrid = ThemePalette.CreateStyledGrid();
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "Risk", Binding = new Binding("Risk"), Width = 75 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "Category", Binding = new Binding("Category"), Width = 90 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "Hive", Binding = new Binding("Hive"), Width = 55 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "View", Binding = new Binding("ViewLabel"), Width = 60 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "Key Path", Binding = new Binding("KeyPath"), Width = 240 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "Value", Binding = new Binding("ValueName"), Width = 130 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "Data", Binding = new Binding("Data"), Width = 220 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "Binary Trust / Indicators", Binding = new Binding("BinaryStatus"), Width = 210 });
            _hotspotsGrid.Columns.Add(new DataGridTextColumn { Header = "ACL Status", Binding = new Binding("AclStatus"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });

            Border hGridCard = ThemePalette.CreateCard(_hotspotsGrid, new Thickness(0, 0, 0, 10));
            Grid.SetRow(hGridCard, 1);
            hotspotsRoot.Children.Add(hGridCard);

            var diffDock = new DockPanel();
            var diffHeader = new TextBlock
            {
                Text = "Baseline Snapshot Differences",
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            };
            DockPanel.SetDock(diffHeader, Dock.Top);
            diffDock.Children.Add(diffHeader);

            _diffGrid = ThemePalette.CreateStyledGrid();
            _diffGrid.Columns.Add(new DataGridTextColumn { Header = "Change", Binding = new Binding("Kind"), Width = 80 });
            _diffGrid.Columns.Add(new DataGridTextColumn { Header = "Hive", Binding = new Binding("Hive"), Width = 55 });
            _diffGrid.Columns.Add(new DataGridTextColumn { Header = "View", Binding = new Binding("ViewLabel"), Width = 60 });
            _diffGrid.Columns.Add(new DataGridTextColumn { Header = "Key Path", Binding = new Binding("KeyPath"), Width = 240 });
            _diffGrid.Columns.Add(new DataGridTextColumn { Header = "Value", Binding = new Binding("ValueName"), Width = 130 });
            _diffGrid.Columns.Add(new DataGridTextColumn { Header = "Baseline", Binding = new Binding("BaselineData"), Width = 200 });
            _diffGrid.Columns.Add(new DataGridTextColumn { Header = "Current", Binding = new Binding("CurrentData"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
            diffDock.Children.Add(_diffGrid);

            Border diffCard = ThemePalette.CreateCard(diffDock, new Thickness(0));
            Grid.SetRow(diffCard, 2);
            hotspotsRoot.Children.Add(diffCard);

            _modeTabs.Items.Add(CreateSubTab("Security Hotspots & Diff", hotspotsRoot));

            // Sub-tab 2: Dynamic Hive Browser & Multi-Key Search
            var browserRoot = new Grid { Margin = new Thickness(8) };
            browserRoot.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            browserRoot.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var navWrap = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            _browserHiveCombo = ThemePalette.CreateComboBox(80, "HKLM", "HKCU", "HKU", "HKCR", "HKCC");
            _browserHiveCombo.Margin = new Thickness(0, 0, 8, 0);
            _browserHiveCombo.SelectionChanged += (s, e) => ReloadTreeRoot();
            navWrap.Children.Add(_browserHiveCombo);

            _browserViewCombo = ThemePalette.CreateComboBox(85, "64-bit", "32-bit");
            _browserViewCombo.Margin = new Thickness(0, 0, 8, 0);
            _browserViewCombo.SelectionChanged += (s, e) => ReloadTreeRoot();
            navWrap.Children.Add(_browserViewCombo);

            _addressBox = ThemePalette.CreateInputBox(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
            _addressBox.Width = 340;
            _addressBox.Margin = new Thickness(0, 0, 8, 0);
            navWrap.Children.Add(_addressBox);

            Button goBtn = ThemePalette.CreateButton("Jump", ThemePalette.Brush("#0284C7"));
            goBtn.Click += (s, e) => JumpToAddress(_addressBox.Text);
            navWrap.Children.Add(goBtn);

            Button backupKeyBtn = ThemePalette.CreateButton("Backup .reg");
            backupKeyBtn.Click += OnBackupCurrentKeyClick;
            navWrap.Children.Add(backupKeyBtn);

            Button aclFixBtn = ThemePalette.CreateButton("Take Ownership / Restore ACL", ThemePalette.Brush("#B45309"));
            aclFixBtn.Click += OnTakeOwnershipClick;
            navWrap.Children.Add(aclFixBtn);

            _searchBox = ThemePalette.CreateInputBox();
            _searchBox.Width = 170;
            _searchBox.Margin = new Thickness(6, 0, 6, 0);
            navWrap.Children.Add(_searchBox);

            Button searchBtn = ThemePalette.CreateButton("Search Subtree", margin: new Thickness(0));
            searchBtn.Click += async (s, e) => await RunSubtreeSearchAsync();
            navWrap.Children.Add(searchBtn);

            Border navCard = ThemePalette.CreateCard(navWrap);
            Grid.SetRow(navCard, 0);
            browserRoot.Children.Add(navCard);

            var browserSplit = new Grid();
            browserSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(310) });
            browserSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            browserSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _hiveTree = new TreeView
            {
                Background = ThemePalette.ConsoleBg,
                Foreground = ThemePalette.TextPrimary,
                BorderBrush = ThemePalette.BorderBrushColor,
                BorderThickness = new Thickness(1)
            };
            _hiveTree.SelectedItemChanged += OnTreeSelectionChanged;

            Border treeCard = ThemePalette.CreateCard(_hiveTree, new Thickness(0));
            Grid.SetColumn(treeCard, 0);
            browserSplit.Children.Add(treeCard);

            var rightGrid = new Grid();
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(3, GridUnitType.Star) });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(2, GridUnitType.Star) });

            _aclLabel = new TextBlock
            {
                Text = "Select a key to inspect values and permissions.",
                Foreground = ThemePalette.TextMuted,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap
            };
            Border aclCard = ThemePalette.CreateCard(_aclLabel);
            Grid.SetRow(aclCard, 0);
            rightGrid.Children.Add(aclCard);

            _valuesGrid = ThemePalette.CreateStyledGrid();
            _valuesGrid.Columns.Add(new DataGridTextColumn { Header = "Value Name", Binding = new Binding("Name"), Width = 180 });
            _valuesGrid.Columns.Add(new DataGridTextColumn { Header = "Type", Binding = new Binding("Kind"), Width = 100 });
            _valuesGrid.Columns.Add(new DataGridTextColumn { Header = "Data", Binding = new Binding("Data"), Width = 280 });
            _valuesGrid.Columns.Add(new DataGridTextColumn { Header = "Binary Trust / Notes", Binding = new Binding("BinaryStatus"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });

            Border valCard = ThemePalette.CreateCard(_valuesGrid, new Thickness(0, 0, 0, 10));
            Grid.SetRow(valCard, 1);
            rightGrid.Children.Add(valCard);

            var searchDock = new DockPanel();
            var searchTitle = new TextBlock
            {
                Text = "Subtree Search Results (Click row to jump)",
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            };
            DockPanel.SetDock(searchTitle, Dock.Top);
            searchDock.Children.Add(searchTitle);

            _searchResultsGrid = ThemePalette.CreateStyledGrid();
            _searchResultsGrid.Columns.Add(new DataGridTextColumn { Header = "Key Path", Binding = new Binding("KeyPath"), Width = 280 });
            _searchResultsGrid.Columns.Add(new DataGridTextColumn { Header = "Value", Binding = new Binding("ValueName"), Width = 140 });
            _searchResultsGrid.Columns.Add(new DataGridTextColumn { Header = "Data", Binding = new Binding("Data"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
            _searchResultsGrid.SelectionChanged += (s, e) =>
            {
                var row = _searchResultsGrid.SelectedItem as RegistryHotspotFinding;
                if (row != null)
                {
                    JumpToAddress(row.Hive + "\\" + row.KeyPath);
                }
            };
            searchDock.Children.Add(_searchResultsGrid);

            Border searchCard = ThemePalette.CreateCard(searchDock, new Thickness(0));
            Grid.SetRow(searchCard, 2);
            rightGrid.Children.Add(searchCard);

            Grid.SetColumn(rightGrid, 2);
            browserSplit.Children.Add(rightGrid);

            Grid.SetRow(browserSplit, 1);
            browserRoot.Children.Add(browserSplit);

            _modeTabs.Items.Add(CreateSubTab("Dynamic Hive Browser & Search", browserRoot));

            Content = _modeTabs;
            ReloadTreeRoot();
        }

        private async System.Threading.Tasks.Task ScanHotspotsAsync()
        {
            string viewChoice = _hotspotViewCombo.SelectedItem as string ?? "64 + 32-bit";
            bool inc64 = viewChoice != "32-bit Only";
            bool inc32 = viewChoice != "64-bit Only";

            _setStatus("Scanning Registry security hotspots...");
            try
            {
                _hotspotFindings = await _session.Registry.ScanHotspotsAsync(inc64, inc32, null);
                FilterHotspots();
                int warnOrCrit = _hotspotFindings.Count(f => f.Risk == "Warning" || f.Risk == "Critical");
                _hotspotSummary.Text = string.Format(
                    "Found {0} hotspot item(s) across configured locations ({1} Warning/Critical requiring review).",
                    _hotspotFindings.Count,
                    warnOrCrit);
                _setStatus("Registry hotspot scan complete.");
                if (_onChanged != null) _onChanged();
            }
            catch (Exception ex)
            {
                _setStatus("Hotspot scan failed: " + ex.Message);
            }
        }

        private void FilterHotspots()
        {
            string cat = _categoryCombo.SelectedItem as string ?? "All";
            IEnumerable<RegistryHotspotFinding> filtered = _hotspotFindings;
            if (!cat.Equals("All", StringComparison.OrdinalIgnoreCase))
            {
                filtered = filtered.Where(f => string.Equals(f.Category, cat, StringComparison.OrdinalIgnoreCase));
            }
            if (_onlyRiskCheck.IsChecked == true)
            {
                filtered = filtered.Where(f => f.Risk == "Warning" || f.Risk == "Critical" || f.AccessDenied || f.AclTampered);
            }
            _hotspotsGrid.ItemsSource = filtered.ToList();
        }

        private void OnSaveSnapshotClick(object sender, RoutedEventArgs e)
        {
            var dlg = new SaveFileDialog
            {
                Filter = "JSON Snapshot (*.json)|*.json",
                FileName = "registry-hotspots-" + Environment.MachineName + ".json"
            };

            if (dlg.ShowDialog() == true)
            {
                try
                {
                    string path = _session.Registry.SaveSnapshot(dlg.FileName);
                    _setStatus("Saved snapshot: " + path);
                    if (_onChanged != null) _onChanged();
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Failed to save snapshot: " + ex.Message, "WinCenter Registry", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private void OnDiffSnapshotClick(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Filter = "JSON Snapshot (*.json)|*.json",
                Title = "Select Baseline Registry Snapshot"
            };

            if (dlg.ShowDialog() == true)
            {
                try
                {
                    IList<RegistryDiffItem> diffs = _session.Registry.DiffAgainstSnapshotFile(dlg.FileName);
                    _diffGrid.ItemsSource = diffs;
                    _setStatus(string.Format("Snapshot diff complete: {0} change(s).", diffs.Count));
                    if (_onChanged != null) _onChanged();
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Failed to diff snapshot: " + ex.Message, "WinCenter Registry", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private void JumpSelectedHotspotToBrowser()
        {
            var selected = _hotspotsGrid.SelectedItem as RegistryHotspotFinding;
            if (selected == null)
            {
                return;
            }

            _browserHiveCombo.SelectedItem = selected.Hive;
            _browserViewCombo.SelectedItem = selected.ViewLabel == "32-bit" ? "32-bit" : "64-bit";
            JumpToAddress(selected.Hive + "\\" + selected.KeyPath);
            _modeTabs.SelectedIndex = 1;
        }

        private void ReloadTreeRoot()
        {
            _selectedHive = _browserHiveCombo.SelectedItem as string ?? "HKLM";
            _selectedView = (_browserViewCombo.SelectedItem as string) == "32-bit" ? RegistryView.Registry32 : RegistryView.Registry64;

            _hiveTree.Items.Clear();
            TreeViewItem rootNode = CreateTreeNode(_selectedHive, string.Empty, _selectedHive);
            _hiveTree.Items.Add(rootNode);
            rootNode.IsExpanded = true;
            InspectAndDisplayKey(_selectedHive, string.Empty, _selectedView);
        }

        private TreeViewItem CreateTreeNode(string display, string subKeyPath, string hive)
        {
            var item = new TreeViewItem
            {
                Header = display,
                Foreground = ThemePalette.TextPrimary,
                Tag = new RegistryNodeTag
                {
                    Hive = hive,
                    SubKeyPath = subKeyPath,
                    View = _selectedView
                }
            };
            item.Items.Add("Loading...");
            item.Expanded += OnNodeExpanded;
            return item;
        }

        private void OnNodeExpanded(object sender, RoutedEventArgs e)
        {
            var item = sender as TreeViewItem;
            var tag = item != null ? item.Tag as RegistryNodeTag : null;
            if (tag == null || tag.LoadedChildren)
            {
                return;
            }

            tag.LoadedChildren = true;
            item.Items.Clear();
            RegistryKeyInspection inspection = _session.Registry.InspectKey(tag.Hive, tag.SubKeyPath, tag.View);
            if (inspection.AccessDenied)
            {
                item.Items.Add(new TreeViewItem { Header = "(Access Denied)", Foreground = ThemePalette.Danger });
                return;
            }

            foreach (string childName in inspection.SubKeyNames)
            {
                string childPath = string.IsNullOrEmpty(tag.SubKeyPath)
                    ? childName
                    : tag.SubKeyPath + "\\" + childName;
                item.Items.Add(CreateTreeNode(childName, childPath, tag.Hive));
            }
        }

        private void OnTreeSelectionChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
        {
            var item = e.NewValue as TreeViewItem;
            var tag = item != null ? item.Tag as RegistryNodeTag : null;
            if (tag == null)
            {
                return;
            }

            InspectAndDisplayKey(tag.Hive, tag.SubKeyPath, tag.View);
        }

        private void JumpToAddress(string rawPath)
        {
            string hive;
            string subKey;
            if (!RegistryInspector.TryParseFullPath(rawPath, out hive, out subKey))
            {
                MessageBox.Show("Enter a valid path starting with HKLM, HKCU, HKU, HKCR, or HKCC.", "WinCenter Registry", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            _browserHiveCombo.SelectedItem = hive;
            RegistryView view = (_browserViewCombo.SelectedItem as string) == "32-bit"
                ? RegistryView.Registry32
                : RegistryView.Registry64;

            InspectAndDisplayKey(hive, subKey, view);
        }

        private void InspectAndDisplayKey(string hive, string subKey, RegistryView view)
        {
            _selectedHive = hive;
            _selectedSubKey = subKey ?? string.Empty;
            _selectedView = view;
            _addressBox.Text = string.IsNullOrEmpty(_selectedSubKey) ? hive : hive + "\\" + _selectedSubKey;

            RegistryKeyInspection info = _session.Registry.InspectKey(hive, _selectedSubKey, view);
            if (!info.Exists)
            {
                _aclLabel.Text = string.Format("{0} ({1}): Key does not exist.", _addressBox.Text, info.ViewLabel);
                _aclLabel.Foreground = ThemePalette.Warning;
                _valuesGrid.ItemsSource = null;
                return;
            }

            if (info.AccessDenied)
            {
                _aclLabel.Text = string.Format("{0} ({1}): ACCESS DENIED. Click 'Take Ownership / Restore ACL' when elevated.", _addressBox.Text, info.ViewLabel);
                _aclLabel.Foreground = ThemePalette.Danger;
                _valuesGrid.ItemsSource = null;
                return;
            }

            _aclLabel.Text = string.Format("{0} ({1})  |  {2}",
                _addressBox.Text,
                info.ViewLabel,
                info.Acl != null ? info.Acl.Summary : "ACL unavailable");
            _aclLabel.Foreground = (info.Acl != null && info.Acl.IsTampered) ? ThemePalette.Warning : ThemePalette.TextMuted;
            _valuesGrid.ItemsSource = info.Values;
        }

        private void OnBackupCurrentKeyClick(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_selectedSubKey))
            {
                MessageBox.Show("Select or jump to a specific subkey (not the hive root) before exporting a .reg backup.", "WinCenter Registry", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            try
            {
                string path = _session.Registry.BackupKeyToReg(_selectedHive, _selectedSubKey, _selectedView);
                MessageBox.Show(path != null ? "Exported backup to:\n" + path : "Key does not exist.", "WinCenter Registry", MessageBoxButton.OK, MessageBoxImage.Information);
                if (_onChanged != null) _onChanged();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Backup failed: " + ex.Message, "WinCenter Registry", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OnTakeOwnershipClick(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_selectedSubKey))
            {
                return;
            }

            MessageBoxResult confirm = MessageBox.Show(
                string.Format("Take ownership as Administrators and remove explicit Deny ACEs on:\n{0}\\{1} ({2})?",
                    _selectedHive, _selectedSubKey, _selectedView),
                "Confirm Registry ACL Recovery",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (confirm != MessageBoxResult.Yes)
            {
                return;
            }

            if (_session.Registry.TakeOwnershipAndRestoreAdminAccess(_selectedHive, _selectedSubKey, _selectedView, out string error))
            {
                InspectAndDisplayKey(_selectedHive, _selectedSubKey, _selectedView);
                _setStatus("Restored Administrators ownership and permissions.");
                if (_onChanged != null) _onChanged();
            }
            else
            {
                MessageBox.Show("Could not restore key permissions: " + error, "WinCenter Registry", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async System.Threading.Tasks.Task RunSubtreeSearchAsync()
        {
            string query = (_searchBox.Text ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(query))
            {
                return;
            }

            if (_searchCts != null)
            {
                _searchCts.Cancel();
                _searchCts.Dispose();
            }
            _searchCts = new CancellationTokenSource();

            _setStatus("Searching registry subtree for '" + query + "'...");
            try
            {
                IList<RegistryHotspotFinding> hits = await _session.Registry.SearchAsync(
                    _selectedHive,
                    _selectedSubKey,
                    _selectedView,
                    query,
                    200,
                    _searchCts.Token);
                _searchResultsGrid.ItemsSource = hits;
                _setStatus(string.Format("Registry search found {0} match(es).", hits.Count));
            }
            catch (Exception ex)
            {
                _setStatus("Registry search failed: " + ex.Message);
            }
        }

        private static TabItem CreateSubTab(string title, UIElement content)
        {
            return new TabItem
            {
                Style = ThemePalette.CreateDarkTabItemStyle(),
                Header = new TextBlock { Text = title, FontWeight = FontWeights.SemiBold },
                Content = content
            };
        }
    }
}
