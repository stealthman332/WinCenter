using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using WinCenter.Core.Scripts;
using WinCenter.Modules.Contracts;

namespace WinCenter.Gui.Views
{
    internal sealed class ScriptsTab : UserControl
    {
        private readonly WinCenterSession _session;
        private readonly Action<string> _setStatus;
        private readonly Action _onExecutionCompleted;

        private readonly TextBox _searchBox;
        private readonly ListBox _scriptList;
        private readonly TextBlock _selectedTitle;
        private readonly TextBlock _selectedMeta;
        private readonly ComboBox _privilegeCombo;
        private readonly TextBox _argsBox;
        private readonly Button _runButton;
        private readonly Button _cancelButton;
        private readonly TextBox _previewBox;
        private readonly TextBox _outputBox;

        private CancellationTokenSource _runCts;
        private ScriptDefinition _currentScript;

        public ScriptsTab(WinCenterSession session, Action<string> setStatus, Action onExecutionCompleted)
        {
            _session = session;
            _setStatus = setStatus;
            _onExecutionCompleted = onExecutionCompleted;

            var root = new Grid { Margin = new Thickness(12) };
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(290) });
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // Left column: Script list & search
            var leftDock = new DockPanel();
            var leftTop = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
            leftTop.Children.Add(new TextBlock
            {
                Text = "Available Scripts",
                FontSize = 14,
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            });

            _searchBox = ThemePalette.CreateInputBox();
            _searchBox.TextChanged += (s, e) => PopulateList();
            leftTop.Children.Add(_searchBox);

            var leftBtns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
            Button addLocalBtn = ThemePalette.CreateButton("Add Local .ps1...");
            addLocalBtn.Click += OnAddLocalScriptClick;
            Button reloadBtn = ThemePalette.CreateButton("Reload", margin: new Thickness(0));
            reloadBtn.Click += (s, e) =>
            {
                _session.Scripts.Reload();
                PopulateList();
            };
            leftBtns.Children.Add(addLocalBtn);
            leftBtns.Children.Add(reloadBtn);
            leftTop.Children.Add(leftBtns);

            DockPanel.SetDock(leftTop, Dock.Top);
            leftDock.Children.Add(leftTop);

            _scriptList = new ListBox
            {
                Background = ThemePalette.ConsoleBg,
                Foreground = ThemePalette.TextPrimary,
                BorderBrush = ThemePalette.BorderBrushColor,
                BorderThickness = new Thickness(1),
                DisplayMemberPath = "Name"
            };
            _scriptList.SelectionChanged += (s, e) => OnScriptSelected(_scriptList.SelectedItem as ScriptDefinition);
            leftDock.Children.Add(_scriptList);

            Border leftCard = ThemePalette.CreateCard(leftDock, new Thickness(0));
            Grid.SetColumn(leftCard, 0);
            root.Children.Add(leftCard);

            // Right column: Controls, source preview, live console
            var rightGrid = new Grid();
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var controlStack = new StackPanel();
            _selectedTitle = new TextBlock
            {
                Text = "Select a script",
                FontSize = 15,
                FontWeight = FontWeights.Bold,
                Foreground = ThemePalette.TextPrimary
            };
            _selectedMeta = new TextBlock
            {
                FontSize = 12,
                Foreground = ThemePalette.TextMuted,
                Margin = new Thickness(0, 2, 0, 8),
                TextWrapping = TextWrapping.Wrap
            };
            controlStack.Children.Add(_selectedTitle);
            controlStack.Children.Add(_selectedMeta);

            var actionRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            actionRow.Children.Add(new TextBlock
            {
                Text = "Privilege:",
                Foreground = ThemePalette.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0)
            });

            _privilegeCombo = ThemePalette.CreateComboBox(160, "Run as Administrator", "Run as Current User");
            _privilegeCombo.Margin = new Thickness(0, 0, 12, 0);
            actionRow.Children.Add(_privilegeCombo);

            actionRow.Children.Add(new TextBlock
            {
                Text = "Arguments:",
                Foreground = ThemePalette.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0)
            });

            _argsBox = ThemePalette.CreateInputBox();
            _argsBox.Width = 220;
            _argsBox.Margin = new Thickness(0, 0, 12, 0);
            actionRow.Children.Add(_argsBox);

            _runButton = ThemePalette.CreateButton("Run Script", ThemePalette.Brush("#0284C7"));
            _runButton.Click += OnRunClick;
            actionRow.Children.Add(_runButton);

            _cancelButton = ThemePalette.CreateButton("Cancel", ThemePalette.Brush("#991B1B"));
            _cancelButton.IsEnabled = false;
            _cancelButton.Click += (s, e) =>
            {
                if (_runCts != null)
                {
                    _runCts.Cancel();
                }
            };
            actionRow.Children.Add(_cancelButton);

            Button clearBtn = ThemePalette.CreateButton("Clear Output", margin: new Thickness(0));
            clearBtn.Click += (s, e) => _outputBox.Clear();
            actionRow.Children.Add(clearBtn);

            controlStack.Children.Add(actionRow);
            Border controlCard = ThemePalette.CreateCard(controlStack, new Thickness(0, 0, 0, 10));
            Grid.SetRow(controlCard, 0);
            rightGrid.Children.Add(controlCard);

            // Preview card
            var previewDock = new DockPanel();
            var previewHeader = new TextBlock
            {
                Text = "Script Source Preview (Read-Only)",
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            };
            DockPanel.SetDock(previewHeader, Dock.Top);
            previewDock.Children.Add(previewHeader);

            _previewBox = ThemePalette.CreateInputBox(readOnly: true);
            _previewBox.AcceptsReturn = true;
            _previewBox.FontFamily = new FontFamily("Consolas");
            _previewBox.FontSize = 12;
            _previewBox.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            _previewBox.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
            previewDock.Children.Add(_previewBox);

            Border previewCard = ThemePalette.CreateCard(previewDock, new Thickness(0, 0, 0, 10));
            Grid.SetRow(previewCard, 1);
            rightGrid.Children.Add(previewCard);

            // Output card
            var outputDock = new DockPanel();
            var outputHeader = new TextBlock
            {
                Text = "Execution Output",
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            };
            DockPanel.SetDock(outputHeader, Dock.Top);
            outputDock.Children.Add(outputHeader);

            _outputBox = ThemePalette.CreateInputBox(readOnly: true);
            _outputBox.AcceptsReturn = true;
            _outputBox.FontFamily = new FontFamily("Consolas");
            _outputBox.FontSize = 12;
            _outputBox.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            _outputBox.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
            outputDock.Children.Add(_outputBox);

            Border outputCard = ThemePalette.CreateCard(outputDock, new Thickness(0));
            Grid.SetRow(outputCard, 2);
            rightGrid.Children.Add(outputCard);

            Grid.SetColumn(rightGrid, 2);
            root.Children.Add(rightGrid);

            Content = root;
            PopulateList();
        }

        private void PopulateList()
        {
            string previousId = _currentScript != null ? _currentScript.Id : null;
            string filter = (_searchBox.Text ?? string.Empty).Trim();
            IList<ScriptDefinition> all = _session.Scripts.GetScripts();
            List<ScriptDefinition> filtered = string.IsNullOrEmpty(filter)
                ? all.ToList()
                : all.Where(s =>
                    s.Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    s.Category.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0).ToList();

            _scriptList.ItemsSource = filtered;
            if (filtered.Count > 0)
            {
                ScriptDefinition match = previousId != null
                    ? filtered.FirstOrDefault(s => s.Id.Equals(previousId, StringComparison.OrdinalIgnoreCase))
                    : null;
                _scriptList.SelectedItem = match ?? filtered[0];
            }
        }

        private void OnScriptSelected(ScriptDefinition script)
        {
            _currentScript = script;
            if (script == null)
            {
                _selectedTitle.Text = "Select a script";
                _selectedMeta.Text = string.Empty;
                _previewBox.Text = string.Empty;
                return;
            }

            _selectedTitle.Text = script.Name;
            string paramHint = script.ParameterNames.Count > 0
                ? " | Params: " + string.Join(", ", script.ParameterNames)
                : string.Empty;
            _selectedMeta.Text = string.Format("Category: {0} | Source: {1} | Risk: {2}{3}\n{4}",
                script.Category, script.SourceKind, script.Risk, paramHint, script.Description);
            _privilegeCombo.SelectedIndex = script.DefaultElevation == ScriptElevation.Administrator ? 0 : 1;
            _previewBox.Text = script.Content ?? string.Empty;
        }

        private void OnAddLocalScriptClick(object sender, RoutedEventArgs e)
        {
            var dialog = new OpenFileDialog
            {
                Filter = "PowerShell Scripts (*.ps1)|*.ps1|All Files (*.*)|*.*",
                Title = "Select a PowerShell Script"
            };

            if (dialog.ShowDialog() == true)
            {
                try
                {
                    ScriptDefinition added = _session.Scripts.AddLocalScript(dialog.FileName);
                    PopulateList();
                    _scriptList.SelectedItem = added;
                    _setStatus("Loaded local script: " + added.Name);
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Failed to load script: " + ex.Message, "WinCenter", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private async void OnRunClick(object sender, RoutedEventArgs e)
        {
            if (_currentScript == null)
            {
                return;
            }

            ScriptElevation elevation = _privilegeCombo.SelectedIndex == 0
                ? ScriptElevation.Administrator
                : ScriptElevation.CurrentUser;

            if (_currentScript.Risk == ScriptRiskLevel.Mutating)
            {
                MessageBoxResult confirm = MessageBox.Show(
                    string.Format("Execute '{0}' as {1}?\n\n{2}",
                        _currentScript.Name,
                        elevation,
                        _currentScript.Description),
                    "Confirm Script Execution",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (confirm != MessageBoxResult.Yes)
                {
                    return;
                }
            }

            _runButton.IsEnabled = false;
            _cancelButton.IsEnabled = true;
            _runCts = new CancellationTokenSource();
            AppendOutput(string.Format("--- Running {0} ({1}) ---", _currentScript.Name, elevation));
            _setStatus("Running script: " + _currentScript.Name + "...");

            try
            {
                ScriptExecutionResult result = await _session.Scripts.ExecuteAsync(
                    _currentScript,
                    elevation,
                    _argsBox.Text,
                    line => Dispatcher.BeginInvoke(new Action(() => AppendOutput(line))),
                    _runCts.Token);

                if (!string.IsNullOrWhiteSpace(result.ErrorMessage))
                {
                    AppendOutput("[ERROR] " + result.ErrorMessage);
                }
                AppendOutput(string.Format("--- Finished with exit code {0} ---", result.ExitCode));
                _setStatus(string.Format("Script {0} finished (exit code {1}).", _currentScript.Name, result.ExitCode));
                if (_onExecutionCompleted != null)
                {
                    _onExecutionCompleted();
                }
            }
            catch (Exception ex)
            {
                AppendOutput("[EXCEPTION] " + ex.Message);
                _setStatus("Script failed: " + ex.Message);
            }
            finally
            {
                _runButton.IsEnabled = true;
                _cancelButton.IsEnabled = false;
                if (_runCts != null)
                {
                    _runCts.Dispose();
                    _runCts = null;
                }
            }
        }

        private void AppendOutput(string line)
        {
            _outputBox.AppendText(line + Environment.NewLine);
            _outputBox.ScrollToEnd();
        }
    }
}
