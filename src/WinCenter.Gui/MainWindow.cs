using System;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using WinCenter.Core.Host;
using WinCenter.Core.Security;
using WinCenter.Gui.Views;
using WinCenter.Modules.Contracts;

namespace WinCenter.Gui
{
    internal sealed class MainWindow : Window
    {
        private readonly WinCenterSession _session;
        private readonly TextBlock _statusBarText;
        private readonly OverviewTab _overviewTab;
        private readonly ScriptsTab _scriptsTab;
        private readonly ToolkitTab _toolkitTab;
        private readonly DefenderTab _defenderTab;
        private readonly RegistryTab _registryTab;

        public MainWindow(WinCenterSession session)
        {
            _session = session ?? throw new ArgumentNullException(nameof(session));

            Title = "WinCenter v0.2.0 - Cyber Defense and Auditing Multitool";
            Width = 1160;
            Height = 760;
            MinWidth = 900;
            MinHeight = 600;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = ThemePalette.WindowBg;
            Foreground = ThemePalette.TextPrimary;

            var layout = new DockPanel();

            // Header bar
            Border header = BuildHeaderBar();
            DockPanel.SetDock(header, Dock.Top);
            layout.Children.Add(header);

            // Bottom status bar
            _statusBarText = new TextBlock
            {
                Text = "Ready.",
                Foreground = ThemePalette.TextMuted,
                FontSize = 12
            };
            var statusBorder = new Border
            {
                Background = ThemePalette.SurfaceBg,
                BorderBrush = ThemePalette.BorderBrushColor,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(14, 6, 14, 6),
                Child = _statusBarText
            };
            DockPanel.SetDock(statusBorder, Dock.Bottom);
            layout.Children.Add(statusBorder);

            // Tabs
            _overviewTab = new OverviewTab(_session);
            _scriptsTab = new ScriptsTab(_session, SetStatus, () => _overviewTab.Refresh());
            _toolkitTab = new ToolkitTab(_session, SetStatus, () => _overviewTab.Refresh());
            _defenderTab = new DefenderTab(_session, SetStatus, () => _overviewTab.Refresh());
            _registryTab = new RegistryTab(_session, SetStatus, () => _overviewTab.Refresh());

            var tabs = new TabControl
            {
                Background = ThemePalette.WindowBg,
                BorderBrush = ThemePalette.BorderBrushColor,
                Margin = new Thickness(8)
            };

            tabs.Items.Add(CreateTab("Overview & Logs", _overviewTab));
            tabs.Items.Add(CreateTab("PowerShell Scripts", _scriptsTab));
            tabs.Items.Add(CreateTab("Toolkit & Resources", _toolkitTab));
            tabs.Items.Add(CreateTab("Defender & Security", _defenderTab));
            tabs.Items.Add(CreateTab("Registry Inspector", _registryTab));

            layout.Children.Add(tabs);
            Content = layout;
        }

        private Border BuildHeaderBar()
        {
            HostContext h = _session.Host;

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var leftStack = new StackPanel();
            leftStack.Children.Add(new TextBlock
            {
                Text = "WinCenter v0.2.0",
                FontSize = 18,
                FontWeight = FontWeights.Bold,
                Foreground = ThemePalette.TextPrimary
            });
            leftStack.Children.Add(new TextBlock
            {
                Text = string.Format("{0}  |  {1}  |  {2}",
                    h.Hostname,
                    h.OsProductName,
                    h.DomainRole),
                FontSize = 12,
                Foreground = ThemePalette.TextMuted
            });
            Grid.SetColumn(leftStack, 0);
            grid.Children.Add(leftStack);

            var rightPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            SolidColorBrush privBrush = h.PrivilegeTier == PrivilegeTier.StandardUser
                ? ThemePalette.Warning
                : ThemePalette.Success;

            var privBadge = new Border
            {
                Background = ThemePalette.ConsoleBg,
                BorderBrush = privBrush,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(10, 4, 10, 4),
                Margin = new Thickness(0, 0, 8, 0),
                Child = new TextBlock
                {
                    Text = "Privilege: " + h.PrivilegeTier,
                    Foreground = privBrush,
                    FontWeight = FontWeights.SemiBold,
                    FontSize = 12
                }
            };
            rightPanel.Children.Add(privBadge);

            if (h.PrivilegeTier == PrivilegeTier.StandardUser)
            {
                Button elevateBtn = ThemePalette.CreateButton("Relaunch as Admin", ThemePalette.Brush("#B45309"), new Thickness(0));
                elevateBtn.Click += (s, e) =>
                {
                    string exePath = Process.GetCurrentProcess().MainModule.FileName;
                    if (PrivilegeManager.RelaunchAsAdministrator(exePath, new string[0]))
                    {
                        Application.Current.Shutdown();
                    }
                };
                rightPanel.Children.Add(elevateBtn);
            }
            else if (h.PrivilegeTier == PrivilegeTier.Administrator)
            {
                Button sysBtn = ThemePalette.CreateButton("Fix Defender as SYSTEM", ThemePalette.Brush("#7C2D12"), new Thickness(0));
                sysBtn.ToolTip = "Executes WinCenter Defender audit + remediation under NT AUTHORITY\\SYSTEM via an ephemeral scheduled task.";
                sysBtn.Click += async (s, e) =>
                {
                    MessageBoxResult confirm = MessageBox.Show(
                        "Run 'WinCenter.exe audit defender --fix' under NT AUTHORITY\\SYSTEM via an ephemeral scheduled task?",
                        "Run Defender Fix as SYSTEM",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning);
                    if (confirm != MessageBoxResult.Yes) return;

                    string exePath = Process.GetCurrentProcess().MainModule.FileName;
                    SetStatus("Running Defender remediation as NT AUTHORITY\\SYSTEM...");
                    sysBtn.IsEnabled = false;
                    try
                    {
                        var res = await System.Threading.Tasks.Task.Run(() =>
                        {
                            bool ok = PrivilegeManager.RunCommandAsSystemAndCapture(
                                exePath,
                                "audit defender --fix",
                                60,
                                out string output,
                                out int exitCode,
                                out string error);
                            return Tuple.Create(ok, output, exitCode, error);
                        });

                        _overviewTab.Refresh();
                        string body = !string.IsNullOrWhiteSpace(res.Item2) ? res.Item2 : (res.Item4 ?? "No output.");
                        MessageBox.Show(
                            body,
                            res.Item1 ? "SYSTEM Task Completed (Exit 0)" : "SYSTEM Task Result (Exit " + res.Item3 + ")",
                            MessageBoxButton.OK,
                            res.Item1 ? MessageBoxImage.Information : MessageBoxImage.Warning);
                        SetStatus("SYSTEM Defender task finished.");
                    }
                    finally
                    {
                        sysBtn.IsEnabled = true;
                    }
                };
                rightPanel.Children.Add(sysBtn);
            }

            Grid.SetColumn(rightPanel, 1);
            grid.Children.Add(rightPanel);

            return new Border
            {
                Background = ThemePalette.SurfaceBg,
                BorderBrush = ThemePalette.BorderBrushColor,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(16, 10, 16, 10),
                Child = grid
            };
        }

        private static TabItem CreateTab(string header, UIElement content)
        {
            return new TabItem
            {
                Style = ThemePalette.CreateDarkTabItemStyle(),
                Header = new TextBlock
                {
                    Text = header,
                    FontWeight = FontWeights.SemiBold
                },
                Content = content
            };
        }

        private void SetStatus(string text)
        {
            _statusBarText.Text = text ?? string.Empty;
        }
    }
}
