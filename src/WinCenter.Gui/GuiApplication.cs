using System;
using System.Windows;
using System.Windows.Threading;
using WinCenter.Modules.Contracts;

namespace WinCenter.Gui
{
    /// <summary>
    /// WPF application entrypoint isolated from WinCenter.Core and WinCenter.Cli for Server Core safety.
    /// </summary>
    public static class GuiApplication
    {
        public static int Run(string[] args)
        {
            bool smokeTest = args != null && args.Length > 0 &&
                             args[0].Equals("--smoke-gui", StringComparison.OrdinalIgnoreCase);

            var session = new WinCenterSession();
            var app = new Application();
            var window = new MainWindow(session);

            if (smokeTest)
            {
                window.Loaded += (s, e) =>
                {
                    app.Dispatcher.BeginInvoke(
                        DispatcherPriority.ApplicationIdle,
                        new Action(() => app.Shutdown(0)));
                };
            }

            return app.Run(window);
        }
    }
}
