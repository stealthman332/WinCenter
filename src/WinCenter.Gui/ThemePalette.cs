using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

namespace WinCenter.Gui
{
    internal static class ThemePalette
    {
        public static readonly SolidColorBrush WindowBg = Brush("#0F172A");
        public static readonly SolidColorBrush SurfaceBg = Brush("#1E293B");
        public static readonly SolidColorBrush ElevatedBg = Brush("#273549");
        public static readonly SolidColorBrush HoverBg = Brush("#334155");
        public static readonly SolidColorBrush SelectionBg = Brush("#0369A1");
        public static readonly SolidColorBrush ConsoleBg = Brush("#090E1A");
        public static readonly SolidColorBrush BorderBrushColor = Brush("#334155");
        public static readonly SolidColorBrush TextPrimary = Brush("#F8FAFC");
        public static readonly SolidColorBrush TextMuted = Brush("#94A3B8");
        public static readonly SolidColorBrush DarkText = Brush("#0F172A");
        public static readonly SolidColorBrush Accent = Brush("#38BDF8");
        public static readonly SolidColorBrush Success = Brush("#22C55E");
        public static readonly SolidColorBrush Warning = Brush("#F59E0B");
        public static readonly SolidColorBrush Danger = Brush("#EF4444");

        public static SolidColorBrush Brush(string hex)
        {
            var brush = (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
            brush.Freeze();
            return brush;
        }

        public static Button CreateButton(string text, SolidColorBrush background = null, Thickness? margin = null)
        {
            var btn = new Button
            {
                Content = text,
                Padding = new Thickness(12, 6, 12, 6),
                Margin = margin ?? new Thickness(0, 0, 8, 0),
                Background = background ?? ElevatedBg,
                Foreground = TextPrimary,
                BorderBrush = BorderBrushColor,
                BorderThickness = new Thickness(1),
                FontWeight = FontWeights.SemiBold,
                Cursor = System.Windows.Input.Cursors.Hand,
                Style = CreateFlatButtonStyle()
            };
            return btn;
        }

        public static Style CreateFlatButtonStyle()
        {
            var style = new Style(typeof(Button));
            var borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "btnBorder";
            borderFactory.SetBinding(Border.BackgroundProperty, new System.Windows.Data.Binding("Background")
            {
                RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent
            });
            borderFactory.SetBinding(Border.BorderBrushProperty, new System.Windows.Data.Binding("BorderBrush")
            {
                RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent
            });
            borderFactory.SetBinding(Border.BorderThicknessProperty, new System.Windows.Data.Binding("BorderThickness")
            {
                RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent
            });
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            borderFactory.SetBinding(Border.PaddingProperty, new System.Windows.Data.Binding("Padding")
            {
                RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent
            });

            var presenterFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            presenterFactory.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            presenterFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            borderFactory.AppendChild(presenterFactory);

            var template = new ControlTemplate(typeof(Button)) { VisualTree = borderFactory };

            var disabledTrigger = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            disabledTrigger.Setters.Add(new Setter(UIElement.OpacityProperty, 0.45));
            template.Triggers.Add(disabledTrigger);

            var hoverTrigger = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrigger.Setters.Add(new Setter(Border.BorderBrushProperty, Accent, "btnBorder"));
            template.Triggers.Add(hoverTrigger);

            style.Setters.Add(new Setter(Control.TemplateProperty, template));
            return style;
        }

        public static ComboBox CreateComboBox(double width, params string[] items)
        {
            var combo = new ComboBox
            {
                Width = width,
                Foreground = DarkText,
                ItemsSource = items,
                SelectedIndex = items.Length > 0 ? 0 : -1
            };

            var itemStyle = new Style(typeof(ComboBoxItem));
            itemStyle.Setters.Add(new Setter(Control.ForegroundProperty, DarkText));
            combo.ItemContainerStyle = itemStyle;
            return combo;
        }

        public static TextBox CreateInputBox(string initialText = "", bool readOnly = false)
        {
            return new TextBox
            {
                Text = initialText ?? string.Empty,
                IsReadOnly = readOnly,
                Background = ConsoleBg,
                Foreground = TextPrimary,
                CaretBrush = TextPrimary,
                BorderBrush = BorderBrushColor,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 5, 8, 5)
            };
        }

        public static Border CreateCard(UIElement child, Thickness? margin = null)
        {
            return new Border
            {
                Background = SurfaceBg,
                BorderBrush = BorderBrushColor,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12),
                Margin = margin ?? new Thickness(0, 0, 0, 10),
                Child = child
            };
        }

        public static Style CreateDarkTabItemStyle()
        {
            var style = new Style(typeof(TabItem));
            style.Setters.Add(new Setter(Control.ForegroundProperty, TextMuted));
            style.Setters.Add(new Setter(Control.BackgroundProperty, SurfaceBg));
            style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(14, 8, 14, 8)));

            var borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "tabBorder";
            borderFactory.SetValue(Border.BackgroundProperty, SurfaceBg);
            borderFactory.SetValue(Border.BorderBrushProperty, BorderBrushColor);
            borderFactory.SetValue(Border.BorderThicknessProperty, new Thickness(1, 2, 1, 0));
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(4, 4, 0, 0));
            borderFactory.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 4, 0));
            borderFactory.SetBinding(Border.PaddingProperty, new System.Windows.Data.Binding("Padding")
            {
                RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent
            });

            var contentFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            contentFactory.SetValue(ContentPresenter.ContentSourceProperty, "Header");
            contentFactory.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            contentFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            borderFactory.AppendChild(contentFactory);

            var template = new ControlTemplate(typeof(TabItem)) { VisualTree = borderFactory };

            var selectedTrigger = new Trigger { Property = TabItem.IsSelectedProperty, Value = true };
            selectedTrigger.Setters.Add(new Setter(Border.BackgroundProperty, ElevatedBg, "tabBorder"));
            selectedTrigger.Setters.Add(new Setter(Border.BorderBrushProperty, Accent, "tabBorder"));
            selectedTrigger.Setters.Add(new Setter(Control.ForegroundProperty, TextPrimary));
            template.Triggers.Add(selectedTrigger);

            var hoverTrigger = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrigger.Setters.Add(new Setter(Control.ForegroundProperty, TextPrimary));
            template.Triggers.Add(hoverTrigger);

            style.Setters.Add(new Setter(Control.TemplateProperty, template));
            return style;
        }

        public static DataGrid CreateStyledGrid()
        {
            var grid = new DataGrid
            {
                AutoGenerateColumns = false,
                IsReadOnly = true,
                CanUserAddRows = false,
                CanUserDeleteRows = false,
                HeadersVisibility = DataGridHeadersVisibility.Column,
                GridLinesVisibility = DataGridGridLinesVisibility.Horizontal,
                HorizontalGridLinesBrush = BorderBrushColor,
                Background = ConsoleBg,
                RowBackground = ConsoleBg,
                AlternatingRowBackground = SurfaceBg,
                Foreground = TextPrimary,
                BorderBrush = BorderBrushColor,
                BorderThickness = new Thickness(1),
                SelectionMode = DataGridSelectionMode.Single
            };

            var headerStyle = new Style(typeof(DataGridColumnHeader));
            headerStyle.Setters.Add(new Setter(Control.BackgroundProperty, ElevatedBg));
            headerStyle.Setters.Add(new Setter(Control.ForegroundProperty, TextPrimary));
            headerStyle.Setters.Add(new Setter(Control.FontWeightProperty, FontWeights.SemiBold));
            headerStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(8, 6, 8, 6)));
            headerStyle.Setters.Add(new Setter(Control.BorderBrushProperty, BorderBrushColor));
            headerStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0, 0, 1, 1)));
            grid.ColumnHeaderStyle = headerStyle;

            var cellStyle = new Style(typeof(DataGridCell));
            cellStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(6, 4, 6, 4)));
            cellStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
            var cellSelected = new Trigger { Property = DataGridCell.IsSelectedProperty, Value = true };
            cellSelected.Setters.Add(new Setter(Control.BackgroundProperty, SelectionBg));
            cellSelected.Setters.Add(new Setter(Control.ForegroundProperty, TextPrimary));
            cellStyle.Triggers.Add(cellSelected);
            grid.CellStyle = cellStyle;

            return grid;
        }
    }
}
