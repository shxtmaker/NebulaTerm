// NebulaTerm Windows 图形化卸载程序（WPF / .NET Framework 4.x / C# 5.0 兼容）。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace NebulaTerm.Installer
{
    internal static class UninstallProgram
    {
        [STAThread]
        public static int Main(string[] args)
        {
            UninstallOptions options = ParseArgs(args);
            HydrateDefaultsFromEnvironment(options);

            if (options.Quiet)
            {
                try
                {
                    string deferredDir;
                    InstallerCore.ExecuteUninstall(
                        options,
                        null,
                        delegate(string line)
                        {
                            try { Console.WriteLine(line); } catch { }
                        },
                        out deferredDir);
                    if (!string.IsNullOrWhiteSpace(deferredDir) && !options.DryRun)
                    {
                        InstallerCore.ScheduleDeferredDirectoryCleanup(deferredDir);
                    }
                    return 0;
                }
                catch (Exception ex)
                {
                    try { Console.Error.WriteLine("NebulaTerm silent uninstall failed: " + ex.Message); } catch { }
                    return 1;
                }
            }

            Application app = new Application();
            app.ShutdownMode = ShutdownMode.OnMainWindowClose;
            UninstallWindow window = new UninstallWindow(options);
            app.Run(window);
            if (!string.IsNullOrWhiteSpace(window.DeferredSelfDeleteDir) && !options.DryRun)
            {
                InstallerCore.ScheduleDeferredDirectoryCleanup(window.DeferredSelfDeleteDir);
            }
            return window.ExitCode;
        }

        private static UninstallOptions ParseArgs(string[] args)
        {
            UninstallOptions opts = new UninstallOptions();
            if (args == null)
            {
                return opts;
            }
            for (int i = 0; i < args.Length; i++)
            {
                string raw = args[i] ?? string.Empty;
                string lower = raw.ToLowerInvariant();
                if (lower == "/s" || lower == "--quiet" || lower == "-quiet" || lower == "--silent")
                {
                    opts.Quiet = true;
                }
                else if (lower == "--dry-run" || lower == "-dryrun")
                {
                    opts.DryRun = true;
                }
                else if (lower == "--remove-data" || lower == "-removedata")
                {
                    opts.RemoveUserData = true;
                }
                else if (lower == "--all-users")
                {
                    opts.Scope = InstallScope.AllUsers;
                }
                else if (lower == "--current-user")
                {
                    opts.Scope = InstallScope.CurrentUser;
                }
                else if ((lower == "--install-dir" || lower == "-installdir") && i + 1 < args.Length)
                {
                    opts.InstallDir = args[++i];
                }
                else if ((lower == "--start-menu-dir" || lower == "-startmenudir") && i + 1 < args.Length)
                {
                    opts.StartMenuDir = args[++i];
                }
                else if ((lower == "--desktop-dir" || lower == "-desktopdir") && i + 1 < args.Length)
                {
                    opts.DesktopDir = args[++i];
                }
                else if ((lower == "--registry-path" || lower == "-registrypath") && i + 1 < args.Length)
                {
                    opts.RegistryPath = args[++i];
                }
            }
            return opts;
        }

        private static void HydrateDefaultsFromEnvironment(UninstallOptions opts)
        {
            string selfDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? string.Empty;
            if (string.IsNullOrWhiteSpace(opts.InstallDir) &&
                !string.IsNullOrWhiteSpace(selfDir) &&
                File.Exists(Path.Combine(selfDir, InstallerMetadata.ExeName)))
            {
                opts.InstallDir = selfDir;
            }

            // 优先匹配已注册的卸载项（自动识别 CurrentUser / AllUsers 与记录的快捷方式目录）。
            RegistryKey[] hives = new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine };
            InstallScope[] scopes = new InstallScope[] { InstallScope.CurrentUser, InstallScope.AllUsers };
            for (int i = 0; i < hives.Length; i++)
            {
                try
                {
                    using (RegistryKey key = hives[i].OpenSubKey(InstallerMetadata.UninstallSubKey, false))
                    {
                        if (key == null)
                        {
                            continue;
                        }
                        string loc = key.GetValue("InstallLocation") as string;
                        if (string.IsNullOrWhiteSpace(loc))
                        {
                            continue;
                        }
                        bool matchesSelf = string.IsNullOrWhiteSpace(opts.InstallDir) ||
                            string.Equals(InstallerCore.NormalizeFullPath(loc), InstallerCore.NormalizeFullPath(opts.InstallDir), StringComparison.OrdinalIgnoreCase);
                        if (!matchesSelf)
                        {
                            continue;
                        }
                        if (string.IsNullOrWhiteSpace(opts.InstallDir))
                        {
                            opts.InstallDir = loc;
                        }
                        opts.Scope = scopes[i];
                        if (string.IsNullOrWhiteSpace(opts.DesktopDir))
                        {
                            string d = key.GetValue("DesktopDir") as string;
                            if (!string.IsNullOrWhiteSpace(d)) { opts.DesktopDir = d; }
                        }
                        if (string.IsNullOrWhiteSpace(opts.StartMenuDir))
                        {
                            string sm = key.GetValue("StartMenuDir") as string;
                            if (!string.IsNullOrWhiteSpace(sm)) { opts.StartMenuDir = sm; }
                        }
                        break;
                    }
                }
                catch
                {
                }
            }

            if (string.IsNullOrWhiteSpace(opts.InstallDir))
            {
                opts.InstallDir = InstallerCore.GetDefaultInstallDir(opts.Scope);
            }
        }
    }

    internal sealed class UninstallWindow : Window
    {
        private static readonly Brush BgRoot = BrushFromHex("#0F1117");
        private static readonly Brush BgHeader = BrushFromHex("#141823");
        private static readonly Brush BgCard = BrushFromHex("#181C28");
        private static readonly Brush BgInput = BrushFromHex("#10131C");
        private static readonly Brush BorderSubtle = BrushFromHex("#2A3044");
        private static readonly Brush TextPrimary = BrushFromHex("#ECEFF8");
        private static readonly Brush TextMuted = BrushFromHex("#97A1BC");
        private static readonly Brush DangerRed = BrushFromHex("#DC2626");
        private static readonly Brush DangerHover = BrushFromHex("#EF4444");
        private static readonly Brush SuccessGreen = BrushFromHex("#34D399");

        private readonly UninstallOptions _options;
        private readonly string _version;

        private CheckBox _chkRemoveData;
        private ProgressBar _progressBar;
        private TextBlock _lblStatus;
        private ListBox _lstLogs;
        private Button _btnCancel;
        private Button _btnAction;

        private bool _running = false;
        private bool _finished = false;

        public int ExitCode { get; private set; }
        public string DeferredSelfDeleteDir { get; private set; }

        public UninstallWindow(UninstallOptions options)
        {
            _options = options;
            _version = InstallerMetadata.GetAppVersion();
            ExitCode = 0;

            Title = string.Format("卸载 NebulaTerm v{0}", _version);
            Width = 560;
            Height = 430;
            ResizeMode = ResizeMode.CanMinimize;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            WindowStyle = WindowStyle.None;
            Background = BgRoot;
            Foreground = TextPrimary;
            FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI");

            ImageSource logo = LoadEmbeddedLogo();
            if (logo != null)
            {
                Icon = logo;
            }
            Content = BuildLayout(logo);
        }

        private UIElement BuildLayout(ImageSource logo)
        {
            Border frame = new Border
            {
                Background = BgRoot,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1)
            };

            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(74) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(60) });

            Border header = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 0, 14, 0)
            };
            header.MouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
            {
                if (e.ChangedButton == MouseButton.Left && e.ButtonState == MouseButtonState.Pressed)
                {
                    try { DragMove(); } catch { }
                }
            };

            Grid hGrid = new Grid();
            hGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            if (logo != null)
            {
                Image img = new Image
                {
                    Source = logo,
                    Width = 36,
                    Height = 36,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 12, 0)
                };
                RenderOptions.SetBitmapScalingMode(img, BitmapScalingMode.HighQuality);
                Grid.SetColumn(img, 0);
                hGrid.Children.Add(img);
            }

            StackPanel hText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            hText.Children.Add(new TextBlock
            {
                Text = string.Format("卸载 NebulaTerm v{0}", _version),
                FontSize = 16.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary
            });
            hText.Children.Add(new TextBlock
            {
                Text = "将移除程序文件、快捷方式及系统注册信息",
                FontSize = 12,
                Foreground = TextMuted,
                Margin = new Thickness(0, 3, 0, 0)
            });
            Grid.SetColumn(hText, 1);
            hGrid.Children.Add(hText);

            Button btnClose = new Button
            {
                Content = "✕",
                Width = 32,
                Height = 28,
                Background = Brushes.Transparent,
                Foreground = TextMuted,
                BorderThickness = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 10, 0, 0),
                Cursor = Cursors.Hand
            };
            btnClose.Click += delegate { if (!_running) { Close(); } };
            Grid.SetColumn(btnClose, 2);
            hGrid.Children.Add(btnClose);
            header.Child = hGrid;
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            Border bodyCard = new Border
            {
                Background = BgCard,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Margin = new Thickness(20, 16, 20, 14),
                Padding = new Thickness(16)
            };
            Grid body = new Grid();
            body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            TextBlock info = new TextBlock
            {
                Text = "安装目录：" + _options.InstallDir,
                FontSize = 12.5,
                Foreground = TextPrimary,
                TextWrapping = TextWrapping.Wrap
            };
            Grid.SetRow(info, 0);
            body.Children.Add(info);

            _chkRemoveData = new CheckBox
            {
                Content = string.Format("同时删除本地用户配置与会话数据（{0}）", InstallerCore.GetDefaultDataDir()),
                Foreground = TextMuted,
                FontSize = 12,
                IsChecked = _options.RemoveUserData,
                Margin = new Thickness(0, 10, 0, 10)
            };
            Grid.SetRow(_chkRemoveData, 1);
            body.Children.Add(_chkRemoveData);

            _lblStatus = new TextBlock
            {
                Text = "点击「开始卸载」将移除上述目录中的 NebulaTerm 程序文件。",
                FontSize = 12,
                Foreground = TextMuted,
                Margin = new Thickness(0, 2, 0, 8),
                TextWrapping = TextWrapping.Wrap
            };
            Grid.SetRow(_lblStatus, 2);
            body.Children.Add(_lblStatus);

            _progressBar = new ProgressBar
            {
                Minimum = 0,
                Maximum = 100,
                Value = 0,
                Height = 8,
                Background = BgInput,
                Foreground = DangerHover,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 0, 10)
            };
            Grid.SetRow(_progressBar, 3);
            body.Children.Add(_progressBar);

            _lstLogs = new ListBox
            {
                Background = BgInput,
                Foreground = TextMuted,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                FontFamily = new FontFamily("Consolas, Microsoft YaHei UI"),
                FontSize = 11.5
            };
            Grid.SetRow(_lstLogs, 4);
            body.Children.Add(_lstLogs);

            bodyCard.Child = body;
            Grid.SetRow(bodyCard, 1);
            root.Children.Add(bodyCard);

            Border footer = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(20, 0, 20, 0)
            };
            StackPanel btns = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            _btnCancel = CreateFlatButton("取消", BgCard, BrushFromHex("#242A3B"), TextPrimary, BorderSubtle, 84, 34, 7);
            _btnCancel.Margin = new Thickness(0, 0, 10, 0);
            _btnCancel.Click += delegate { if (!_running) { Close(); } };

            _btnAction = CreateFlatButton("开始卸载", DangerRed, DangerHover, Brushes.White, DangerHover, 108, 34, 7);
            _btnAction.FontWeight = FontWeights.SemiBold;
            _btnAction.Click += delegate { HandleAction(); };

            btns.Children.Add(_btnCancel);
            btns.Children.Add(_btnAction);
            footer.Child = btns;
            Grid.SetRow(footer, 2);
            root.Children.Add(footer);

            frame.Child = root;
            return frame;
        }

        private void HandleAction()
        {
            if (_finished)
            {
                Close();
                return;
            }
            if (_running)
            {
                return;
            }

            _options.RemoveUserData = _chkRemoveData.IsChecked == true;

            if (InstallerCore.RequiresElevationForDirectory(_options.InstallDir, _options.Scope) && !_options.DryRun)
            {
                if (RelaunchElevated())
                {
                    Close();
                    return;
                }
                MessageBox.Show(this, "卸载该目录需要管理员权限，请确认 UAC 提示后重试。", "需要管理员权限", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            _running = true;
            _chkRemoveData.IsEnabled = false;
            _btnCancel.IsEnabled = false;
            _btnAction.IsEnabled = false;
            _btnAction.Content = "正在卸载...";
            _lstLogs.Items.Clear();

            Thread worker = new Thread(delegate()
            {
                try
                {
                    string deferred;
                    InstallerCore.ExecuteUninstall(
                        _options,
                        delegate(int pct, string msg)
                        {
                            Dispatcher.BeginInvoke(new Action(delegate()
                            {
                                _progressBar.Value = pct;
                                _lblStatus.Text = msg;
                            }));
                        },
                        delegate(string line)
                        {
                            Dispatcher.BeginInvoke(new Action(delegate()
                            {
                                _lstLogs.Items.Add(line);
                            }));
                        },
                        out deferred);

                    Dispatcher.BeginInvoke(new Action(delegate()
                    {
                        DeferredSelfDeleteDir = deferred;
                        _running = false;
                        _finished = true;
                        ExitCode = 0;
                        _progressBar.Foreground = SuccessGreen;
                        _lblStatus.Foreground = SuccessGreen;
                        _lblStatus.Text = _options.RemoveUserData
                            ? "NebulaTerm 及本地用户数据已卸载完成。"
                            : "NebulaTerm 已卸载完成（本地用户数据已保留）。";
                        _btnCancel.Visibility = Visibility.Collapsed;
                        _btnAction.Template = CreateFlatButton("完成", BrushFromHex("#10B981"), SuccessGreen, Brushes.White, SuccessGreen, 108, 34, 7).Template;
                        _btnAction.Content = "完成";
                        _btnAction.IsEnabled = true;
                    }));
                }
                catch (Exception ex)
                {
                    Dispatcher.BeginInvoke(new Action(delegate()
                    {
                        _running = false;
                        ExitCode = 1;
                        _lblStatus.Foreground = DangerHover;
                        _lblStatus.Text = "卸载失败：" + ex.Message;
                        _lstLogs.Items.Add("[错误] " + ex.Message);
                        _btnCancel.IsEnabled = true;
                        _btnCancel.Content = "关闭";
                        _btnAction.IsEnabled = true;
                        _btnAction.Content = "重试";
                    }));
                }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private bool RelaunchElevated()
        {
            List<string> args = new List<string>();
            args.Add(_options.Scope == InstallScope.AllUsers ? "--all-users" : "--current-user");
            if (!string.IsNullOrWhiteSpace(_options.InstallDir))
            {
                args.Add("--install-dir");
                args.Add("\"" + _options.InstallDir.Replace("\"", "\\\"") + "\"");
            }
            if (_options.RemoveUserData)
            {
                args.Add("--remove-data");
            }
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = Assembly.GetExecutingAssembly().Location,
                Arguments = string.Join(" ", args.ToArray()),
                UseShellExecute = true,
                Verb = "runas"
            };
            try
            {
                Process.Start(psi);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static Button CreateFlatButton(
            string text,
            Brush normalBg,
            Brush hoverBg,
            Brush fg,
            Brush borderBrush,
            double minWidth,
            double height,
            double radius)
        {
            ControlTemplate tpl = new ControlTemplate(typeof(Button));
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "bd";
            bd.SetValue(Border.BackgroundProperty, normalBg);
            bd.SetValue(Border.BorderBrushProperty, borderBrush);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(radius));
            bd.SetValue(Border.PaddingProperty, new Thickness(14, 0, 14, 0));

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(ContentPresenter.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cp.SetValue(ContentPresenter.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(cp);
            tpl.VisualTree = bd;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, hoverBg, "bd"));
            hover.Setters.Add(new Setter(Control.ForegroundProperty, Brushes.White));
            tpl.Triggers.Add(hover);

            Trigger disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            disabled.Setters.Add(new Setter(UIElement.OpacityProperty, 0.5));
            tpl.Triggers.Add(disabled);

            return new Button
            {
                Content = text,
                MinWidth = minWidth,
                Height = height,
                Foreground = fg,
                Cursor = Cursors.Hand,
                Template = tpl
            };
        }

        private static ImageSource LoadEmbeddedLogo()
        {
            try
            {
                using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(InstallerMetadata.LogoResourceName))
                {
                    if (stream == null)
                    {
                        return null;
                    }
                    BitmapImage bmp = new BitmapImage();
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = stream;
                    bmp.EndInit();
                    bmp.Freeze();
                    return bmp;
                }
            }
            catch
            {
                return null;
            }
        }

        private static SolidColorBrush BrushFromHex(string hex)
        {
            Color c = (Color)ColorConverter.ConvertFromString(hex);
            SolidColorBrush b = new SolidColorBrush(c);
            b.Freeze();
            return b;
        }
    }
}
