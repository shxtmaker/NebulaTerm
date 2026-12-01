// NebulaTerm Windows 图形化安装向导（WPF / .NET Framework 4.x / C# 5.0 兼容）。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace NebulaTerm.Installer
{
    internal static class SetupProgram
    {
        [STAThread]
        public static int Main(string[] args)
        {
            InstallOptions options;
            bool showHelp;
            if (!TryParseArgs(args, out options, out showHelp))
            {
                return 2;
            }
            if (showHelp)
            {
                string help =
                    "NebulaTerm 安装程序参数：\n" +
                    "  --install-dir <目录> / /D=<目录>   自定义安装目录\n" +
                    "  --current-user                     为当前用户安装（默认）\n" +
                    "  --all-users                        为所有用户安装（需管理员权限）\n" +
                    "  --add-to-path                      将安装目录加入 PATH 环境变量\n" +
                    "  --no-desktop-shortcut              不创建桌面快捷方式\n" +
                    "  --no-start-menu-shortcut           不创建开始菜单快捷方式\n" +
                    "  --no-registry                      不写入 Windows 应用与功能注册表\n" +
                    "  --no-launch                        安装完成后不自动启动\n" +
                    "  --quiet / /S                       静默安装模式\n" +
                    "  --dry-run                          仅演练校验，不修改文件与注册表\n";
                MessageBox.Show(help, "NebulaTerm 安装参数", MessageBoxButton.OK, MessageBoxImage.Information);
                return 0;
            }

            // 预检测已安装旧版本，用于默认覆盖原路径（若命令行未显式指定）。
            ExistingInstallInfo existing = InstallerCore.DetectExistingInstall();
            if (existing != null)
            {
                if (string.IsNullOrWhiteSpace(options.InstallDir))
                {
                    options.InstallDir = existing.InstallDir;
                    options.Scope = existing.Scope;
                }
                if (!options.AddToPath && existing.AddedToPath)
                {
                    options.AddToPath = true;
                }
            }
            if (string.IsNullOrWhiteSpace(options.InstallDir))
            {
                options.InstallDir = InstallerCore.GetDefaultInstallDir(options.Scope);
            }

            if (options.Quiet)
            {
                try
                {
                    InstallerCore.ExecuteInstall(
                        options,
                        null,
                        delegate(string line)
                        {
                            try { Console.WriteLine(line); } catch { }
                        });
                    return 0;
                }
                catch (Exception ex)
                {
                    try { Console.Error.WriteLine("NebulaTerm silent install failed: " + ex.Message); } catch { }
                    return 1;
                }
            }

            Application app = new Application();
            app.ShutdownMode = ShutdownMode.OnMainWindowClose;
            SetupWizardWindow window = new SetupWizardWindow(options, existing);
            app.Run(window);
            return window.ExitCode;
        }

        private static bool TryParseArgs(string[] args, out InstallOptions opts, out bool showHelp)
        {
            opts = new InstallOptions();
            showHelp = false;
            if (args == null)
            {
                return true;
            }

            for (int i = 0; i < args.Length; i++)
            {
                string raw = args[i] ?? string.Empty;
                string lower = raw.ToLowerInvariant();
                if (lower == "-h" || lower == "--help" || lower == "/?")
                {
                    showHelp = true;
                    return true;
                }
                else if (lower == "/s" || lower == "--quiet" || lower == "-quiet" || lower == "--silent")
                {
                    opts.Quiet = true;
                    opts.LaunchAfterInstall = false;
                }
                else if (lower == "--dry-run" || lower == "-dryrun")
                {
                    opts.DryRun = true;
                }
                else if (lower == "--all-users")
                {
                    opts.Scope = InstallScope.AllUsers;
                }
                else if (lower == "--current-user")
                {
                    opts.Scope = InstallScope.CurrentUser;
                }
                else if (lower == "--no-desktop-shortcut" || lower == "-nodesktopshortcut")
                {
                    opts.CreateDesktopShortcut = false;
                }
                else if (lower == "--no-start-menu-shortcut" || lower == "-nostartmenushortcut")
                {
                    opts.CreateStartMenuShortcut = false;
                }
                else if (lower == "--add-to-path" || lower == "-addtopath")
                {
                    opts.AddToPath = true;
                }
                else if (lower == "--no-registry" || lower == "-noregistry")
                {
                    opts.RegisterUninstall = false;
                }
                else if (lower == "--no-launch" || lower == "-nolaunch")
                {
                    opts.LaunchAfterInstall = false;
                }
                else if (lower == "--auto-start")
                {
                    opts.AutoStart = true;
                }
                else if (lower == "--close-running")
                {
                    opts.CloseRunningProcess = true;
                }
                else if (raw.StartsWith("/D=", StringComparison.OrdinalIgnoreCase))
                {
                    opts.InstallDir = raw.Substring(3).Trim().Trim('"');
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
            return true;
        }
    }

    internal sealed class SetupWizardWindow : Window
    {
        private static readonly Brush BgRoot = BrushFromHex("#0F1117");
        private static readonly Brush BgHeader = BrushFromHex("#141823");
        private static readonly Brush BgCard = BrushFromHex("#181C28");
        private static readonly Brush BgInput = BrushFromHex("#10131C");
        private static readonly Brush BorderSubtle = BrushFromHex("#2A3044");
        private static readonly Brush TextPrimary = BrushFromHex("#ECEFF8");
        private static readonly Brush TextMuted = BrushFromHex("#97A1BC");
        private static readonly Brush Accent = BrushFromHex("#8B6CF6");
        private static readonly Brush AccentHover = BrushFromHex("#9C81FA");
        private static readonly Brush AccentSoft = BrushFromHex("#241F3B");
        private static readonly Brush SuccessGreen = BrushFromHex("#34D399");
        private static readonly Brush ErrorRed = BrushFromHex("#F87171");
        private static readonly Brush WarningAmber = BrushFromHex("#FBBF24");

        private readonly InstallOptions _options;
        private readonly ExistingInstallInfo _existing;
        private readonly long _requiredBytes;
        private readonly string _version;

        private Border _step1Badge;
        private Border _step2Badge;
        private Border _step3Badge;
        private TextBlock _step1Label;
        private TextBlock _step2Label;
        private TextBlock _step3Label;

        private Grid _pageConfig;
        private Grid _pageProgress;
        private Grid _pageFinish;

        private RadioButton _rbCurrentUser;
        private RadioButton _rbAllUsers;
        private TextBox _txtInstallDir;
        private TextBlock _lblValidation;
        private CheckBox _chkDesktop;
        private CheckBox _chkStartMenu;
        private CheckBox _chkAddToPath;
        private CheckBox _chkRegisterUninstall;

        private TextBlock _lblProgressStatus;
        private TextBlock _lblProgressPercent;
        private ProgressBar _progressBar;
        private ListBox _lstLogs;

        private TextBlock _lblFinishSummary;
        private CheckBox _chkLaunchNow;
        private Button _btnOpenFolder;

        private Button _btnCancel;
        private Button _btnPrimary;

        private int _currentStep = 1;
        private bool _installing = false;
        private bool _installFailed = false;
        private bool _updatingScopeInternally = false;
        private InstallValidationResult _lastValidation;

        public int ExitCode { get; private set; }

        public SetupWizardWindow(InstallOptions options, ExistingInstallInfo existing)
        {
            _options = options;
            _existing = existing;
            _version = InstallerMetadata.GetAppVersion();
            _requiredBytes = InstallerCore.EstimatePayloadRequiredBytes();
            ExitCode = 0;

            Title = string.Format("NebulaTerm v{0} 安装向导", _version);
            Width = 660;
            Height = 560;
            MinWidth = 620;
            MinHeight = 520;
            ResizeMode = ResizeMode.CanMinimize;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            WindowStyle = WindowStyle.None;
            AllowsTransparency = false;
            Background = BgRoot;
            Foreground = TextPrimary;
            FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI");

            ImageSource logo = LoadEmbeddedLogo();
            if (logo != null)
            {
                Icon = logo;
            }

            Content = BuildRootLayout(logo);
            ApplyInitialOptions();
            RefreshValidation();

            Loaded += delegate
            {
                if (_options.AutoStart && _lastValidation != null && _lastValidation.IsValid)
                {
                    StartInstallationFlow();
                }
            };
        }

        private UIElement BuildRootLayout(ImageSource logo)
        {
            Border outerFrame = new Border
            {
                Background = BgRoot,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1)
            };

            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(82) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(44) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(64) });

            UIElement header = BuildHeader(logo);
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            UIElement stepper = BuildStepper();
            Grid.SetRow(stepper, 1);
            root.Children.Add(stepper);

            Grid bodyHost = new Grid { Margin = new Thickness(24, 16, 24, 14) };
            _pageConfig = BuildConfigPage();
            _pageProgress = BuildProgressPage();
            _pageFinish = BuildFinishPage();
            bodyHost.Children.Add(_pageConfig);
            bodyHost.Children.Add(_pageProgress);
            bodyHost.Children.Add(_pageFinish);
            Grid.SetRow(bodyHost, 2);
            root.Children.Add(bodyHost);

            UIElement footer = BuildFooter();
            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            outerFrame.Child = root;
            SwitchStep(1);
            return outerFrame;
        }

        private UIElement BuildHeader(ImageSource logo)
        {
            Border bar = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(22, 0, 14, 0)
            };
            bar.MouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
            {
                if (e.ChangedButton == MouseButton.Left && e.ButtonState == MouseButtonState.Pressed)
                {
                    try { DragMove(); } catch { }
                }
            };

            Grid grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            if (logo != null)
            {
                Image img = new Image
                {
                    Source = logo,
                    Width = 42,
                    Height = 42,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 14, 0)
                };
                RenderOptions.SetBitmapScalingMode(img, BitmapScalingMode.HighQuality);
                Grid.SetColumn(img, 0);
                grid.Children.Add(img);
            }

            StackPanel titleStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            StackPanel nameRow = new StackPanel { Orientation = Orientation.Horizontal };
            nameRow.Children.Add(new TextBlock
            {
                Text = "NebulaTerm 安装向导",
                FontSize = 18,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            Border verBadge = new Border
            {
                Background = AccentSoft,
                BorderBrush = Accent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(10, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = "v" + _version,
                    FontSize = 11.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = AccentHover
                }
            };
            nameRow.Children.Add(verBadge);
            titleStack.Children.Add(nameRow);

            string subtitle = _existing != null && !string.IsNullOrWhiteSpace(_existing.Version)
                ? string.Format("检测到已安装版本 v{0} · 可保留原位置覆盖升级或自定义新目录", _existing.Version)
                : "GPU 加速多协议远程终端与 AI 运维工作台 · 支持自定义安装目录与组件";
            titleStack.Children.Add(new TextBlock
            {
                Text = subtitle,
                FontSize = 12,
                Foreground = TextMuted,
                Margin = new Thickness(0, 4, 0, 0)
            });
            Grid.SetColumn(titleStack, 1);
            grid.Children.Add(titleStack);

            StackPanel winButtons = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 10, 0, 0)
            };
            Button btnMin = CreateWindowChromeButton("─", false);
            btnMin.Click += delegate { WindowState = WindowState.Minimized; };
            Button btnClose = CreateWindowChromeButton("✕", true);
            btnClose.Click += delegate { HandleCancelOrClose(); };
            winButtons.Children.Add(btnMin);
            winButtons.Children.Add(btnClose);
            Grid.SetColumn(winButtons, 2);
            grid.Children.Add(winButtons);

            bar.Child = grid;
            return bar;
        }

        private UIElement BuildStepper()
        {
            Border bar = new Border
            {
                Background = BgRoot,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(24, 0, 24, 0)
            };
            Grid grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            UIElement s1 = CreateStepChip("1", "安装位置与选项", out _step1Badge, out _step1Label);
            UIElement s2 = CreateStepChip("2", "正在安装", out _step2Badge, out _step2Label);
            UIElement s3 = CreateStepChip("3", "完成", out _step3Badge, out _step3Label);

            Grid.SetColumn(s1, 0);
            Grid.SetColumn(s2, 1);
            Grid.SetColumn(s3, 2);
            grid.Children.Add(s1);
            grid.Children.Add(s2);
            grid.Children.Add(s3);

            bar.Child = grid;
            return bar;
        }

        private UIElement CreateStepChip(string num, string text, out Border badge, out TextBlock label)
        {
            StackPanel sp = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            badge = new Border
            {
                Width = 22,
                Height = 22,
                CornerRadius = new CornerRadius(11),
                Background = BgCard,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 8, 0),
                Child = new TextBlock
                {
                    Text = num,
                    FontSize = 11.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = TextPrimary,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                }
            };
            label = new TextBlock
            {
                Text = text,
                FontSize = 12.5,
                Foreground = TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            };
            sp.Children.Add(badge);
            sp.Children.Add(label);
            return sp;
        }

        private Grid BuildConfigPage()
        {
            Grid page = new Grid();
            StackPanel stack = new StackPanel();

            // 1. 安装范围卡片
            Border scopeCard = CreateCard();
            StackPanel scopeInner = new StackPanel();
            scopeInner.Children.Add(CreateSectionTitle("安装范围"));
            StackPanel scopeRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
            _rbCurrentUser = new RadioButton
            {
                Content = "仅当前用户（推荐，无需管理员权限）",
                GroupName = "InstallScope",
                Foreground = TextPrimary,
                FontSize = 12.5,
                Margin = new Thickness(0, 0, 24, 0)
            };
            _rbAllUsers = new RadioButton
            {
                Content = "为所有用户安装（需管理员权限）",
                GroupName = "InstallScope",
                Foreground = TextPrimary,
                FontSize = 12.5
            };
            _rbCurrentUser.Checked += delegate { OnScopeChanged(InstallScope.CurrentUser); };
            _rbAllUsers.Checked += delegate { OnScopeChanged(InstallScope.AllUsers); };
            scopeRow.Children.Add(_rbCurrentUser);
            scopeRow.Children.Add(_rbAllUsers);
            scopeInner.Children.Add(scopeRow);
            scopeCard.Child = scopeInner;
            stack.Children.Add(scopeCard);

            // 2. 自定义安装位置卡片
            Border dirCard = CreateCard();
            dirCard.Margin = new Thickness(0, 12, 0, 0);
            StackPanel dirInner = new StackPanel();
            dirInner.Children.Add(CreateSectionTitle("自定义安装位置"));

            Grid pathRow = new Grid { Margin = new Thickness(0, 8, 0, 0) };
            pathRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pathRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _txtInstallDir = new TextBox
            {
                Height = 34,
                Padding = new Thickness(10, 6, 10, 6),
                Background = BgInput,
                Foreground = TextPrimary,
                CaretBrush = AccentHover,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                FontSize = 12.5,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            _txtInstallDir.TextChanged += delegate { RefreshValidation(); };
            Grid.SetColumn(_txtInstallDir, 0);
            pathRow.Children.Add(_txtInstallDir);

            Button btnBrowse = CreateSecondaryButton("浏览...");
            btnBrowse.Margin = new Thickness(10, 0, 0, 0);
            btnBrowse.Height = 34;
            btnBrowse.MinWidth = 86;
            btnBrowse.Click += delegate { BrowseInstallDir(); };
            Grid.SetColumn(btnBrowse, 1);
            pathRow.Children.Add(btnBrowse);
            dirInner.Children.Add(pathRow);

            _lblValidation = new TextBlock
            {
                FontSize = 11.5,
                Foreground = TextMuted,
                Margin = new Thickness(0, 8, 0, 0),
                TextWrapping = TextWrapping.Wrap
            };
            dirInner.Children.Add(_lblValidation);

            dirInner.Children.Add(new TextBlock
            {
                Text = string.Format("用户配置、主机资产与会话数据独立保存在 {0}（重装或更换安装目录不会丢失数据）。", InstallerCore.GetDefaultDataDir()),
                FontSize = 11.5,
                Foreground = TextMuted,
                Margin = new Thickness(0, 4, 0, 0),
                TextWrapping = TextWrapping.Wrap
            });

            dirCard.Child = dirInner;
            stack.Children.Add(dirCard);

            // 3. 附加选项卡片
            Border optCard = CreateCard();
            optCard.Margin = new Thickness(0, 12, 0, 0);
            StackPanel optInner = new StackPanel();
            optInner.Children.Add(CreateSectionTitle("快捷方式与系统集成"));

            Grid optGrid = new Grid { Margin = new Thickness(0, 8, 0, 0) };
            optGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            optGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            optGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            optGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _chkDesktop = CreateOptionCheckBox("创建桌面快捷方式");
            _chkStartMenu = CreateOptionCheckBox("创建开始菜单快捷方式");
            _chkAddToPath = CreateOptionCheckBox("添加到 PATH 环境变量（命令行运行 nebulaterm）");
            _chkRegisterUninstall = CreateOptionCheckBox("注册到 Windows「应用与功能」以便卸载");

            Grid.SetRow(_chkDesktop, 0); Grid.SetColumn(_chkDesktop, 0);
            Grid.SetRow(_chkStartMenu, 0); Grid.SetColumn(_chkStartMenu, 1);
            Grid.SetRow(_chkAddToPath, 1); Grid.SetColumn(_chkAddToPath, 0);
            Grid.SetRow(_chkRegisterUninstall, 1); Grid.SetColumn(_chkRegisterUninstall, 1);

            optGrid.Children.Add(_chkDesktop);
            optGrid.Children.Add(_chkStartMenu);
            optGrid.Children.Add(_chkAddToPath);
            optGrid.Children.Add(_chkRegisterUninstall);
            optInner.Children.Add(optGrid);
            optCard.Child = optInner;
            stack.Children.Add(optCard);

            page.Children.Add(stack);
            return page;
        }

        private Grid BuildProgressPage()
        {
            Grid page = new Grid();
            Border card = CreateCard();
            Grid inner = new Grid();
            inner.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            inner.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            inner.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid statusRow = new Grid();
            statusRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            statusRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _lblProgressStatus = new TextBlock
            {
                Text = "正在准备安装...",
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary
            };
            _lblProgressPercent = new TextBlock
            {
                Text = "0%",
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentHover
            };
            Grid.SetColumn(_lblProgressStatus, 0);
            Grid.SetColumn(_lblProgressPercent, 1);
            statusRow.Children.Add(_lblProgressStatus);
            statusRow.Children.Add(_lblProgressPercent);
            Grid.SetRow(statusRow, 0);
            inner.Children.Add(statusRow);

            _progressBar = new ProgressBar
            {
                Minimum = 0,
                Maximum = 100,
                Value = 0,
                Height = 10,
                Margin = new Thickness(0, 12, 0, 14),
                Background = BgInput,
                Foreground = Accent,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1)
            };
            Grid.SetRow(_progressBar, 1);
            inner.Children.Add(_progressBar);

            _lstLogs = new ListBox
            {
                Background = BgInput,
                Foreground = TextMuted,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                FontFamily = new FontFamily("Consolas, Microsoft YaHei UI"),
                FontSize = 12,
                Padding = new Thickness(6)
            };
            Grid.SetRow(_lstLogs, 2);
            inner.Children.Add(_lstLogs);

            card.Child = inner;
            page.Children.Add(card);
            return page;
        }

        private Grid BuildFinishPage()
        {
            Grid page = new Grid();
            Border card = CreateCard();
            StackPanel stack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };

            StackPanel titleRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
            Border okIcon = new Border
            {
                Width = 34,
                Height = 34,
                CornerRadius = new CornerRadius(17),
                Background = BrushFromHex("#14332A"),
                BorderBrush = SuccessGreen,
                BorderThickness = new Thickness(1.5),
                Margin = new Thickness(0, 0, 12, 0),
                Child = new TextBlock
                {
                    Text = "✓",
                    FontSize = 17,
                    FontWeight = FontWeights.Bold,
                    Foreground = SuccessGreen,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                }
            };
            titleRow.Children.Add(okIcon);
            titleRow.Children.Add(new TextBlock
            {
                Text = string.Format("NebulaTerm v{0} 已成功安装", _version),
                FontSize = 18,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            stack.Children.Add(titleRow);

            Border summaryBox = new Border
            {
                Background = BgInput,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(14, 12, 14, 12),
                Margin = new Thickness(0, 4, 0, 16)
            };
            _lblFinishSummary = new TextBlock
            {
                FontSize = 12.5,
                Foreground = TextMuted,
                LineHeight = 22,
                TextWrapping = TextWrapping.Wrap
            };
            summaryBox.Child = _lblFinishSummary;
            stack.Children.Add(summaryBox);

            _chkLaunchNow = CreateOptionCheckBox("立即启动 NebulaTerm");
            _chkLaunchNow.IsChecked = _options.LaunchAfterInstall;
            stack.Children.Add(_chkLaunchNow);

            _btnOpenFolder = CreateSecondaryButton("打开安装目录");
            _btnOpenFolder.HorizontalAlignment = HorizontalAlignment.Left;
            _btnOpenFolder.Margin = new Thickness(0, 12, 0, 0);
            _btnOpenFolder.Click += delegate
            {
                try
                {
                    if (Directory.Exists(_options.InstallDir))
                    {
                        Process.Start("explorer.exe", "\"" + _options.InstallDir + "\"");
                    }
                }
                catch
                {
                }
            };
            stack.Children.Add(_btnOpenFolder);

            card.Child = stack;
            page.Children.Add(card);
            return page;
        }

        private UIElement BuildFooter()
        {
            Border bar = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(24, 0, 24, 0)
            };
            Grid grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Button repoBtn = new Button
            {
                Content = "GitHub · shxtmaker/NebulaTerm",
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = TextMuted,
                FontSize = 12,
                Cursor = Cursors.Hand,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center
            };
            repoBtn.Click += delegate
            {
                try { Process.Start(InstallerMetadata.RepoUrl); } catch { }
            };
            Grid.SetColumn(repoBtn, 0);
            grid.Children.Add(repoBtn);

            StackPanel actions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            _btnCancel = CreateSecondaryButton("取消");
            _btnCancel.MinWidth = 88;
            _btnCancel.Margin = new Thickness(0, 0, 10, 0);
            _btnCancel.Click += delegate { HandleCancelOrClose(); };

            _btnPrimary = CreatePrimaryButton("开始安装");
            _btnPrimary.MinWidth = 122;
            _btnPrimary.Click += delegate { HandlePrimaryAction(); };

            actions.Children.Add(_btnCancel);
            actions.Children.Add(_btnPrimary);
            Grid.SetColumn(actions, 1);
            grid.Children.Add(actions);

            bar.Child = grid;
            return bar;
        }

        private void ApplyInitialOptions()
        {
            _updatingScopeInternally = true;
            try
            {
                _rbAllUsers.IsChecked = _options.Scope == InstallScope.AllUsers;
                _rbCurrentUser.IsChecked = _options.Scope == InstallScope.CurrentUser;
                _txtInstallDir.Text = _options.InstallDir;
                _chkDesktop.IsChecked = _options.CreateDesktopShortcut;
                _chkStartMenu.IsChecked = _options.CreateStartMenuShortcut;
                _chkAddToPath.IsChecked = _options.AddToPath;
                _chkRegisterUninstall.IsChecked = _options.RegisterUninstall;
            }
            finally
            {
                _updatingScopeInternally = false;
            }
        }

        private void OnScopeChanged(InstallScope newScope)
        {
            if (_updatingScopeInternally)
            {
                return;
            }
            string oldDefault = InstallerCore.GetDefaultInstallDir(_options.Scope);
            string currentText = (_txtInstallDir.Text ?? string.Empty).Trim();
            _options.Scope = newScope;
            if (string.IsNullOrWhiteSpace(currentText) ||
                string.Equals(currentText.TrimEnd('\\'), oldDefault.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                _txtInstallDir.Text = InstallerCore.GetDefaultInstallDir(newScope);
            }
            RefreshValidation();
        }

        private void BrowseInstallDir()
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            string picked = ModernFolderPicker.PickFolder(hwnd, "选择 NebulaTerm 安装位置", _txtInstallDir.Text);
            if (string.IsNullOrWhiteSpace(picked))
            {
                return;
            }
            string normalized = InstallerCore.NormalizeFullPath(picked);
            string leaf = Path.GetFileName(normalized);
            bool alreadyAppFolder =
                string.Equals(leaf, InstallerMetadata.AppName, StringComparison.OrdinalIgnoreCase) ||
                File.Exists(Path.Combine(normalized, InstallerMetadata.ExeName));
            _txtInstallDir.Text = alreadyAppFolder
                ? normalized
                : Path.Combine(normalized, InstallerMetadata.AppName);
        }

        private void RefreshValidation()
        {
            if (_txtInstallDir == null || _lblValidation == null || _btnPrimary == null)
            {
                return;
            }
            _lastValidation = InstallerCore.ValidateInstallPath(_txtInstallDir.Text, _options.Scope, _requiredBytes);
            _lblValidation.Text = _lastValidation.Message;
            if (!_lastValidation.IsValid)
            {
                _lblValidation.Foreground = ErrorRed;
            }
            else if (_lastValidation.NeedsElevation)
            {
                _lblValidation.Foreground = WarningAmber;
            }
            else
            {
                _lblValidation.Foreground = TextMuted;
            }

            if (_currentStep == 1)
            {
                _btnPrimary.IsEnabled = _lastValidation.IsValid;
                _btnPrimary.Content = _lastValidation.NeedsElevation ? "以管理员身份安装" : "开始安装";
            }
        }

        private void SyncOptionsFromForm()
        {
            _options.Scope = (_rbAllUsers.IsChecked == true) ? InstallScope.AllUsers : InstallScope.CurrentUser;
            _options.InstallDir = (_txtInstallDir.Text ?? string.Empty).Trim();
            _options.CreateDesktopShortcut = _chkDesktop.IsChecked == true;
            _options.CreateStartMenuShortcut = _chkStartMenu.IsChecked == true;
            _options.AddToPath = _chkAddToPath.IsChecked == true;
            _options.RegisterUninstall = _chkRegisterUninstall.IsChecked == true;
        }

        private void HandlePrimaryAction()
        {
            if (_currentStep == 1)
            {
                SyncOptionsFromForm();
                RefreshValidation();
                if (_lastValidation == null || !_lastValidation.IsValid)
                {
                    return;
                }
                _options.InstallDir = _lastValidation.NormalizedDir;

                if (_lastValidation.NeedsElevation && !_options.DryRun)
                {
                    if (InstallerCore.RelaunchElevated(_options))
                    {
                        Close();
                    }
                    else
                    {
                        MessageBox.Show(
                            this,
                            "未能获取管理员权限。您可重新点击以确认 UAC 授权，或改选当前用户可写的安装目录。",
                            "需要管理员权限",
                            MessageBoxButton.OK,
                            MessageBoxImage.Warning);
                    }
                    return;
                }

                StartInstallationFlow();
            }
            else if (_currentStep == 2 && _installFailed)
            {
                SwitchStep(1);
                RefreshValidation();
            }
            else if (_currentStep == 3)
            {
                if (_chkLaunchNow.IsChecked == true && !_options.DryRun)
                {
                    string exePath = Path.Combine(_options.InstallDir, InstallerMetadata.ExeName);
                    if (File.Exists(exePath))
                    {
                        try
                        {
                            ProcessStartInfo psi = new ProcessStartInfo
                            {
                                FileName = exePath,
                                WorkingDirectory = _options.InstallDir,
                                UseShellExecute = true
                            };
                            Process.Start(psi);
                        }
                        catch
                        {
                        }
                    }
                }
                Close();
            }
        }

        private void StartInstallationFlow()
        {
            // 若目标目录中已有 NebulaTerm 运行，先征得用户同意关闭。
            List<Process> running = InstallerCore.FindRunningProcessesInDir(_options.InstallDir);
            if (running.Count > 0)
            {
                int count = running.Count;
                foreach (Process p in running) { p.Dispose(); }

                if (!_options.CloseRunningProcess && !_options.DryRun)
                {
                    MessageBoxResult answer = MessageBox.Show(
                        this,
                        string.Format("检测到目标目录中已有 {0} 个正在运行的 NebulaTerm 实例。\n\n是否自动关闭它们并继续安装？", count),
                        "检测到运行中的实例",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    if (answer != MessageBoxResult.Yes)
                    {
                        return;
                    }
                    _options.CloseRunningProcess = true;
                }
            }

            _installing = true;
            _installFailed = false;
            _lstLogs.Items.Clear();
            _progressBar.Value = 0;
            _lblProgressPercent.Text = "0%";
            _lblProgressStatus.Text = "正在安装 NebulaTerm...";
            _lblProgressStatus.Foreground = TextPrimary;
            SwitchStep(2);

            Thread worker = new Thread(delegate()
            {
                try
                {
                    InstallerCore.ExecuteInstall(
                        _options,
                        delegate(int pct, string status)
                        {
                            Dispatcher.BeginInvoke(new Action(delegate()
                            {
                                _progressBar.Value = pct;
                                _lblProgressPercent.Text = string.Format("{0}%", pct);
                                _lblProgressStatus.Text = status;
                            }));
                        },
                        delegate(string line)
                        {
                            Dispatcher.BeginInvoke(new Action(delegate()
                            {
                                _lstLogs.Items.Add(line);
                                if (_lstLogs.Items.Count > 0)
                                {
                                    _lstLogs.ScrollIntoView(_lstLogs.Items[_lstLogs.Items.Count - 1]);
                                }
                            }));
                        });

                    Dispatcher.BeginInvoke(new Action(delegate()
                    {
                        _installing = false;
                        ExitCode = 0;
                        PopulateFinishSummary();
                        SwitchStep(3);
                    }));
                }
                catch (Exception ex)
                {
                    Dispatcher.BeginInvoke(new Action(delegate()
                    {
                        _installing = false;
                        _installFailed = true;
                        ExitCode = 1;
                        _lblProgressStatus.Text = "安装失败：" + ex.Message;
                        _lblProgressStatus.Foreground = ErrorRed;
                        _lstLogs.Items.Add("[错误] " + ex.Message);
                        _btnPrimary.Content = "返回修改";
                        _btnPrimary.IsEnabled = true;
                        _btnCancel.Content = "关闭";
                        _btnCancel.IsEnabled = true;
                    }));
                }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void PopulateFinishSummary()
        {
            List<string> lines = new List<string>();
            lines.Add("安装目录：" + _options.InstallDir);
            lines.Add("安装范围：" + (_options.Scope == InstallScope.AllUsers ? "所有用户" : "仅当前用户"));
            lines.Add("桌面快捷方式：" + (_options.CreateDesktopShortcut ? "已创建" : "未创建"));
            lines.Add("开始菜单快捷方式：" + (_options.CreateStartMenuShortcut ? "已创建" : "未创建"));
            lines.Add("PATH 环境变量：" + (_options.AddToPath ? "已添加（新开终端生效）" : "未修改"));
            lines.Add("卸载方式：可在 Windows「应用与功能」或安装目录运行 uninstall.exe");
            _lblFinishSummary.Text = string.Join("\n", lines.ToArray());
            _chkLaunchNow.Visibility = _options.DryRun ? Visibility.Collapsed : Visibility.Visible;
            _btnOpenFolder.Visibility = _options.DryRun ? Visibility.Collapsed : Visibility.Visible;
        }

        private void HandleCancelOrClose()
        {
            if (_installing)
            {
                return;
            }
            if (_currentStep == 1)
            {
                ExitCode = 0;
            }
            Close();
        }

        private void SwitchStep(int step)
        {
            _currentStep = step;
            _pageConfig.Visibility = step == 1 ? Visibility.Visible : Visibility.Collapsed;
            _pageProgress.Visibility = step == 2 ? Visibility.Visible : Visibility.Collapsed;
            _pageFinish.Visibility = step == 3 ? Visibility.Visible : Visibility.Collapsed;

            UpdateStepStyle(_step1Badge, _step1Label, step == 1, step > 1);
            UpdateStepStyle(_step2Badge, _step2Label, step == 2, step > 2);
            UpdateStepStyle(_step3Badge, _step3Label, step == 3, false);

            if (step == 1)
            {
                _btnCancel.Visibility = Visibility.Visible;
                _btnCancel.IsEnabled = true;
                _btnCancel.Content = "取消";
                _btnPrimary.IsEnabled = _lastValidation == null || _lastValidation.IsValid;
                _btnPrimary.Content = (_lastValidation != null && _lastValidation.NeedsElevation) ? "以管理员身份安装" : "开始安装";
            }
            else if (step == 2)
            {
                _btnCancel.Visibility = Visibility.Visible;
                _btnCancel.IsEnabled = false;
                _btnPrimary.IsEnabled = false;
                _btnPrimary.Content = "正在安装...";
            }
            else
            {
                _btnCancel.Visibility = Visibility.Collapsed;
                _btnPrimary.IsEnabled = true;
                _btnPrimary.Content = "完成";
            }
        }

        private void UpdateStepStyle(Border badge, TextBlock label, bool active, bool completed)
        {
            if (completed)
            {
                badge.Background = BrushFromHex("#14332A");
                badge.BorderBrush = SuccessGreen;
                label.Foreground = TextPrimary;
                label.FontWeight = FontWeights.Normal;
            }
            else if (active)
            {
                badge.Background = Accent;
                badge.BorderBrush = AccentHover;
                label.Foreground = TextPrimary;
                label.FontWeight = FontWeights.SemiBold;
            }
            else
            {
                badge.Background = BgCard;
                badge.BorderBrush = BorderSubtle;
                label.Foreground = TextMuted;
                label.FontWeight = FontWeights.Normal;
            }
        }

        private static Border CreateCard()
        {
            return new Border
            {
                Background = BgCard,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(16, 14, 16, 14)
            };
        }

        private static TextBlock CreateSectionTitle(string text)
        {
            return new TextBlock
            {
                Text = text,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary
            };
        }

        private static CheckBox CreateOptionCheckBox(string text)
        {
            return new CheckBox
            {
                Content = text,
                Foreground = TextPrimary,
                FontSize = 12.5,
                Margin = new Thickness(0, 4, 12, 6),
                VerticalContentAlignment = VerticalAlignment.Center
            };
        }

        private static Button CreatePrimaryButton(string text)
        {
            return CreateStyledButton(text, Accent, AccentHover, BrushFromHex("#3A3552"), Brushes.White, AccentHover, FontWeights.SemiBold, 13, 18, 36, 7);
        }

        private static Button CreateSecondaryButton(string text)
        {
            return CreateStyledButton(text, BgCard, BrushFromHex("#242A3B"), BgInput, TextPrimary, BorderSubtle, FontWeights.Normal, 12.5, 14, 36, 7);
        }

        private static Button CreateWindowChromeButton(string symbol, bool isClose)
        {
            Brush hoverBg = isClose ? BrushFromHex("#C42B1C") : BrushFromHex("#252B3D");
            return CreateStyledButton(symbol, Brushes.Transparent, hoverBg, Brushes.Transparent, TextMuted, Brushes.Transparent, FontWeights.Normal, 12, 0, 28, 4, 34);
        }

        private static Button CreateStyledButton(
            string text,
            Brush normalBg,
            Brush hoverBg,
            Brush disabledBg,
            Brush normalFg,
            Brush borderBrush,
            FontWeight fontWeight,
            double fontSize,
            double horizPadding,
            double height,
            double radius,
            double fixedWidth = 0)
        {
            ControlTemplate tpl = new ControlTemplate(typeof(Button));
            FrameworkElementFactory border = new FrameworkElementFactory(typeof(Border));
            border.Name = "bd";
            border.SetValue(Border.BackgroundProperty, normalBg);
            border.SetValue(Border.BorderBrushProperty, borderBrush);
            border.SetValue(Border.BorderThicknessProperty, new Thickness(borderBrush == Brushes.Transparent ? 0 : 1));
            border.SetValue(Border.CornerRadiusProperty, new CornerRadius(radius));
            border.SetValue(Border.PaddingProperty, new Thickness(horizPadding, 0, horizPadding, 0));

            FrameworkElementFactory presenter = new FrameworkElementFactory(typeof(ContentPresenter));
            presenter.SetValue(ContentPresenter.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            presenter.SetValue(ContentPresenter.VerticalAlignmentProperty, VerticalAlignment.Center);
            border.AppendChild(presenter);
            tpl.VisualTree = border;

            Trigger hoverTrigger = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrigger.Setters.Add(new Setter(Border.BackgroundProperty, hoverBg, "bd"));
            hoverTrigger.Setters.Add(new Setter(Control.ForegroundProperty, Brushes.White));
            tpl.Triggers.Add(hoverTrigger);

            Trigger disabledTrigger = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            disabledTrigger.Setters.Add(new Setter(Border.BackgroundProperty, disabledBg, "bd"));
            disabledTrigger.Setters.Add(new Setter(UIElement.OpacityProperty, 0.55));
            tpl.Triggers.Add(disabledTrigger);

            Button btn = new Button
            {
                Content = text,
                Height = height,
                Foreground = normalFg,
                FontSize = fontSize,
                FontWeight = fontWeight,
                Cursor = Cursors.Hand,
                Template = tpl
            };
            if (fixedWidth > 0)
            {
                btn.Width = fixedWidth;
            }
            return btn;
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
