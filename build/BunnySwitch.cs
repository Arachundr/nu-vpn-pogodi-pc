using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace BunnySwitch
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            try { Console.OutputEncoding = new UTF8Encoding(false); }
            catch { }

            bool singleInstance;
            // Обычный экземпляр живёт в сеансе пользователя. Пробуем прежнее
            // Global-имя (чтобы новая версия увидела уже запущенную старую),
            // а без прав на Global откатываемся к Local.
            string mutexName = Environment.GetEnvironmentVariable("BUNNY_TEST_INSTANCE") == "1"
                ? @"Local\NuVpnPogodi.SingleInstance.Test"
                : @"Global\NuVpnPogodi.SingleInstance";
            Mutex instanceLock;
            try
            {
                instanceLock = new Mutex(true, mutexName, out singleInstance);
            }
            catch (UnauthorizedAccessException)
            {
                instanceLock = new Mutex(true,
                    Environment.GetEnvironmentVariable("BUNNY_TEST_INSTANCE") == "1"
                        ? @"Local\NuVpnPogodi.SingleInstance.Test"
                        : @"Local\NuVpnPogodi.SingleInstance",
                    out singleInstance);
            }
            using (instanceLock)
            {
                if (!singleInstance)
                {
                    // Второй экземпляр ломает всё сразу: два трея, два watchdog,
                    // и выход одной копии гасит мост у другой.
                    ShowExistingWindow();
                    return;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                // Аварийный выход: во что бы то ни стало вернуть прежние настройки прокси,
                // чтобы не остаться «без интернета» после падения GUI.
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += delegate(object sender, ThreadExceptionEventArgs e)
                {
                    LogCrash(e.Exception == null ? "неизвестная ошибка" : e.Exception.ToString());
                    RestoreProxyOnCrash();
                };
                AppDomain.CurrentDomain.UnhandledException += delegate(object sender, UnhandledExceptionEventArgs e)
                {
                    LogCrash(Convert.ToString(e.ExceptionObject));
                    RestoreProxyOnCrash();
                };
                AppDomain.CurrentDomain.ProcessExit += delegate { RestoreProxyOnCrash(); };
                try
                {
                    Application.Run(new MainForm());
                }
                catch (Exception e)
                {
                    LogCrash(e.ToString());
                    RestoreProxyOnCrash();
                    throw;
                }
            }
        }

        // ------------------------------------------------------------ single instance

        private const string WindowTitle = "Ну, ВПН, погоди! — интернет без волков";

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr FindWindow(string className, string windowName);

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        /// <summary>Второй экземпляр не запускается; показываем окно первого.</summary>
        internal static void ShowExistingWindow()
        {
            try
            {
                IntPtr hwnd = FindWindow(null, WindowTitle);
                if (hwnd != IntPtr.Zero)
                {
                    ShowWindow(hwnd, 9 /* SW_RESTORE */);
                    SetForegroundWindow(hwnd);
                    return;
                }
                MessageBox.Show(
                    "NuVpnPogodi уже запущен — его окно свёрнуто в трей (значок у часов).",
                    "NuVpnPogodi", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch { }
        }

        /// <summary>Записывает ошибку GUI в logs\gui.log, даже если формы уже нет.</summary>
        internal static void LogCrash(string text)
        {
            try
            {
                string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "logs");
                Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, "gui.log"),
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  ОШИБКА ИНТЕРФЕЙСА: "
                    + text + "\r\n", Encoding.UTF8);
            }
            catch { }
        }

        internal static void RestoreProxyOnCrash()
        {
            try
            {
                string configDir = Path.Combine(
                    AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar), "config");
                MainForm.TryRestoreProxyBackup(Path.Combine(configDir, "system_proxy_backup.json"));
            }
            catch { }
        }

        internal static bool CanWriteProfileDir()
        {
            try
            {
                string dir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "ProxyBridge", "profiles");
                Directory.CreateDirectory(dir);
                string probe = Path.Combine(dir, ".bunnyswitch_write_test");
                if (WriteTextSafe(probe, "1"))
                {
                    TryDelete(probe);
                    return true;
                }
                return false;
            }
            catch
            {
                return false;
            }
        }

        internal static bool WriteTextSafe(string path, string content)
        {
            try
            {
                File.WriteAllText(path, content, new UTF8Encoding(false));
                if (File.Exists(path))
                    return true;
            }
            catch { }

            string temp = Path.Combine(Path.GetTempPath(),
                "BunnySwitch_" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllText(temp, content, new UTF8Encoding(false));
            }
            catch
            {
                return false;
            }

            // Обход защищённых папок: копирование через подписанный cmd.exe.
            try
            {
                MainForm.RunHidden("cmd.exe",
                    "/c copy /y \"" + temp + "\" \"" + path + "\"", 20000);
                if (File.Exists(path))
                {
                    TryDelete(temp);
                    return true;
                }
            }
            catch { }

            // Второй обход: PowerShell.
            try
            {
                string script = "Copy-Item -LiteralPath '" + temp.Replace("'", "''")
                    + "' -Destination '" + path.Replace("'", "''") + "' -Force";
                MainForm.RunHidden("powershell.exe",
                    "-NoProfile -ExecutionPolicy Bypass -Command \"" + script + "\"", 30000);
                if (File.Exists(path))
                {
                    TryDelete(temp);
                    return true;
                }
            }
            catch { }

            // Третий обход: elevated cmd (UAC), если процесс без прав.
            try
            {
                ProcessStartInfo info = new ProcessStartInfo("cmd.exe",
                    "/c copy /y \"" + temp + "\" \"" + path + "\"");
                info.UseShellExecute = true;
                info.Verb = "runas";
                info.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process process = Process.Start(info))
                {
                    if (process != null)
                        process.WaitForExit(25000);
                }
                if (File.Exists(path))
                {
                    TryDelete(temp);
                    return true;
                }
            }
            catch { }

            TryDelete(temp);
            return false;
        }

        internal static string IntegrityLevel()
        {
            try
            {
                string output = MainForm.RunHidden("whoami.exe", "/groups", 8000);
                if (output.Contains("S-1-16-16384")) return "System";
                if (output.Contains("S-1-16-12288")) return "High";
                if (output.Contains("S-1-16-8192")) return "Medium";
                if (output.Contains("S-1-16-4096")) return "Low";
            }
            catch { }
            return "?";
        }

        private static void TryDelete(string path)
        {
            try { File.Delete(path); } catch { }
        }

        internal static bool IsElevated()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                    return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>Запускает действие с повышением прав (UAC) и ждёт его.
        /// Нужно только для установки ProxyBridge, запуска службы и задачи
        /// автозапуска; сам GUI работает от обычного пользователя.</summary>
        internal static bool RunElevated(string file, string arguments, int timeoutMs)
        {
            try
            {
                ProcessStartInfo info = new ProcessStartInfo(file, arguments);
                info.UseShellExecute = true;
                info.Verb = "runas";
                info.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process process = Process.Start(info))
                {
                    if (process == null)
                        return false;
                    return process.WaitForExit(timeoutMs);
                }
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>Приложение, которое проксируется без перехвата — через переменные
    /// окружения HTTP_PROXY/HTTPS_PROXY. Такие правила не нужны вообще, поэтому
    /// петля ("мост проксирует сам себя") невозможна в принципе.</summary>
    internal sealed class EnvApp
    {
        public string Name { get; set; }
        public string Target { get; set; }
        public string Workdir { get; set; }
        public string Args { get; set; }
        public string Kind { get; set; }

        public Dictionary<string, object> ToSettings()
        {
            Dictionary<string, object> map = new Dictionary<string, object>();
            map["name"] = Name ?? "";
            map["target"] = Target ?? "";
            map["workdir"] = Workdir ?? "";
            map["args"] = Args ?? "";
            map["kind"] = Kind ?? "";
            return map;
        }

        public static EnvApp FromSettings(Dictionary<string, object> map)
        {
            if (map == null)
                return null;
            EnvApp app = new EnvApp();
            app.Name = Convert.ToString(map.ContainsKey("name") ? map["name"] : "");
            app.Target = Convert.ToString(map.ContainsKey("target") ? map["target"] : "");
            app.Workdir = Convert.ToString(map.ContainsKey("workdir") ? map["workdir"] : "");
            app.Args = Convert.ToString(map.ContainsKey("args") ? map["args"] : "");
            app.Kind = Convert.ToString(map.ContainsKey("kind") ? map["kind"] : "");
            if (string.IsNullOrEmpty(app.Name) || string.IsNullOrEmpty(app.Target))
                return null;
            if (string.IsNullOrEmpty(app.Workdir))
                app.Workdir = Path.GetDirectoryName(app.Target);
            return app;
        }
    }

    /// <summary>Цвета, радиусы и хелперы новой темы (Фаза 11).
    /// Всё в логических пикселях 96 dpi; масштаб применяется через UiScale.</summary>
    internal static class Theme
    {
        public static readonly Color Bg = Color.FromArgb(246, 242, 235);
        public static readonly Color BgDeep = Color.FromArgb(234, 227, 216);
        public static readonly Color Card = Color.FromArgb(255, 255, 255);
        public static readonly Color Ink = Color.FromArgb(33, 36, 46);
        public static readonly Color Secondary = Color.FromArgb(100, 104, 118);
        public static readonly Color Accent = Color.FromArgb(192, 74, 24);
        public static readonly Color Sea = Color.FromArgb(46, 160, 130);
        public static readonly Color Live = Color.FromArgb(43, 168, 112);
        public static readonly Color RowSel = Color.FromArgb(255, 236, 214);
        public static readonly Color Error = Color.FromArgb(202, 58, 46);

        public static readonly Color Sidebar = Color.FromArgb(35, 38, 48);
        public static readonly Color Bar = Card;
        public static readonly Color Border = Color.FromArgb(224, 218, 208);
        public static readonly Color Text = Ink;
        public static readonly Color Muted = Secondary;
        public static readonly Color OnDark = Color.FromArgb(246, 242, 234);
        public static readonly Color OnDarkDim = Color.FromArgb(172, 178, 194);
        public static readonly Color Accent2 = Color.FromArgb(20, 110, 92);
        public static readonly Color ChipBg = Color.FromArgb(226, 240, 236);
        public static readonly Color Ok = Live;
        public static readonly Color Warn = Accent;
        public static readonly Color Bad = Error;
        public static readonly Color RowHover = Color.FromArgb(247, 242, 234);
        public static readonly Color Tile = Color.FromArgb(52, 57, 72);
        public static readonly Color TileHover = Color.FromArgb(68, 74, 94);
        public static readonly Color BorderOnDark = Color.FromArgb(110, 118, 136);

        private static readonly PrivateFontCollection Fonts = new PrivateFontCollection();
        private static readonly Dictionary<string, FontFamily> FontFamilies =
            new Dictionary<string, FontFamily>();

        static Theme()
        {
            string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fonts");
            string[] files = { "nunito_regular.ttf", "nunito_semibold.ttf", "nunito_bold.ttf",
                               "comfortaa_regular.ttf", "comfortaa_bold.ttf" };
            HashSet<string> known = new HashSet<string>();
            foreach (string file in files)
            {
                if (!File.Exists(Path.Combine(dir, file)))
                    continue;
                try
                {
                    Fonts.AddFontFile(Path.Combine(dir, file));
                    // Коллекция сортирует семейства, поэтому новое ищем по имени,
                    // а не по последнему индексу.
                    FontFamily added = null;
                    foreach (FontFamily candidate in Fonts.Families)
                    {
                        if (known.Add(candidate.Name))
                            added = candidate;
                    }
                    if (added == null)
                        continue;
                    string logical = Path.GetFileNameWithoutExtension(file).ToLowerInvariant();
                    FontFamilies[logical] = added;
                    string prefix = logical.StartsWith("nunito", StringComparison.Ordinal)
                        ? "nunito" : "comfortaa";
                    FontFamilies[prefix] = added;
                }
                catch { }
            }
        }

        // Шрифт из комплекта (fonts\*.ttf): создаём от FontFamily, а не по имени —
        // иначе GDI+ не видит приватный шрифт и молча берёт запасной системный.
        public static Font MakeFont(string logical, float pixels, FontStyle style)
        {
            FontFamily family;
            if (FontFamilies.TryGetValue(logical, out family) && family != null)
            {
                try { return new Font(family, pixels, style, GraphicsUnit.Pixel); }
                catch
                {
                    try { return new Font(family, pixels, FontStyle.Regular, GraphicsUnit.Pixel); }
                    catch { }
                }
            }
            return new Font("Segoe UI", pixels, style, GraphicsUnit.Pixel);
        }

        public static GraphicsPath Round(Rectangle r, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            int d = Math.Max(2, Math.Min(radius * 2, Math.Min(r.Width, r.Height)));
            if (d <= 2)
            {
                path.AddRectangle(r);
                return path;
            }
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    /// <summary>Белая карточка со скруглением (или тёмная панель, если сменить цвета).</summary>
    internal class BunnyCard : Panel
    {
        public float UiScale = 1f;
        public Color FillColor = Theme.Card;
        public Color LineColor = Theme.Border;
        public int Radius = 14;

        public BunnyCard()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Bg;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(BackColor);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            int d = Math.Max(1, (int)Math.Round(3 * UiScale));
            Rectangle r = new Rectangle(0, 0,
                Math.Max(1, Width - d - 1), Math.Max(1, Height - d - 1));
            Rectangle shadow = new Rectangle(d, d,
                Math.Max(1, Width - d - 1), Math.Max(1, Height - d - 1));
            using (GraphicsPath shade = Theme.Round(shadow,
                (int)Math.Round(Radius * UiScale)))
            using (SolidBrush shadeBrush = new SolidBrush(Color.FromArgb(26,
                Theme.Ink.R, Theme.Ink.G, Theme.Ink.B)))
                e.Graphics.FillPath(shadeBrush, shade);

            using (GraphicsPath path = Theme.Round(r,
                (int)Math.Round(Radius * UiScale)))
            {
                using (SolidBrush fill = new SolidBrush(FillColor))
                    e.Graphics.FillPath(fill, path);
                using (Pen pen = new Pen(LineColor, Math.Max(1f, 1.5f * UiScale)))
                    e.Graphics.DrawPath(pen, path);
            }
        }
    }

    /// <summary>Кнопка-пилюля с hover/pressed/disabled и собственными цветами.</summary>
    internal class BunnyButton : Button
    {
        public float UiScale = 1f;
        public Color Fill = Theme.Accent;
        public Color FillHover = Color.FromArgb(200, 78, 26);
        public Color FillPress = Color.FromArgb(160, 60, 20);
        public Color TextColor = Theme.Card;
        public Color LineColor = Theme.Ink;
        public Color Surface = Theme.Card;
        public int Radius = 10;
        private bool hover;
        private bool press;

        public BunnyButton()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            UseVisualStyleBackColor = false;
            Cursor = Cursors.Hand;
            TabStop = true;
        }

        // Главная кнопка области: одна на карточку/полосу, сплошная заливка без тёмной обводки.
        public void MakeAccent()
        {
            Fill = Theme.Accent;
            FillHover = Color.FromArgb(200, 78, 26);
            FillPress = Color.FromArgb(160, 60, 20);
            TextColor = Theme.Card;
            LineColor = Theme.Accent;
        }

        // Вторичная: белая с тонкой рамкой.
        public void MakeSecondary()
        {
            Fill = Theme.Card;
            FillHover = Theme.RowHover;
            FillPress = Theme.BgDeep;
            TextColor = Theme.Ink;
            LineColor = Theme.Border;
        }

        // Тихая: без рамки, только текст; для мелких действий в шапках карточек.
        public void MakeGhost()
        {
            Fill = Color.Transparent;
            FillHover = Theme.RowHover;
            FillPress = Theme.BgDeep;
            TextColor = Theme.Ink;
            LineColor = Color.Transparent;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            hover = false;
            press = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            press = true;
            Invalidate();
            base.OnMouseDown(e);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            press = false;
            Invalidate();
            base.OnMouseUp(e);
        }

        protected override void OnEnabledChanged(EventArgs e)
        {
            Invalidate();
            base.OnEnabledChanged(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.Clear(Surface);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            bool disabled = !Enabled;
            Color fill = disabled ? Theme.RowHover
                : (press ? FillPress : (hover ? FillHover : Fill));
            Color text = disabled ? Theme.Secondary : TextColor;
            Rectangle r = new Rectangle(0, 0, Math.Max(1, Width - 1), Math.Max(1, Height - 1));
            using (GraphicsPath path = Theme.Round(r, (int)Math.Round(Radius * UiScale)))
            {
                using (SolidBrush brush = new SolidBrush(fill))
                    g.FillPath(brush, path);
                using (Pen pen = new Pen(LineColor, Math.Max(1f, 1.5f * UiScale)))
                    g.DrawPath(pen, path);
            }
            TextRenderer.DrawText(g, Text, Font, r, text,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            if (Focused && ShowFocusCues)
            {
                Rectangle focus = new Rectangle(S(3), S(3), Math.Max(1, Width - S(6)), Math.Max(1, Height - S(6)));
                ControlPaint.DrawFocusRectangle(g, focus, text, fill);
            }
        }

        private int S(int v)
        {
            return (int)Math.Round(v * UiScale);
        }
    }

    /// <summary>Цвета контекстных меню в палитре приложения (белый фон, тёплый выбор).</summary>
    internal class BunnyMenuColors : ProfessionalColorTable
    {
        public override Color MenuItemSelected { get { return Theme.RowSel; } }
        public override Color MenuItemBorder { get { return Theme.RowSel; } }
        public override Color MenuBorder { get { return Theme.Border; } }
        public override Color ToolStripDropDownBackground { get { return Theme.Card; } }
        public override Color ImageMarginGradientBegin { get { return Theme.Card; } }
        public override Color ImageMarginGradientMiddle { get { return Theme.Card; } }
        public override Color ImageMarginGradientEnd { get { return Theme.Card; } }
        public override Color SeparatorDark { get { return Theme.Border; } }
        public override Color SeparatorLight { get { return Theme.Card; } }
    }

    /// <summary>«Таблетка» с цветной точкой — индикатор режима перехвата в нижней полосе.
    /// Своя отрисовка, чтобы читаться как статус, а не как кнопка.</summary>
    internal class BunnyPill : Control
    {
        public float UiScale = 1f;
        public Color Fill = Theme.Bg;
        public Color DotColor = Theme.Muted;
        public Color TextColor = Theme.OnDark;
        public Color BorderColor = Theme.Border;
        private bool hover;

        public BunnyPill()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Bar;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            hover = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.Clear(BackColor);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Math.Max(1, Width - 1), Math.Max(1, Height - 1));
            using (GraphicsPath path = Theme.Round(r, (int)Math.Round(10 * UiScale)))
            using (SolidBrush brush = new SolidBrush(hover ? Theme.BgDeep : Fill))
            using (Pen pen = new Pen(BorderColor, Math.Max(1f, UiScale)))
            {
                g.FillPath(brush, path);
                g.DrawPath(pen, path);
            }

            int dot = Math.Max(6, (int)Math.Round(8 * UiScale));
            int left = (int)Math.Round(16 * UiScale);
            using (SolidBrush brush = new SolidBrush(DotColor))
                g.FillEllipse(brush, left, (Height - dot) / 2, dot, dot);

            int textLeft = left + dot + (int)Math.Round(8 * UiScale);
            Rectangle textRect = new Rectangle(textLeft, 0,
                Math.Max(1, Width - textLeft - (int)Math.Round(14 * UiScale)), Height);
            TextRenderer.DrawText(g, Text, Font, textRect, TextColor,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    /// <summary>Переключатель-пилюля. Наследник CheckBox: клавиатура, BM_CLICK
    /// и клик по центру работают как у обычного флажка (нужно тестам).</summary>
    internal class ToggleSwitch : CheckBox
    {
        public float UiScale = 1f;
        public Color Surface = Theme.Card;
        public Color TextColor = Theme.OnDark;
        public Color TrackOn = Theme.Sea;
        public Color TrackOff = Theme.BorderOnDark;
        public string SubText = "";
        private bool hover;

        public ToggleSwitch()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            AutoSize = false;
            Cursor = Cursors.Hand;
            BackColor = Theme.Sidebar;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            hover = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.Clear(Surface);
            g.SmoothingMode = SmoothingMode.AntiAlias;

            int trackW = S(36);
            int trackH = S(20);
            int x = S(2);
            int y = SubText.Length > 0 ? S(4) : (Height - trackH) / 2;
            Rectangle track = new Rectangle(x, y, trackW, trackH);
            Color trackColor = Checked ? TrackOn : (hover ? Theme.Sea : TrackOff);
            using (GraphicsPath path = Theme.Round(track, trackH / 2))
            using (SolidBrush brush = new SolidBrush(trackColor))
                g.FillPath(brush, path);
            int knob = trackH - S(4);
            int knobX = Checked ? track.Right - knob - S(2) : track.X + S(2);
            using (SolidBrush knobBrush = new SolidBrush(Theme.Card))
                g.FillEllipse(knobBrush, knobX, track.Y + S(2), knob, knob);

            int textX = trackW + S(12);
            Rectangle textRect = new Rectangle(textX, 0, Math.Max(S(20), Width - textX), SubText.Length > 0 ? S(20) : Height);
            TextRenderer.DrawText(g, Text, Font, textRect, TextColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            if (SubText.Length > 0)
            {
                using (Font subFont = new Font(Font.FontFamily, Font.Size * 0.90f, FontStyle.Regular, GraphicsUnit.Pixel))
                {
                    Rectangle subRect = new Rectangle(textX, S(22), Math.Max(S(20), Width - textX), Height - S(22));
                    TextRenderer.DrawText(g, SubText, subFont, subRect, Theme.OnDarkDim,
                        TextFormatFlags.Left | TextFormatFlags.Top |
                        TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                }
            }
        }

        private int S(int v)
        {
            return (int)Math.Round(v * UiScale);
        }
    }

    /// <summary>Строка списка мест: провайдер, лучший узел, пинг, доступность.</summary>
    internal class ServerItem
    {
        public string Provider = "";
        public string Key = "";
        public string Place = "";
        public string Short = "";
        public string Name = "";
        public string BestTitle = "";
        public int? Ping;
        public bool Alive = true;
        public bool Current;
        public bool ListedCurrent;
        public bool Auto;

        public string Tag
        {
            get { return Provider + ":" + Key; }
        }
    }

    /// <summary>Строка списка серверов: индикатор, место и пинг.</summary>
    internal class ServerRow : RadioButton
    {
        public float UiScale = 1f;
        public bool IsCurrent;
        public string PingText = "";
        public Color PingColor = Theme.Secondary;
        private bool hover;
        private Font pingFont;
        private float pingFontScale = -1f;

        public ServerRow()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            AutoSize = false;
            Cursor = Cursors.Hand;
            BackColor = Theme.Card;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            hover = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.Clear(Theme.Card);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle row = new Rectangle(S(4), S(2), Math.Max(1, Width - S(8)), Math.Max(1, Height - S(4)));
            bool isCurrent = IsCurrent || Checked;
            Color rowColor = isCurrent ? Theme.RowSel : (hover ? Theme.RowHover : Theme.Card);
            using (GraphicsPath path = Theme.Round(row, S(10)))
            using (SolidBrush fill = new SolidBrush(rowColor))
            using (Pen pen = new Pen(isCurrent ? Theme.Ink : Theme.Border,
                isCurrent ? Math.Max(1f, 2f * UiScale) : Math.Max(1f, 1.5f * UiScale)))
            {
                g.FillPath(fill, path);
                g.DrawPath(pen, path);
            }

            // Акцентная полоска слева: выбранный сервер видно сразу, не только по фону.
            if (isCurrent)
                using (SolidBrush bar = new SolidBrush(Theme.Accent))
                using (GraphicsPath barPath = Theme.Round(new Rectangle(S(6), S(11), S(4), Math.Max(S(8), Height - S(22))), S(2)))
                    g.FillPath(bar, barPath);

            int cx = S(20);
            int cy = Height / 2;
            int r = S(8);
            using (Pen ring = new Pen(isCurrent ? Theme.Ink : Theme.Secondary, Math.Max(1f, 1.5f * UiScale)))
                g.DrawEllipse(ring, cx - r, cy - r, r * 2, r * 2);
            if (isCurrent)
                using (SolidBrush dot = new SolidBrush(Theme.Accent2))
                    g.FillEllipse(dot, cx - S(5), cy - S(5), S(10), S(10));

            int textX = S(34);
            int textW = Math.Max(S(20), Width - S(64) - S(20) - textX);
            Rectangle textRect = new Rectangle(textX, 0, textW, Height);
            TextRenderer.DrawText(g, Text, Font, textRect, Theme.Ink,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter
                | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine
                | TextFormatFlags.NoPrefix);

            if (!string.IsNullOrEmpty(PingText))
            {
                Rectangle pingRect = new Rectangle(Width - S(8) - S(64), 0,
                    S(64), Height);
                TextRenderer.DrawText(g, PingText, PingFont(), pingRect, PingColor,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter
                    | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
            }
        }

        /// <summary>Шрифт пинга живёт вместе со строкой: TextRenderer кэширует
        /// GDI-шрифт, и временный Font может быть уничтожен сборщиком мусора
        /// между отрисовками (отсюда ArgumentException в GetHeight).</summary>
        private Font PingFont()
        {
            if (pingFont == null || Math.Abs(pingFontScale - UiScale) > 0.001f)
            {
                if (pingFont != null)
                    pingFont.Dispose();
                pingFont = Theme.MakeFont("nunito", 12.5f * UiScale, FontStyle.Regular);
                pingFontScale = UiScale;
            }
            return pingFont;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && pingFont != null)
            {
                pingFont.Dispose();
                pingFont = null;
            }
            base.Dispose(disposing);
        }

        private Font F(float px)
        {
            return Theme.MakeFont("nunito", px * UiScale, FontStyle.Regular);
        }

        private int S(int v)
        {
            return (int)Math.Round(v * UiScale);
        }
    }

    /// <summary>Плитка метрики на тёмной панели: подпись + крупное значение.</summary>
    internal class StatTile : Control
    {
        public float UiScale = 1f;
        private string caption = "";
        private string value = "—";

        // Свойства, а не поля: каждая смена текста перерисовывает плитку.
        // С обычным полем значение менялось, но Control не знал об этом
        // и оставался на экране старым (задержка и сессия «зависали»).
        public string Caption
        {
            get { return caption; }
            set
            {
                if (caption == value)
                    return;
                caption = value ?? "";
                Invalidate();
            }
        }

        public string Value
        {
            get { return value; }
            set
            {
                string text = value ?? "";
                if (this.value == text)
                    return;
                this.value = text;
                Invalidate();
            }
        }

        public StatTile()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Sidebar;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.Clear(Theme.Sidebar);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Math.Max(1, Width - 1), Math.Max(1, Height - 1));
            using (GraphicsPath path = Theme.Round(r, (int)Math.Round(10 * UiScale)))
            using (SolidBrush fill = new SolidBrush(Theme.Tile))
                g.FillPath(fill, path);

            Rectangle capRect = new Rectangle(S(12), S(9), Math.Max(1, Width - S(20)), S(14));
            TextRenderer.DrawText(g, Caption, F(10, FontStyle.Bold), capRect, Theme.OnDarkDim,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);

            Rectangle valRect = new Rectangle(S(12), S(26), Math.Max(1, Width - S(20)), S(24));
            TextRenderer.DrawText(g, Value, F(17, FontStyle.Bold), valRect, Theme.OnDark,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        private Font F(float px, FontStyle style)
        {
            return Theme.MakeFont("nunito", px * UiScale, style);
        }

        private int S(int v)
        {
            return (int)Math.Round(v * UiScale);
        }
    }

    /// <summary>Живой заяц в левой панели: моргает, шевелит ушами,
    /// радуется связи и грустнеет, когда мост молчит.</summary>
    internal class BunnyMascot : Control
    {
        public float UiScale = 1f;
        public int Mood;            // 0 работа, 1 всё хорошо, 2 предупреждение, 3 беда
        private int hopFrames;
        private int blinkTimer;
        private bool blinking;
        private readonly Random rnd = new Random();

        public BunnyMascot()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Sidebar;
            blinkTimer = 8 + rnd.Next(10);
        }

        public void Hop()
        {
            hopFrames = 10;
            Invalidate();
        }

        public void Tick()
        {
            if (hopFrames > 0)
                hopFrames--;
            if (blinking)
            {
                blinking = false;
            }
            else if (--blinkTimer <= 0)
            {
                blinking = true;
                blinkTimer = 14 + rnd.Next(20);
            }
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.Clear(Theme.Sidebar);
            g.SmoothingMode = SmoothingMode.AntiAlias;

            float k = Math.Min(Width, Height) / 64f;
            float hop = hopFrames > 0 ? (float)(Math.Sin((10 - hopFrames) * Math.PI / 10.0) * 7) : 0f;
            g.TranslateTransform(0, -hop);
            float droop = Mood >= 3 ? 6f : (Mood == 2 ? 3f : 0f);

            using (SolidBrush fur = new SolidBrush(Color.FromArgb(255, 253, 247)))
            using (SolidBrush inner = new SolidBrush(Color.FromArgb(250, 190, 200)))
            using (SolidBrush dark = new SolidBrush(Color.FromArgb(34, 49, 75)))
            using (Pen outline = new Pen(Color.FromArgb(226, 214, 196), Math.Max(1f, k)))
            {
                // Уши: при плохом настроении опускаются.
                RectangleF earL = new RectangleF(13 * k, (1 + droop * 0.6f) * k, 12 * k, (28 - droop) * k);
                RectangleF earR = new RectangleF(39 * k, (1 + droop * 0.6f) * k, 12 * k, (28 - droop) * k);
                g.FillEllipse(fur, earL);
                g.DrawEllipse(outline, earL);
                g.FillEllipse(fur, earR);
                g.DrawEllipse(outline, earR);
                g.FillEllipse(inner, (16 + droop * 0.4f) * k, (5 + droop * 0.6f) * k, 6 * k, (19 - droop * 0.6f) * k);
                g.FillEllipse(inner, (42 + droop * 0.4f) * k, (5 + droop * 0.6f) * k, 6 * k, (19 - droop * 0.6f) * k);

                // Голова и морда.
                RectangleF head = new RectangleF(9 * k, (21 + droop * 0.4f) * k, 46 * k, 40 * k);
                g.FillEllipse(fur, head);
                g.DrawEllipse(outline, head);

                // Глаза (моргают) и брови-эмоции.
                float eyeY = (38 + droop * 0.4f) * k;
                if (blinking)
                {
                    using (Pen lid = new Pen(Color.FromArgb(34, 49, 75), 1.6f * k))
                    {
                        g.DrawLine(lid, 23 * k, eyeY + 2 * k, 29 * k, eyeY + 2 * k);
                        g.DrawLine(lid, 36 * k, eyeY + 2 * k, 42 * k, eyeY + 2 * k);
                    }
                }
                else
                {
                    g.FillEllipse(dark, 23 * k, eyeY, 5 * k, 5 * k);
                    g.FillEllipse(dark, 36 * k, eyeY, 5 * k, 5 * k);
                }

                // Нос и усики.
                g.FillEllipse(inner, 30 * k, (46 + droop * 0.3f) * k, 5 * k, 3.5f * k);
                using (Pen whisker = new Pen(Color.FromArgb(150, 160, 175), Math.Max(1f, 0.8f * k)))
                {
                    g.DrawLine(whisker, 12 * k, 46 * k, 22 * k, 48 * k);
                    g.DrawLine(whisker, 12 * k, 50 * k, 22 * k, 50 * k);
                    g.DrawLine(whisker, 53 * k, 46 * k, 43 * k, 48 * k);
                    g.DrawLine(whisker, 53 * k, 50 * k, 43 * k, 50 * k);
                }
                // Румянец.
                using (SolidBrush blush = new SolidBrush(Color.FromArgb(60, 250, 190, 200)))
                {
                    g.FillEllipse(blush, 17 * k, 47 * k, 8 * k, 5 * k);
                    g.FillEllipse(blush, 40 * k, 47 * k, 8 * k, 5 * k);
                }
            }

            // Настроение: у хорошей связи над ухом «сигнал».
            if (Mood == 1)
            {
                using (Pen wave = new Pen(Theme.Ok, Math.Max(1f, 1.4f * k)))
                {
                    g.DrawArc(wave, 47 * k, 2 * k, 9 * k, 9 * k, -60, 120);
                    g.DrawArc(wave, 51 * k, 0, 11 * k, 13 * k, -60, 120);
                }
            }
            else if (Mood == 3)
            {
                using (Font mark = new Font("Segoe UI", 12 * UiScale, FontStyle.Bold, GraphicsUnit.Pixel))
                    g.DrawString("!", mark, Brushes.IndianRed, 50 * k, 8 * k);
            }
            g.ResetTransform();
        }
    }

    internal sealed class MainForm : Form
    {
        private const string AppName = "NuVpnPogodi";
        private const string AppVersion = "4.6";
        private const string ProfileName = "NuVpnPogodi";
        private const string TaskName = "NuVpnPogodi";
        private const string LegacyTaskName = "BunnySwitch";

        private readonly string baseDir;
        private readonly string configDir;
        private readonly string logsDir;
        private readonly string settingsPath;
        private readonly string bridgeScript;
        private readonly string guiLog;
        private readonly int port;
        private readonly string controlToken;
        private static readonly Mutex SettingsMutex =
            new Mutex(false, @"Local\NuVpnPogodi.Settings");

        private readonly bool noProxyBridge;
        private readonly bool trayMode;
        private readonly Icon iconBlue;
        private readonly Icon iconRed;
        private float scale = 1f;

        // Масштабирование интерфейса (Фаза 8): вёрстка хранится в логических
        // пикселях 96 dpi, а LayoutAll()/ApplyScale() пересчитывают её под DPI.
        private Size baseClientSize = new Size(940, 640);

        private readonly ToolTip tips = new ToolTip();

        // Поведение крестика/трея (Фаза 8): "" — спросить, "tray" — в трей, "exit" — выйти.
        private string closeAction = "";
        private bool autostartWanted;
        private bool firstRunDone;
        private bool firstRun;
        // Тестовый хук: зафиксировать масштаб интерфейса (например 96 → 100%),
        // чтобы проверить вёрстку на нетипичном DPI без смены настроек экрана.
        private bool testScale;

        // --- Левая тёмная панель состояния --------------------------------
        private readonly Panel pnlSide = new Panel();
        private readonly Panel pnlMain = new Panel();
        private readonly BunnyMascot mascot = new BunnyMascot();
        private readonly Label lblBrand = new Label();
        private readonly Label lblBrandSub = new Label();
        private readonly Label lblSection = new Label();
        private readonly Label lblStatus = new Label();
        private readonly Label lblQuip = new Label();
        private readonly Label lblServer = new Label();
        private readonly StatTile tileLatency = new StatTile();
        private readonly StatTile tileSession = new StatTile();
        private readonly ToggleSwitch chkAuto = new ToggleSwitch();
        private readonly ToggleSwitch chkStartup = new ToggleSwitch();
        private readonly ToggleSwitch chkBrowserCache = new ToggleSwitch();
        private readonly BunnyButton btnProxyBridge = new BunnyButton();
        private readonly BunnyButton btnDiag = new BunnyButton();
        private readonly Label lblVersion = new Label();

        // --- Карточки -----------------------------------------------------
        private readonly BunnyCard grpServers = new BunnyCard();
        private readonly Label lblServersTitle = new Label();
        private readonly Panel pnlServers = new Panel();
        private readonly List<ServerRow> serverRadios = new List<ServerRow>();
        private readonly List<string> serverKeys = new List<string>();
        private string serverListSignature = "";
        private string shownServer = "";
        private string currentPlaceName = "";
        private bool serversExpanded;
        private System.Collections.ArrayList lastServerList;
        private BunnyButton btnServersMore;
        private Font serverFont;

        private readonly BunnyCard grpApps = new BunnyCard();
        private readonly Label lblAppsTitle = new Label();
        private readonly ListBox lstApps = new ListBox();
        private readonly BunnyButton btnAdd = new BunnyButton();
        private readonly BunnyButton btnRemove = new BunnyButton();
        private readonly BunnyButton btnApply = new BunnyButton();
        private readonly BunnyButton btnLaunch = new BunnyButton();
        private readonly Label lblHint = new Label();

        private readonly BunnyCard grpLog = new BunnyCard();
        private readonly Label lblLogTitle = new Label();
        private readonly BunnyButton btnLogToggle = new BunnyButton();
        private readonly BunnyButton btnLogCopy = new BunnyButton();
        private readonly BunnyButton btnLogOpen = new BunnyButton();
        private readonly TextBox txtLog = new TextBox();

        // --- Нижняя панель действий ---------------------------------------
        private readonly BunnyCard pnlBar = new BunnyCard();
        private readonly BunnyButton btnReconnect = new BunnyButton();
        private readonly BunnyButton btnAutoSwitch = new BunnyButton();
        private readonly BunnyButton btnMore = new BunnyButton();
        private readonly BunnyPill pillProxyMode = new BunnyPill();

        private string currentProvider = "bunny";
        private bool logOpen;
        private Color statusColor = Theme.Muted;
        private Color statusDotColor = Theme.OnDarkDim;
        private int lastMood = -1;
        private readonly Random rnd = new Random();
        private readonly HashSet<string> runningNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private int petCount;
        private System.Windows.Forms.Timer uiTimer;

        private NotifyIcon tray;
        private System.Windows.Forms.Timer timer;
        private System.Windows.Forms.Timer testExitTimer;
        private Process bridgeProcess;
        // Наш собственный ProxyBridge (тот, что запустили мы). Чужие экземпляры
        // (служба ProxyBridgeSvc, другая установка) не трогаем никогда.
        private Process proxyProcess;
        private int proxyPid;
        private string proxyDir;
        private List<string> apps = new List<string>();
        private readonly List<EnvApp> envApps = new List<EnvApp>();
        private readonly List<string> listKeys = new List<string>();
        private Dictionary<string, object> settings = new Dictionary<string, object>();
        private string currentServer = "frankfurt";
        private bool autoSwitch = true;
        private bool updating;
        private bool exiting;
        private int shownErrors;

        // Самоподъём (К3): мост и ProxyBridge поднимаются сами, но не чаще
        // 1 раза в 30 с и не более 3 попыток подряд; дальше — ручной перезапуск.
        private const int HealMaxAttempts = 3;
        private const int HealCooldownSeconds = 30;
        private int bridgeFailCount;
        private int bridgeHealAttempts;
        private DateTime lastBridgeHealUtc = DateTime.MinValue;
        private bool bridgeNeedsManual;
        private int proxyHealAttempts;
        private DateTime lastProxyHealUtc = DateTime.MinValue;
        private DateTime lastProxyCheckUtc = DateTime.MinValue;
        private bool proxyNeedsManual;

        public MainForm()
        {
            baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
            configDir = Path.Combine(baseDir, "config");
            logsDir = Path.Combine(baseDir, "logs");
            settingsPath = Path.Combine(configDir, "settings.json");
            bridgeScript = Path.Combine(baseDir, "bridge", "bunny_bridge.py");
            guiLog = Path.Combine(logsDir, "gui.log");
            port = ParsePort();
            controlToken = EnsureControlToken();
            noProxyBridge = Environment.GetEnvironmentVariable("BUNNY_NO_PROXYBRIDGE") == "1";
            string[] cmdArgs = Environment.GetCommandLineArgs();
            bool hasShow = Array.IndexOf(cmdArgs, "--show") >= 0;
            // START.cmd запускает exe с --start: окно показываем, чтобы человек видел,
            // как идёт установка и подключение.
            bool hasStart = Array.IndexOf(cmdArgs, "--start") >= 0;
            iconBlue = MakeIcon(Color.FromArgb(0, 114, 206));
            iconRed = MakeIcon(Color.FromArgb(200, 48, 48));
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero))
                scale = g.DpiX / 96f;

            string dpiOverride = Environment.GetEnvironmentVariable("BUNNY_TEST_UI_DPI");
            int testDpi;
            if (!string.IsNullOrEmpty(dpiOverride) && int.TryParse(dpiOverride, out testDpi)
                && testDpi >= 48 && testDpi <= 480)
            {
                scale = testDpi / 96f;
                testScale = true;
            }

            BuildUi();
            BuildTray();
            LoadSettings();
            FillApps();

            // Первый запуск (нет settings.json или ещё не отмечали first_run_done) —
            // показать окно. Иначе, как и раньше, без --show стартуем в трее.
            firstRun = !File.Exists(settingsPath) || !firstRunDone;
            trayMode = !hasShow && !hasStart && !firstRun;

            Shown += delegate
            {
                if (trayMode)
                    Hide();
                if (firstRun)
                {
                    // Первый запуск: показать окно и запомнить, что он состоялся.
                    firstRun = false;
                    firstRunDone = true;
                    ShowFromTray();
                    SaveSettings();
                }
                ThreadPool.QueueUserWorkItem(delegate { InitializeAll(); });
            };
            FormClosing += OnFormClosing;
        }

        private static int ParsePort()
        {
            try
            {
                string raw = Environment.GetEnvironmentVariable("BUNNY_BRIDGE_PORT");
                int value;
                if (!string.IsNullOrEmpty(raw) && int.TryParse(raw, out value) && value > 0 && value < 65536)
                    return value;
            }
            catch { }
            return 8899;
        }

        private string EnsureControlToken()
        {
            string path = Path.Combine(configDir, "bridge_token.txt");
            try
            {
                if (File.Exists(path))
                {
                    string saved = File.ReadAllText(path, Encoding.UTF8).Trim();
                    if (saved.Length >= 16)
                        return saved;
                }
            }
            catch { }

            byte[] bytes = new byte[24];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                rng.GetBytes(bytes);
            string token = BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
            try
            {
                Directory.CreateDirectory(configDir);
                File.WriteAllText(path, token + "\r\n", new UTF8Encoding(false));
            }
            catch { }
            return token;
        }

        // ------------------------------------------------------------ UI

        private void BuildUi()
        {
            Text = "Ну, ВПН, погоди! — интернет без волков";
            ClientSize = baseClientSize;
            MinimumSize = new Size(880, 600);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.Sizable;
            MaximizeBox = true;
            AutoSize = false;
            AutoScroll = false;
            BackColor = Theme.Bg;
            Font = Theme.MakeFont("nunito", 12f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.None;
            Icon = iconBlue;
            DoubleBuffered = true;

            // ---- левая тёмная панель состояния ---------------------------
            pnlSide.BackColor = Theme.Sidebar;
            pnlSide.Width = 260;
            pnlSide.Paint += PaintSidebar;
            Controls.Add(pnlSide);

            mascot.Cursor = Cursors.Hand;
            mascot.SetBounds(20, 14, 64, 64);
            mascot.Click += delegate { PetTheBunny(); };
            mascot.DoubleClick += delegate { FeedTheBunny(); };
            pnlSide.Controls.Add(mascot);

            lblBrand.SetBounds(94, 24, 156, 22);
            lblBrand.Text = "Ну, ВПН, погоди!";
            lblBrand.ForeColor = Theme.OnDark;
            pnlSide.Controls.Add(lblBrand);

            lblBrandSub.SetBounds(94, 48, 156, 18);
            lblBrandSub.Text = "интернет без волков";
            lblBrandSub.ForeColor = Theme.OnDarkDim;
            pnlSide.Controls.Add(lblBrandSub);

            lblSection.SetBounds(20, 106, 220, 16);
            lblSection.Text = "СОСТОЯНИЕ";
            lblSection.ForeColor = Theme.OnDarkDim;
            pnlSide.Controls.Add(lblSection);

            lblStatus.SetBounds(36, 126, 208, 28);
            lblStatus.Text = "Запуск…";
            lblStatus.ForeColor = Theme.OnDark;
            lblStatus.AutoEllipsis = true;
            pnlSide.Controls.Add(lblStatus);

            lblQuip.SetBounds(20, 160, 220, 34);
            lblQuip.Text = "Зайчик протирает уши после сна…";
            lblQuip.ForeColor = Theme.OnDarkDim;
            pnlSide.Controls.Add(lblQuip);

            lblServer.SetBounds(20, 196, 220, 44);
            lblServer.Text = "Сервер: —";
            lblServer.ForeColor = Theme.OnDark;
            lblServer.AutoEllipsis = true;
            pnlSide.Controls.Add(lblServer);

            tileLatency.Caption = "ЗАДЕРЖКА";
            tileLatency.SetBounds(20, 244, 104, 52);
            pnlSide.Controls.Add(tileLatency);

            tileSession.Caption = "СЕССИЯ";
            tileSession.SetBounds(132, 244, 104, 52);
            pnlSide.Controls.Add(tileSession);

            chkAuto.Text = "Автопереключение";
            chkAuto.SetBounds(20, 298, 220, 40);
            chkAuto.Checked = true;
            chkAuto.CheckedChanged += OnAutoChanged;
            chkAuto.Surface = Theme.Sidebar;
            chkAuto.TextColor = Theme.OnDark;
            pnlSide.Controls.Add(chkAuto);

            chkStartup.Text = "Запускать при входе";
            chkStartup.SetBounds(20, 340, 220, 40);
            chkStartup.CheckedChanged += OnStartupChanged;
            chkStartup.Surface = Theme.Sidebar;
            chkStartup.TextColor = Theme.OnDark;
            pnlSide.Controls.Add(chkStartup);

            chkBrowserCache.Text = "Браузерный резерв";
            chkBrowserCache.SubText = "сессия из кэша, если API недоступен";
            chkBrowserCache.SetBounds(20, 382, 220, 54);
            chkBrowserCache.Checked = true;
            chkBrowserCache.CheckedChanged += OnBrowserCacheChanged;
            chkBrowserCache.Surface = Theme.Sidebar;
            chkBrowserCache.TextColor = Theme.OnDark;
            pnlSide.Controls.Add(chkBrowserCache);

            btnProxyBridge.Text = "Открыть ProxyBridge";
            btnProxyBridge.Surface = Theme.Sidebar;
            btnProxyBridge.Fill = Theme.Sidebar;
            btnProxyBridge.FillHover = Theme.TileHover;
            btnProxyBridge.FillPress = Theme.Tile;
            btnProxyBridge.LineColor = Theme.BorderOnDark;
            btnProxyBridge.TextColor = Theme.OnDark;
            btnProxyBridge.Click += OnOpenProxyBridge;
            pnlSide.Controls.Add(btnProxyBridge);

            btnDiag.Text = "Проверить Telegram";
            btnDiag.MakeAccent();
            btnDiag.Surface = Theme.Sidebar;
            btnDiag.Click += OnCheckTelegram;
            pnlSide.Controls.Add(btnDiag);

            lblVersion.Text = "v" + AppVersion + " · заяц на посту";
            lblVersion.ForeColor = Theme.OnDarkDim;
            pnlSide.Controls.Add(lblVersion);

            // ---- правая светлая область ---------------------------------
            pnlMain.BackColor = Theme.Bg;
            pnlMain.Resize += delegate { LayoutContent(); };
            Controls.Add(pnlMain);

            // Пересчёт всей геометрии при изменении размера окна.
            Resize += delegate { LayoutAll(); };
            // Перенос между мониторами с разным DPI: пересчитываем масштаб.
            DpiChanged += delegate(object sender, DpiChangedEventArgs e)
            {
                if (testScale)
                    return;
                scale = e.DeviceDpiNew / 96f;
                ApplyScale();
            };

            BuildServersCard();
            BuildAppsCard();
            BuildLogCard();
            BuildActionBar();

            ApplyScale();

            tips.AutoPopDelay = 12000;
            tips.InitialDelay = 500;
            tips.ReshowDelay = 200;
            tips.SetToolTip(btnApply, "Применить список: .exe перехватывается по имени процесса, .py/.cmd/.bat — через переменные окружения.");
            tips.SetToolTip(btnLaunch, "Запустить выбранную программу из списка (работает для [env]-записей).");
            tips.SetToolTip(btnAdd, "Добавить .exe или скрипт в список приложений через прокси.");
            tips.SetToolTip(btnRemove, "Убрать выбранную программу из списка.");
            tips.SetToolTip(btnReconnect, "Полностью остановить и запустить мост заново. Окно закрывать не нужно.");
            tips.SetToolTip(chkBrowserCache, "Разрешить брать сессию из кэша браузера, если API Bunny недоступно.");
            tips.SetToolTip(btnLogToggle, "Развернуть журнал.");
            tips.SetToolTip(btnLogCopy, "Скопировать журнал в буфер обмена.");
            tips.SetToolTip(btnLogOpen, "Открыть папку с журналами.");

            // Заячья жизнь: моргает, шевелит ушами и прыгает после «погладить».
            uiTimer = new System.Windows.Forms.Timer();
            uiTimer.Interval = 380;
            uiTimer.Tick += delegate
            {
                if (!Visible || WindowState == FormWindowState.Minimized)
                    return;
                mascot.Tick();
            };
            uiTimer.Start();
        }

        private void BuildServersCard()
        {
            pnlMain.Controls.Add(grpServers);

            lblServersTitle.Text = "Серверы";
            lblServersTitle.ForeColor = Theme.Text;
            lblServersTitle.BackColor = Theme.Card;
            grpServers.Controls.Add(lblServersTitle);

            pnlServers.BackColor = Theme.Card;
            pnlServers.AutoScroll = true;
            grpServers.Controls.Add(pnlServers);
        }

        private void BuildAppsCard()
        {
            pnlMain.Controls.Add(grpApps);

            lblAppsTitle.Text = "Приложения через прокси";
            lblAppsTitle.ForeColor = Theme.Text;
            lblAppsTitle.BackColor = Theme.Card;
            lblAppsTitle.AutoEllipsis = true;
            grpApps.Controls.Add(lblAppsTitle);

            lstApps.IntegralHeight = false;
            lstApps.BorderStyle = BorderStyle.None;
            lstApps.BackColor = Theme.Card;
            lstApps.DrawMode = DrawMode.OwnerDrawFixed;
            lstApps.ItemHeight = 40;
            lstApps.DrawItem += DrawAppItem;
            lstApps.SelectedIndexChanged += delegate { UpdateLaunchState(); };
            lstApps.DoubleClick += delegate { OnLaunchApp(lstApps, EventArgs.Empty); };
            grpApps.Controls.Add(lstApps);

            btnAdd.Text = "Добавить программу…";
            btnAdd.MakeSecondary();
            btnAdd.Click += OnAddApp;
            grpApps.Controls.Add(btnAdd);

            btnRemove.Text = "Удалить";
            btnRemove.MakeSecondary();
            btnRemove.Click += OnRemoveApp;
            grpApps.Controls.Add(btnRemove);

            btnApply.Text = "Применить";
            btnApply.MakeAccent();
            btnApply.Click += OnApplyApps;
            grpApps.Controls.Add(btnApply);

            btnLaunch.Text = "Запустить";
            btnLaunch.MakeSecondary();
            btnLaunch.Click += OnLaunchApp;
            grpApps.Controls.Add(btnLaunch);

            lblHint.ForeColor = Theme.Muted;
            lblHint.BackColor = Theme.Card;
            lblHint.AutoEllipsis = true;
            lblHint.Text = ".exe — перехват по имени; .py/.cmd/.bat — через HTTP_PROXY, без перехвата.";
            tips.SetToolTip(lblHint,
                ".exe — перехват по имени процесса. .py/.cmd/.bat — через переменные "
                + "окружения HTTP_PROXY/HTTPS_PROXY, без перехвата. «Запустить» — для записей [env].");
            grpApps.Controls.Add(lblHint);
        }

        private void BuildLogCard()
        {
            pnlMain.Controls.Add(grpLog);

            lblLogTitle.Text = "Журнал";
            lblLogTitle.ForeColor = Theme.Text;
            lblLogTitle.BackColor = Theme.Card;
            grpLog.Controls.Add(lblLogTitle);

            btnLogToggle.Text = "Показать";
            btnLogToggle.MakeGhost();
            btnLogToggle.Radius = 8;
            btnLogToggle.Click += delegate
            {
                logOpen = !logOpen;
                SaveSettings();
                LayoutContent();
            };
            grpLog.Controls.Add(btnLogToggle);

            btnLogCopy.Text = "Копия";
            btnLogCopy.MakeGhost();
            btnLogCopy.Radius = 8;
            btnLogCopy.Click += delegate
            {
                try
                {
                    if (txtLog.Text.Length > 0)
                    {
                        Clipboard.SetText(txtLog.Text);
                        SetQuip("Журнал скопирован. Заяц поставил лапку.", 3000);
                    }
                }
                catch { }
            };
            grpLog.Controls.Add(btnLogCopy);

            btnLogOpen.Text = "Папка";
            btnLogOpen.MakeGhost();
            btnLogOpen.Radius = 8;
            btnLogOpen.Click += delegate
            {
                try
                {
                    Directory.CreateDirectory(logsDir);
                    Process.Start("explorer.exe", logsDir);
                }
                catch { }
            };
            grpLog.Controls.Add(btnLogOpen);

            txtLog.Multiline = true;
            txtLog.ReadOnly = true;
            txtLog.ScrollBars = ScrollBars.Vertical;
            txtLog.BorderStyle = BorderStyle.None;
            txtLog.BackColor = Theme.Card;
            txtLog.ForeColor = Color.FromArgb(51, 51, 68);
            grpLog.Controls.Add(txtLog);
        }

        private void BuildActionBar()
        {
            pnlBar.FillColor = Theme.Bar;
            pnlBar.LineColor = Theme.Border;
            pnlMain.Controls.Add(pnlBar);

            btnReconnect.Text = "Переподключить";
            btnReconnect.MakeAccent();
            btnReconnect.Surface = Theme.Bar;
            btnReconnect.Click += OnReconnect;
            pnlBar.Controls.Add(btnReconnect);

            btnAutoSwitch.Text = "Автопереключение";
            btnAutoSwitch.MakeSecondary();
            btnAutoSwitch.Surface = Theme.Bar;
            btnAutoSwitch.Click += delegate { chkAuto.Checked = !chkAuto.Checked; };
            pnlBar.Controls.Add(btnAutoSwitch);

            btnMore.Text = "Ещё";
            btnMore.MakeSecondary();
            btnMore.Surface = Theme.Bar;
            btnMore.Click += ShowMoreMenu;
            tips.SetToolTip(btnMore, "Ещё: журнал, перезапуск моста, ProxyBridge, трей, выход.");
            pnlBar.Controls.Add(btnMore);

            pillProxyMode.Text = "Перехват не настроен";
            pillProxyMode.TextColor = Theme.Ink;
            pnlBar.Controls.Add(pillProxyMode);
        }

        private int S(int value)
        {
            return (int)Math.Round(value * scale);
        }

        private Font F(float pixels, FontStyle style)
        {
            return Theme.MakeFont("nunito", pixels * scale, style);
        }

        private Font FT(float pixels, FontStyle style)
        {
            return Theme.MakeFont("comfortaa", pixels * scale, style);
        }

        // Пересчитывает шрифты, масштаб кастомной отрисовки и всю геометрию.
        private void ApplyScale()
        {
            SuspendLayout();
            try
            {
                ApplyFonts();
                if (!baseClientSize.IsEmpty)
                    ClientSize = new Size(S(baseClientSize.Width), S(baseClientSize.Height));
                MinimumSize = new Size(S(880), S(600));
                LayoutAll();
            }
            finally
            {
                ResumeLayout(true);
            }
        }

        private void ApplyFonts()
        {
            Font = F(13, FontStyle.Regular);
            lblBrand.Font = FT(13, FontStyle.Bold);
            lblBrandSub.Font = F(11, FontStyle.Regular);
            lblSection.Font = F(10.5f, FontStyle.Bold);
            lblStatus.Font = FT(21, FontStyle.Bold);
            lblQuip.Font = F(11, FontStyle.Regular);
            lblServer.Font = F(12, FontStyle.Regular);
            lblVersion.Font = F(10.5f, FontStyle.Regular);
            lblServersTitle.Font = FT(16, FontStyle.Bold);
            lblAppsTitle.Font = FT(16, FontStyle.Bold);
            lblLogTitle.Font = FT(16, FontStyle.Bold);
            lblHint.Font = F(11.5f, FontStyle.Regular);
            pillProxyMode.Font = F(11.5f, FontStyle.Regular);
            tileLatency.Font = F(11, FontStyle.Regular);
            tileSession.Font = F(11, FontStyle.Regular);
            chkAuto.Font = F(12.5f, FontStyle.Regular);
            chkStartup.Font = F(12.5f, FontStyle.Regular);
            chkBrowserCache.Font = F(12.5f, FontStyle.Regular);
            btnProxyBridge.Font = F(12, FontStyle.Regular);
            btnDiag.Font = F(12, FontStyle.Bold);
            btnReconnect.Font = F(13, FontStyle.Regular);
            btnAutoSwitch.Font = F(12, FontStyle.Regular);
            btnMore.Font = F(12.5f, FontStyle.Regular);
            btnAdd.Font = F(12.5f, FontStyle.Regular);
            btnRemove.Font = F(12.5f, FontStyle.Regular);
            btnApply.Font = F(12.5f, FontStyle.Regular);
            btnLaunch.Font = F(12.5f, FontStyle.Regular);
            btnLogToggle.Font = F(12, FontStyle.Regular);
            btnLogCopy.Font = F(11.5f, FontStyle.Regular);
            btnLogOpen.Font = F(11.5f, FontStyle.Regular);
            lstApps.Font = F(13, FontStyle.Regular);
            txtLog.Font = new Font("Consolas", 11 * scale, FontStyle.Regular, GraphicsUnit.Pixel);

            float ui = scale;
            grpServers.UiScale = ui;
            grpApps.UiScale = ui;
            grpLog.UiScale = ui;
            pnlBar.UiScale = ui;
            tileLatency.UiScale = ui;
            tileSession.UiScale = ui;
            mascot.UiScale = ui;
            btnAdd.UiScale = ui;
            btnRemove.UiScale = ui;
            btnApply.UiScale = ui;
            btnLaunch.UiScale = ui;
            btnReconnect.UiScale = ui;
            btnAutoSwitch.UiScale = ui;
            btnMore.UiScale = ui;
            pillProxyMode.UiScale = ui;
            btnProxyBridge.UiScale = ui;
            btnDiag.UiScale = ui;
            btnLogToggle.UiScale = ui;
            btnLogCopy.UiScale = ui;
            btnLogOpen.UiScale = ui;
            chkAuto.UiScale = ui;
            chkStartup.UiScale = ui;
            chkBrowserCache.UiScale = ui;
            foreach (ServerRow row in serverRadios)
            {
                row.UiScale = ui;
                row.Font = serverFont ?? F(13f, FontStyle.Regular);
            }
            if (btnServersMore != null)
            {
                btnServersMore.UiScale = ui;
                btnServersMore.Font = F(12, FontStyle.Regular);
            }
        }

        private void LayoutAll()
        {
            int sideW = S(260);
            pnlSide.SetBounds(0, 0, sideW, ClientSize.Height);
            pnlMain.SetBounds(sideW, 0,
                Math.Max(0, ClientSize.Width - sideW), Math.Max(0, ClientSize.Height));
            LayoutSide();
            LayoutContent();
        }

        private void LayoutSide()
        {
            if (pnlSide.Width != S(260))
                pnlSide.Width = S(260);
            int h = pnlSide.ClientSize.Height;
            mascot.SetBounds(S(20), S(14), S(64), S(64));
            lblBrand.SetBounds(S(94), S(24), S(156), S(22));
            lblBrandSub.SetBounds(S(94), S(48), S(156), S(18));
            lblSection.SetBounds(S(20), S(106), S(220), S(16));
            lblStatus.SetBounds(S(36), S(126), S(208), S(28));
            lblQuip.SetBounds(S(20), S(160), S(220), S(34));
            lblServer.SetBounds(S(20), S(196), S(220), S(44));
            tileLatency.SetBounds(S(20), S(244), S(104), S(52));
            tileSession.SetBounds(S(132), S(244), S(104), S(52));
            chkAuto.SetBounds(S(20), S(298), S(220), S(40));
            chkStartup.SetBounds(S(20), S(340), S(220), S(40));
            chkBrowserCache.SetBounds(S(20), S(382), S(220), S(54));
            btnDiag.SetBounds(S(20), h - S(112), S(220), S(28));
            btnProxyBridge.SetBounds(S(20), h - S(76), S(220), S(24));
            lblVersion.SetBounds(S(20), h - S(38), S(220), S(16));
            pnlSide.Invalidate();
        }

        private void LayoutContent()
        {
            if (pnlMain.ClientSize.Width < S(400) || pnlMain.ClientSize.Height < S(300))
                return;
            int pad = S(24);
            int left = pad;
            int width = pnlMain.ClientSize.Width - pad * 2;
            int gap = S(16);
            int barH = S(64);
            int barTop = pnlMain.ClientSize.Height - S(12) - barH;
            pnlBar.SetBounds(left, barTop, width, barH);

            bool tight = pnlMain.ClientSize.Height < S(600);
            bool showLog = logOpen && !tight;
            int logH = showLog ? S(180) : S(52);
            int logTop = barTop - S(16) - logH;
            grpLog.SetBounds(left, logTop, width, logH);

            int colTop = S(20);
            int colsH = Math.Max(S(240), logTop - S(16) - colTop);
            int serversW = Math.Max(S(240), (width - gap) / 2);
            int appsW = Math.Max(S(240), width - gap - serversW);
            grpServers.SetBounds(left, colTop, serversW, colsH);
            grpApps.SetBounds(left + serversW + gap, colTop, appsW, colsH);

            LayoutServersCard();
            LayoutAppsCard();
            LayoutLogCard(showLog);
            LayoutBar();
        }

        private void LayoutServersCard()
        {
            int w = grpServers.ClientSize.Width;
            int h = grpServers.ClientSize.Height;
            lblServersTitle.SetBounds(S(20), S(12), Math.Max(S(100), w - S(40)), S(26));
            pnlServers.SetBounds(S(16), S(46),
                Math.Max(S(60), w - S(32)),
                Math.Max(S(40), h - S(58)));
            int rowW = Math.Max(S(60), pnlServers.ClientSize.Width
                - SystemInformation.VerticalScrollBarWidth - S(6));
            FitServerFont(rowW);
            bool hasMore = btnServersMore != null && !btnServersMore.IsDisposed;
            int count = serverRadios.Count;
            // Строки тянутся по высоте карточки (44–88), чтобы внизу не оставалось пустой трети.
            int rowH = S(44);
            if (count > 0)
            {
                int room = pnlServers.ClientSize.Height - (hasMore ? S(48) : 0) - S(4);
                if (room > 0)
                    rowH = Math.Max(S(44), Math.Min(S(88), room / count));
            }
            for (int i = 0; i < serverRadios.Count; i++)
                serverRadios[i].SetBounds(0, S(2) + i * rowH, rowW, rowH);
            if (hasMore)
                btnServersMore.SetBounds(S(12), S(6) + count * rowH,
                    Math.Max(S(60), rowW - S(24)), S(36));
            NoHorizontalScroll();
        }

        private int serverFontWidth = -1;
        private float serverFontSize = -1f;

        private void FitServerFont(int rowW)
        {
            int available = Math.Max(S(20), rowW - S(34) - S(64) - S(20));
            List<string> labels = new List<string>();
            labels.Add(ServerRowText(new ServerItem { Auto = true }));
            foreach (ServerItem place in ParsePlaceItems(lastServerList))
                labels.Add(ServerRowText(place));

            float[] candidates = { 13f, 12.5f, 12f, 11.5f, 11f, 10.5f, 10f };
            float chosen = 10f;
            Font best = null;
            foreach (float size in candidates)
            {
                Font candidate = F(size, FontStyle.Regular);
                bool fits = true;
                foreach (string label in labels)
                {
                    if (TextRenderer.MeasureText(label, candidate).Width > available)
                    {
                        fits = false;
                        break;
                    }
                }
                if (fits)
                {
                    chosen = size;
                    best = candidate;
                    break;
                }
                candidate.Dispose();
            }
            if (best == null)
                best = F(chosen, FontStyle.Regular);

            bool log = serverFontWidth != available || serverFontSize != chosen || serverFont == null;
            serverFont = best;
            serverFontWidth = available;
            serverFontSize = chosen;
            foreach (ServerRow row in serverRadios)
            {
                row.Font = serverFont;
                row.Invalidate();
            }
            // Старый Font не удаляем: строки и очередь перерисовки могут ещё
            // держать на него ссылку (на этом падало 888 раз). Шрифтов за
            // сессию единицы, утечка ничтожна — надёжность важнее.

            if (log)
            {
                List<string> lines = new List<string>();
                lines.Add("[serverFont] size=" + chosen.ToString()
                    + " available=" + available + "px row=" + rowW + "px");
                foreach (string label in labels)
                    lines.Add("[serverFont]   " + label + " = "
                        + TextRenderer.MeasureText(label, serverFont).Width + "px");
                foreach (string line in lines)
                    Console.WriteLine(line);
                try
                {
                    Directory.CreateDirectory(logsDir);
                    File.AppendAllText(Path.Combine(logsDir, "serverfont.log"),
                        string.Join("\r\n", lines.ToArray()) + "\r\n",
                        new UTF8Encoding(false));
                }
                catch { }
            }
        }

        private void NoHorizontalScroll()
        {
            pnlServers.HorizontalScroll.Visible = false;
            pnlServers.HorizontalScroll.Maximum = 0;
            pnlServers.AutoScrollMinSize = new Size(0, pnlServers.AutoScrollMinSize.Height);
        }

        private void LayoutAppsCard()
        {
            int w = grpApps.ClientSize.Width;
            int h = grpApps.ClientSize.Height;
            bool narrow = w < S(560);
            int gap = S(6);
            int btnH = S(30);
            int listTop;

            if (narrow)
            {
                lblAppsTitle.Text = "Приложения";
                btnAdd.Text = "Добавить…";
                btnRemove.Text = "Удалить";
                btnApply.Text = "Применить";
                btnLaunch.Text = "Запустить";
                lblAppsTitle.SetBounds(S(20), S(10), Math.Max(S(60), w - S(40)), S(24));
                int half = Math.Max(S(80), (w - S(40) - gap) / 2);
                int x = S(20);
                int y = S(42);
                btnAdd.SetBounds(x, y, half, btnH);
                btnRemove.SetBounds(x + half + gap, y, half, btnH);
                btnApply.SetBounds(x, y + btnH + gap, half, btnH);
                btnLaunch.SetBounds(x + half + gap, y + btnH + gap, half, btnH);
                listTop = y + (btnH + gap) * 2 + S(2);
            }
            else
            {
                lblAppsTitle.Text = "Приложения через прокси";
                btnAdd.Text = "Добавить программу…";
                btnRemove.Text = "Удалить";
                btnApply.Text = "Применить";
                btnLaunch.Text = "Запустить";
                int right = w - S(20);
                int launchW = S(90);
                int applyW = S(98);
                int removeW = S(76);
                int addW = S(158);
                btnLaunch.SetBounds(right - launchW, S(14), launchW, btnH);
                right -= launchW + gap;
                btnApply.SetBounds(right - applyW, S(14), applyW, btnH);
                right -= applyW + gap;
                btnRemove.SetBounds(right - removeW, S(14), removeW, btnH);
                right -= removeW + gap;
                btnAdd.SetBounds(right - addW, S(14), addW, btnH);
                lblAppsTitle.SetBounds(S(20), S(14),
                    Math.Max(S(60), btnAdd.Left - S(32)), S(26));
                listTop = S(56);
            }

            int hintH = S(44);
            int itemH = S(36);
            int avail = Math.Max(itemH, h - listTop - hintH - S(12));
            int rows = Math.Max(1, avail / itemH);
            lstApps.SetBounds(S(20), listTop, Math.Max(S(80), w - S(40)), rows * itemH);
            lstApps.ItemHeight = itemH;
            lblHint.SetBounds(S(20), h - hintH - S(8),
                Math.Max(S(80), w - S(40)), hintH);
        }

        private void LayoutLogCard(bool showLog)
        {
            int w = grpLog.ClientSize.Width;
            int h = grpLog.ClientSize.Height;
            lblLogTitle.SetBounds(S(20), S(13), S(160), S(26));
            int btnH = S(24);
            int y = S(14);
            int right = w - S(16);
            // Словами, а не треугольником: в шрифте комплекта значка «▾/▸» нет.
            btnLogToggle.Text = showLog ? "Скрыть" : "Показать";
            tips.SetToolTip(btnLogToggle, showLog ? "Свернуть журнал." : "Развернуть журнал.");
            btnLogToggle.SetBounds(right - S(66), y, S(66), btnH);
            right -= S(66) + S(6);
            btnLogOpen.SetBounds(right - S(58), y, S(58), btnH);
            right -= S(58) + S(6);
            btnLogCopy.SetBounds(right - S(58), y, S(58), btnH);

            txtLog.Visible = showLog;
            txtLog.SetBounds(S(14), S(48), Math.Max(S(40), w - S(28)),
                Math.Max(S(20), h - S(56)));
        }

        private void LayoutBar()
        {
            int w = pnlBar.ClientSize.Width;
            int btnH = S(40);
            int y = S(12);
            // Ширину индикатора считаем по самой длинной подписи, иначе при смене
            // состояния текст обрезается.
            int textW = 0;
            string[] variants = { "Перехват: прокси", "Перехват: ProxyBridge", "Перехват: выкл" };
            foreach (string variant in variants)
                textW = Math.Max(textW, TextRenderer.MeasureText(variant, pillProxyMode.Font).Width);
            int pillW = S(34) + textW + S(12);
            int gap = S(8);
            int right = w - S(12);
            // Кнопки сжимаются, когда с полными ширинами индикатор не помещается.
            int fullX = S(12) + S(150) + gap + S(168) + gap + S(76);
            bool compact = right - fullX - gap < pillW;
            int recW = compact ? S(116) : S(150);
            int autoW = compact ? S(146) : S(168);
            int moreW = compact ? S(50) : S(76);
            int x = S(12);
            btnReconnect.SetBounds(x, y, recW, btnH);
            x += recW + gap;
            btnAutoSwitch.SetBounds(x, y, autoW, btnH);
            x += autoW + gap;
            btnMore.SetBounds(x, y, moreW, btnH);
            x += moreW;
            int maxPill = Math.Max(S(120), right - x - gap);
            int finalPillW = Math.Min(maxPill, Math.Max(S(120), pillW));
            pillProxyMode.SetBounds(right - finalPillW, y, finalPillW, btnH);
        }

        // Рисует точку состояния и разделители левой панели.
        private void PaintSidebar(object sender, PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            using (SolidBrush fill = new SolidBrush(Theme.Sidebar))
                g.FillRectangle(fill, pnlSide.ClientRectangle);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (SolidBrush dot = new SolidBrush(statusDotColor))
                g.FillEllipse(dot, S(20), S(136), S(9), S(9));
            using (Pen line = new Pen(Color.FromArgb(36, 255, 255, 255)))
            {
                int y = btnDiag.Top - S(12);
                g.DrawLine(line, S(20), y, pnlSide.ClientSize.Width - S(20), y);
            }
            // Заячьи следы в углу: тут явно кто-то пробегал.
            using (SolidBrush paw = new SolidBrush(Color.FromArgb(26, 255, 255, 255)))
            {
                g.FillEllipse(paw, S(214), pnlSide.ClientSize.Height - S(112), S(7), S(5));
                g.FillEllipse(paw, S(226), pnlSide.ClientSize.Height - S(100), S(7), S(5));
                g.FillEllipse(paw, S(206), pnlSide.ClientSize.Height - S(92), S(7), S(5));
            }
        }

        // ------------------------------------------------------------ заяц

        private static readonly string[] QuipsOk =
        {
            "Уши на макушке — связь в порядке.",
            "Морковка хрустит, пакеты летят.",
            "Зайчик доволен: трафик идёт.",
            "Ни одного волка в трассировке.",
            "Прыг-скок — и страница открылась."
        };

        private static readonly string[] QuipsWork =
        {
            "Зайчик принюхивается к серверу…",
            "Ушами слышу: мост просыпается…",
            "Лапки стучат по клавишам…",
            "Заяц проверяет нору на прочность…"
        };

        private static readonly string[] QuipsBad =
        {
            "Зайчик прижал уши — мост молчит.",
            "Волк на линии: связи нет.",
            "Морковка завяла, ждём мост.",
            "Заяц спрятался в норке и ждёт ответа."
        };

        private static readonly string[] QuipsPet =
        {
            "Заяц мурлычет. Да, зайцы умеют.",
            "Уши встали торчком от удовольствия.",
            "Ещё разочек — и заяц станет талисманом.",
            "Заяц делает вид, что не рад. Врёт.",
            "Поглаживание принято. Морковка в буфер обмена.",
            "Заяц шевелит носом: «ещё!»",
            "Хвостик дёрнулся. Это высшая заячья похвала.",
            "Заяц записал тебя в друзья. Не отписывайся.",
            "Усы распушились — признак хорошего настроения.",
            "Заяц довольно топнул лапой.",
            "Ты потратил 1 поглаживание. Осталось бесконечно.",
            "Заяц смотрит с укором: мог бы и морковку принести."
        };

        private void SetQuip(string text, int restoreMs)
        {
            lblQuip.Text = text;
            if (restoreMs <= 0)
                return;
            System.Windows.Forms.Timer restore = new System.Windows.Forms.Timer();
            restore.Interval = restoreMs;
            restore.Tick += delegate
            {
                restore.Stop();
                restore.Dispose();
                UpdateQuipForStatus();
            };
            restore.Start();
        }

        private void PetTheBunny()
        {
            petCount++;
            if (petCount % 5 == 0)
            {
                mascot.Hop();
                SetQuip("Прыг-скок! Заяц сделал сальто. Морковка за это не отвечает.", 4000);
                Log("Зайца погладили " + petCount + " раз — он прыгает от радости.");
            }
            else
            {
                SetQuip(QuipsPet[rnd.Next(QuipsPet.Length)], 3500);
                if (petCount == 1)
                    Log("Зайца погладили. Он довольно шевелит ушами.");
            }
        }

        private void FeedTheBunny()
        {
            mascot.Hop();
            SetQuip("Хрум-хрум. Морковка съедена, уши благодарят.", 4000);
            Log("Зайцу выдали морковку. Хрум.");
        }

        private void UpdateQuipForStatus()
        {
            string[] pool;
            if (statusColor == Theme.Bad)
                pool = QuipsBad;
            else if (statusColor == Theme.Ok)
                pool = QuipsOk;
            else
                pool = QuipsWork;
            lblQuip.Text = pool[rnd.Next(pool.Length)];
        }

        private void UpdateLaunchState()
        {
            bool isEnv = false;
            int index = lstApps.SelectedIndex;
            if (index >= 0 && index < listKeys.Count)
                isEnv = listKeys[index].StartsWith("env:", StringComparison.Ordinal);
            if (btnLaunch.Enabled != isEnv)
            {
                btnLaunch.Enabled = isEnv;
                tips.SetToolTip(btnLaunch, isEnv
                    ? "Запустить выбранный скрипт через переменные окружения прокси."
                    : "Доступно только для записей [env]: .py/.cmd/.bat.");
            }
        }

        // Заячий стиль списка: чип [env] и зелёная точка, если программа запущена.
        private void DrawAppItem(object sender, DrawItemEventArgs e)
        {
            if (e.Index < 0 || e.Index >= lstApps.Items.Count)
                return;
            Graphics g = e.Graphics;
            bool selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
            Rectangle row = new Rectangle(S(4), e.Bounds.Y + S(2),
                Math.Max(1, e.Bounds.Width - S(8)), e.Bounds.Height - S(4));
            using (SolidBrush bg = new SolidBrush(selected ? Theme.RowSel : Theme.Card))
                g.FillRectangle(bg, e.Bounds);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            if (selected)
            {
                using (GraphicsPath path = Theme.Round(row, S(8)))
                using (SolidBrush fill = new SolidBrush(Theme.RowSel))
                    g.FillPath(fill, path);
            }

            string key = e.Index < listKeys.Count ? listKeys[e.Index] : "";
            bool isEnv = key.StartsWith("env:", StringComparison.Ordinal);
            string name = Convert.ToString(lstApps.Items[e.Index]);
            bool running = !isEnv && runningNames.Contains(name);

            int x = S(14);
            if (running)
            {
                using (SolidBrush dot = new SolidBrush(Theme.Accent2))
                    g.FillEllipse(dot, x, e.Bounds.Y + (e.Bounds.Height - S(6)) / 2, S(6), S(6));
            }

            Font font = F(13, FontStyle.Regular);
            Rectangle textRect = new Rectangle(x + S(12), e.Bounds.Y, row.Width - S(40), e.Bounds.Height);
            TextRenderer.DrawText(g, name, font, textRect, Theme.Text,
                TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

            if (isEnv)
            {
                int chipW = S(38);
                int chipH = S(18);
                Rectangle chip = new Rectangle(row.Right - chipW - S(10),
                    e.Bounds.Y + (e.Bounds.Height - chipH) / 2, chipW, chipH);
                using (GraphicsPath path = Theme.Round(chip, S(6)))
                using (SolidBrush fill = new SolidBrush(Theme.ChipBg))
                    g.FillPath(fill, path);
                TextRenderer.DrawText(g, "[env]", font, chip, Theme.Accent2,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }
        }

        // Смена монитора с другим DPI: пересчитать масштаб и не дать окну уехать за экран.
        protected override void OnDpiChanged(DpiChangedEventArgs e)
        {
            try
            {
                base.OnDpiChanged(e);
                if (testScale)
                    return;
                float next = e.DeviceDpiNew / 96f;
                if (next >= 0.5f && Math.Abs(next - scale) > 0.001f)
                {
                    scale = next;
                    ApplyScale();
                    Rectangle r = e.SuggestedRectangle;
                    Bounds = new Rectangle(r.X, r.Y, r.Width, r.Height);
                    ClampToScreen();
                }
            }
            catch { }
        }

        // Стартовый DPI берём у самого окна после первого показа: к этому моменту
        // окно уже размещено на своём мониторе.
        [DllImport("user32.dll")]
        private static extern uint GetDpiForWindow(IntPtr hwnd);

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            if (testScale)
                return;
            try
            {
                float actual = GetDpiForWindow(Handle) / 96f;
                if (actual >= 0.5f && Math.Abs(actual - scale) > 0.001f)
                {
                    scale = actual;
                    ApplyScale();
                }
            }
            catch { }
        }

        private void ClampToScreen()
        {
            Rectangle area = Screen.FromControl(this).WorkingArea;
            int x = Math.Max(area.Left, Math.Min(Left, area.Right - Width));
            int y = Math.Max(area.Top, Math.Min(Top, area.Bottom - Height));
            if (x != Left || y != Top)
                Location = new Point(x, y);
        }

        private void StyleMenu(ContextMenuStrip menu)
        {
            menu.Renderer = new ToolStripProfessionalRenderer(new BunnyMenuColors());
            menu.Font = F(13, FontStyle.Regular);
            menu.BackColor = Theme.Card;
            menu.ForeColor = Theme.Ink;
        }

        private void BuildTray()
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            StyleMenu(menu);
            menu.Items.Add("Открыть", null, delegate { ShowFromTray(); });
            menu.Items.Add("Перезапустить мост", null,
                delegate { OnReconnect(null, EventArgs.Empty); });
            menu.Items.Add("Переключить сервер", null,
                delegate { SwitchTo(NextServer(currentProvider + ":" + currentServer)); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Выход", null, delegate { ExitApp(); });

            tray = new NotifyIcon();
            tray.Icon = iconBlue;
            tray.Text = AppName;
            tray.ContextMenuStrip = menu;
            tray.Visible = true;
            tray.DoubleClick += delegate { ShowFromTray(); };
        }

        private static Icon MakeIcon(Color color)
        {
            Bitmap bmp = new Bitmap(32, 32);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (SolidBrush brush = new SolidBrush(color))
                    g.FillEllipse(brush, 1, 1, 30, 30);
                // Белый заяц: уши, голова, глаза и нос.
                using (SolidBrush fur = new SolidBrush(Color.White))
                {
                    g.FillEllipse(fur, 9, 4, 7, 15);
                    g.FillEllipse(fur, 17, 4, 7, 15);
                    g.FillEllipse(fur, 7, 11, 19, 17);
                }
                using (SolidBrush inner = new SolidBrush(Color.FromArgb(250, 195, 205)))
                {
                    g.FillEllipse(inner, 11, 7, 3, 9);
                    g.FillEllipse(inner, 19, 7, 3, 9);
                }
                using (SolidBrush dark = new SolidBrush(Color.FromArgb(20, 33, 58)))
                {
                    g.FillEllipse(dark, 11, 18, 3, 3);
                    g.FillEllipse(dark, 18, 18, 3, 3);
                }
                using (SolidBrush nose = new SolidBrush(Color.FromArgb(240, 150, 170)))
                    g.FillEllipse(nose, 15, 23, 3, 2);
            }
            return Icon.FromHandle(bmp.GetHicon());
        }

        // ------------------------------------------------------------ settings

        private void LoadSettings()
        {
            try
            {
                if (File.Exists(settingsPath))
                {
                    JavaScriptSerializer serializer = new JavaScriptSerializer();
                    Dictionary<string, object> data =
                        serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(settingsPath, Encoding.UTF8));
                    if (data != null)
                        settings = data;
                }
            }
            catch (Exception e)
            {
                Log("Ошибка чтения настроек: " + e.Message);
            }

            object value;
            bool droppedBridgeApps = false;
            if (settings.TryGetValue("apps", out value))
            {
                System.Collections.IEnumerable items = value as System.Collections.IEnumerable;
                if (items != null && !(value is string))
                {
                    apps.Clear();
                    foreach (object item in items)
                    {
                        string name = item as string;
                        if (IsBridgeProcess(name))
                        {
                            droppedBridgeApps = true;
                            Log("Убран процесс моста из списка приложений: " + name);
                            continue;
                        }
                        if (!string.IsNullOrEmpty(name) && !apps.Contains(name))
                            apps.Add(name);
                    }
                }
            }
            if (apps.Count == 0)
            {
                // Сборка рассчитана на Telegram; браузеры человек добавляет сам,
                // иначе он потом удивляется, почему браузер «в Нидерландах».
                apps.Add("Telegram.exe");
            }

            envApps.Clear();
            if (settings.TryGetValue("env_apps", out value))
            {
                System.Collections.IEnumerable envItems = value as System.Collections.IEnumerable;
                if (envItems != null && !(value is string))
                {
                    foreach (object item in envItems)
                    {
                        EnvApp app = EnvApp.FromSettings(item as Dictionary<string, object>);
                        if (app != null)
                            envApps.Add(app);
                    }
                }
            }

            if (settings.TryGetValue("autostart", out value))
            {
                updating = true;
                try { chkStartup.Checked = Convert.ToBoolean(value); }
                finally { updating = false; }
                autostartWanted = chkStartup.Checked;
            }

            updating = true;
            try
            {
                bool allowBrowserCache = true;
                if (settings.TryGetValue("allow_browser_cache", out value))
                {
                    try { allowBrowserCache = Convert.ToBoolean(value); }
                    catch { allowBrowserCache = true; }
                }
                chkBrowserCache.Checked = allowBrowserCache;
            }
            finally { updating = false; }

            if (settings.TryGetValue("close_action", out value) && value != null)
                closeAction = Convert.ToString(value);
            if (settings.TryGetValue("log_open", out value) && value != null)
            {
                try { logOpen = Convert.ToBoolean(value); }
                catch { logOpen = false; }
            }
            if (settings.TryGetValue("first_run_done", out value) && value != null)
            {
                try { firstRunDone = Convert.ToBoolean(value); }
                catch { firstRunDone = false; }
            }

            if (droppedBridgeApps)
                SaveSettings();
            LayoutContent();
        }

        private void SaveSettings()
        {
            bool held = false;
            bool lockBroken = false;
            try
            {
                held = SettingsMutex.WaitOne(5000);
            }
            catch
            {
                lockBroken = true;
            }
            if (!held && !lockBroken)
            {
                Log("Настройки не сохранены: settings.json занят другим процессом");
                return;
            }
            try
            {
                SaveSettingsUnlocked();
            }
            finally
            {
                if (held)
                {
                    try { SettingsMutex.ReleaseMutex(); } catch { }
                }
            }
        }

        private void SaveSettingsUnlocked()
        {
            // GUI владеет только apps / env_apps / autostart / allow_browser_cache.
            // Остальное (provider, current_server, autoswitch, failover, providers)
            // может менять мост, поэтому перед записью перечитываем файл и поверх
            // свежих данных кладём только свои поля. Иначе старый снимок затирал
            // выбор моста.
            try
            {
                Directory.CreateDirectory(configDir);
                JavaScriptSerializer serializer = new JavaScriptSerializer();

                Dictionary<string, object> fresh = null;
                if (File.Exists(settingsPath))
                {
                    try
                    {
                        fresh = serializer.Deserialize<Dictionary<string, object>>(
                            File.ReadAllText(settingsPath, Encoding.UTF8));
                    }
                    catch (Exception readError)
                    {
                        // Битый/занятый файл: не затираем его, иначе потеряем настройки.
                        Log("Настройки не сохранены: не удалось перечитать " + settingsPath
                            + " (" + readError.Message + ")");
                        return;
                    }
                }

                Dictionary<string, object> target = fresh ?? new Dictionary<string, object>(settings);
                target["apps"] = apps.ToArray();
                List<object> envRaw = new List<object>();
                foreach (EnvApp app in envApps)
                    envRaw.Add(app.ToSettings());
                target["env_apps"] = envRaw.ToArray();
                target["autostart"] = chkStartup.Checked;
                target["allow_browser_cache"] = chkBrowserCache.Checked;
                target["close_action"] = closeAction;
                target["first_run_done"] = firstRunDone;
                target["log_open"] = logOpen;

                string tmp = settingsPath + ".tmp";
                try
                {
                    File.WriteAllText(tmp, serializer.Serialize(target), new UTF8Encoding(false));
                    if (File.Exists(settingsPath))
                    {
                        try
                        {
                            File.Replace(tmp, settingsPath, null);
                        }
                        catch (Exception)
                        {
                            // Не все ФС поддерживают Replace — замена через Move.
                            File.Delete(settingsPath);
                            File.Move(tmp, settingsPath);
                        }
                    }
                    else
                    {
                        File.Move(tmp, settingsPath);
                    }
                }
                catch (Exception writeError)
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); }
                    catch (Exception) { }
                    throw new IOException(writeError.Message, writeError);
                }

                settings = target;
            }
            catch (Exception e)
            {
                Log("Ошибка сохранения настроек: " + e.Message);
            }
        }

        private void FillApps()
        {
            lstApps.BeginUpdate();
            lstApps.Items.Clear();
            listKeys.Clear();
            foreach (string app in apps)
            {
                lstApps.Items.Add(app);
                listKeys.Add(app);
            }
            foreach (EnvApp app in envApps)
            {
                lstApps.Items.Add(app.Name);
                listKeys.Add("env:" + app.Name);
            }
            lstApps.EndUpdate();
            UpdateLaunchState();
        }

        // ------------------------------------------------------------ startup

        private void InitializeAll()
        {
            try
            {
                Directory.CreateDirectory(configDir);
                Directory.CreateDirectory(logsDir);

                // Если прошлый запуск упал, оставив включённым системный прокси,
                // возвращаем прежние настройки из резерва.
                if (File.Exists(ProxyBackupPath))
                {
                    string restored = TryRestoreProxyBackup(ProxyBackupPath);
                    if (restored == "ok")
                        Log("Восстановлен системный прокси после прошлого сбоя");
                    else if (restored != null)
                        Log("Не удалось восстановить прокси после сбоя: " + restored);
                }
                Log("Запуск " + AppName + " (" + WindowsIdentity.GetCurrent().Name
                    + ", elevated=" + Program.IsElevated()
                    + ", IL=" + Program.IntegrityLevel()
                    + ", write=" + Program.CanWriteProfileDir() + ")");
                Log("UI: client=" + ClientSize.Width + "x" + ClientSize.Height
                    + " scale=" + scale.ToString("0.00")
                    + " grpServers=" + grpServers.Width + "x" + grpServers.Height
                    + " grpLog=" + grpLog.Width + "x" + grpLog.Height);

                SetStatus("Подготовка…", Theme.Muted);

                if (Environment.GetEnvironmentVariable("BUNNY_SKIP_AUTOSTART") != "1")
                    VerifyStartupState();

                proxyDir = InstalledProxyDir();
                if (proxyDir == null && !noProxyBridge)
                {
                    SetStatus("Установка ProxyBridge…", Theme.Muted);
                    proxyDir = InstallProxyBridge();
                }
                if (proxyDir == null && !noProxyBridge)
                {
                    SetStatus("ProxyBridge не найден", Theme.Bad);
                    Log("ProxyBridge не установлен и установить не удалось.");
                }
                else if (proxyDir != null && !noProxyBridge)
                {
                    StartService();
                    Log("ProxyBridge: " + proxyDir
                        + (ServiceRunning() ? " (служба RUNNING)" : " (служба НЕ запущена)"));
                }

                bool bridgeOk;
                bool needBridge = !BridgePing();
                if (!needBridge && !BridgeProtocolCurrent())
                {
                    // Осиротевший мост от прошлой версии: перезапускаем, иначе
                    // новый GUI не получит traffic_ok и не сможет управлять им.
                    Log("Мост старой версии — перезапускаю под 4.3");
                    try { HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-stop", 3000); }
                    catch { }
                    Thread.Sleep(700);
                    needBridge = true;
                }
                if (needBridge)
                {
                    SetStatus("Запуск моста…", Theme.Muted);
                    StartBridge();
                    bridgeOk = WaitBridge(60);
                    if (bridgeOk)
                    {
                        Log("Проверка: мост отвечает на 127.0.0.1:" + port);
                    }
                    else
                    {
                        // Не выходим из запуска: таймер и сторож поднимут мост
                        // следующим кругом, а затем поднимется и ProxyBridge.
                        SetStatus("Мост не запустился", Theme.Bad);
                        Log("Мост не ответил на 127.0.0.1:" + port + " за 60 с — перезапущу автоматически");
                    }
                }
                else
                {
                    bridgeOk = true;
                    Log("Проверка: мост уже отвечает на 127.0.0.1:" + port);
                }

                // Запускалки env-приложений пересобираются на каждом старте: так они
                // переживают перенос папки и смену порта моста.
                foreach (EnvApp envApp in envApps)
                    WriteEnvLauncher(envApp);
                if (envApps.Count > 0)
                    Log("Запускалки env обновлены: " + envApps.Count + " шт. (" + LaunchersDir() + ")");

                if (proxyDir != null && !noProxyBridge && bridgeOk)
                {
                    RestartProxyBridge();
                    if (WaitProxyBridge(15) && ProxyBridgeRunning())
                        Log("Проверка: ProxyBridge запущен (pid " + proxyPid + ")");
                    else
                        Log("ProxyBridge не запустился после старта — повторит сторож");
                    if (!ProfileExists())
                    {
                        Log("Профиль ProxyBridge не записан. Проверьте права и антивирус.");
                        EnableSystemProxy();
                        Ui(delegate
                        {
                            if (tray != null)
                                tray.ShowBalloonTip(4000, AppName,
                                    "ProxyBridge недоступен — включён системный прокси. Подробности в logs\\gui.log",
                                    ToolTipIcon.Info);
                        });
                    }
                }
                else if (proxyDir != null && !noProxyBridge && !bridgeOk)
                {
                    Log("ProxyBridge пока не запускаю: мост не отвечает");
                }

                Ui(delegate
                {
                    timer = new System.Windows.Forms.Timer();
                    timer.Interval = 2500;
                    timer.Tick += delegate { UpdateStatus(); };
                    timer.Start();
                });

                UpdateStatus();
                Log("Готово");

                // --- только для автотестов (_audit/test_phase3.py) ---
                // Принудительно включаем системный прокси, чтобы проверить резерв.
                if (Environment.GetEnvironmentVariable("BUNNY_FORCE_SYSTEM_PROXY") == "1")
                    EnableSystemProxy();
                string testExitMs = Environment.GetEnvironmentVariable("BUNNY_TEST_EXIT_MS");
                int testExitDelay;
                if (!string.IsNullOrEmpty(testExitMs) && int.TryParse(testExitMs, out testExitDelay) && testExitDelay > 0)
                {
                    Ui(delegate
                    {
                        testExitTimer = new System.Windows.Forms.Timer();
                        testExitTimer.Interval = testExitDelay;
                        testExitTimer.Tick += delegate { testExitTimer.Stop(); ExitApp(); };
                        testExitTimer.Start();
                    });
                }
            }
            catch (Exception e)
            {
                SetStatus("Ошибка запуска", Theme.Bad);
                Log("Ошибка инициализации: " + e);
            }
        }

        // ------------------------------------------------------------ ProxyBridge

        private static string InstalledProxyDir()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\ProxyBridgeSvc"))
                {
                    if (key != null)
                    {
                        string image = key.GetValue("ImagePath") as string;
                        if (!string.IsNullOrEmpty(image))
                        {
                            image = image.Trim().Trim('"');
                            string dir = Path.GetDirectoryName(image);
                            if (dir != null && File.Exists(Path.Combine(dir, "ProxyBridge.exe")))
                                return dir;
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        private string InstallProxyBridge()
        {
            try
            {
                string setupDir = Path.Combine(baseDir, "ProxyBridge");
                string setup = null;
                if (Directory.Exists(setupDir))
                {
                    string[] found = Directory.GetFiles(setupDir, "ProxyBridge-Setup-*.exe");
                    if (found.Length > 0)
                        setup = found[0];
                    if (setup == null)
                    {
                        string plain = Path.Combine(setupDir, "ProxyBridge-Setup.exe");
                        if (File.Exists(plain))
                            setup = plain;
                    }
                }
                if (setup == null)
                {
                    Log("Установщик ProxyBridge не найден в " + setupDir);
                    return null;
                }

                string target = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "BunnySwitch", "ProxyBridge");
                Log("Тихая установка ProxyBridge в " + target);

                ProcessStartInfo info = new ProcessStartInfo(setup, "/S /D=\"" + target + "\"");
                info.UseShellExecute = true;
                info.Verb = "runas";
                info.WindowStyle = ProcessWindowStyle.Hidden;
                Process process = Process.Start(info);
                if (process != null)
                    process.WaitForExit(180000);

                for (int i = 0; i < 60; i++)
                {
                    if (File.Exists(Path.Combine(target, "ProxyBridge.exe")))
                    {
                        // Установщик может регистрировать службу чуть позже файлов —
                        // дождёмся её, иначе StartService нечего будет запускать.
                        for (int j = 0; j < 30; j++)
                        {
                            using (RegistryKey svc = Registry.LocalMachine.OpenSubKey(
                                @"SYSTEM\CurrentControlSet\Services\ProxyBridgeSvc"))
                            {
                                if (svc != null)
                                    break;
                            }
                            Thread.Sleep(1000);
                        }
                        Thread.Sleep(1000);
                        // Метка: эту установку сделали мы, и порт, на котором работал
                        // наш профиль. Удалятор не трогает чужой ProxyBridge: метки нет,
                        // она битая или порт активного профиля не совпал.
                        Program.WriteTextSafe(Path.Combine(configDir, "proxybridge_owned.txt"), port.ToString() + "\r\n");
                        return target;
                    }
                    Thread.Sleep(1000);
                }
            }
            catch (Exception e)
            {
                Log("Установка ProxyBridge не удалась: " + e.Message);
            }
            return null;
        }

        internal static string RunHidden(string file, string arguments, int timeoutMs)
        {
            try
            {
                ProcessStartInfo info = new ProcessStartInfo(file, arguments);
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;
                using (Process process = Process.Start(info))
                {
                    StringBuilder output = new StringBuilder();
                    output.Append(process.StandardOutput.ReadToEnd());
                    output.Append(process.StandardError.ReadToEnd());
                    process.WaitForExit(timeoutMs);
                    return output.ToString();
                }
            }
            catch (Exception e)
            {
                return e.Message;
            }
        }

        private bool ServiceRunning()
        {
            return RunHidden(SystemExe("sc.exe"), "query ProxyBridgeSvc", 15000).IndexOf("RUNNING", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private void StartService()
        {
            if (ServiceRunning())
                return;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (Program.IsElevated())
                    RunHidden(SystemExe("sc.exe"), "start ProxyBridgeSvc", 30000);
                else if (!Program.RunElevated(SystemExe("sc.exe"), "start ProxyBridgeSvc", 30000))
                {
                    Log("Запуск ProxyBridgeSvc отклонён (нужны права администратора)");
                    break;
                }
                for (int i = 0; i < 10; i++)
                {
                    if (ServiceRunning())
                        return;
                    Thread.Sleep(1000);
                }
            }
            if (!ServiceRunning())
                Log("ProxyBridgeSvc не запустилась");
        }

        private bool ProxyBridgeRunning()
        {
            return Process.GetProcessesByName("ProxyBridge").Length > 0;
        }

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        private void StartProxyBridge()
        {
            if (proxyDir == null)
                return;
            if (OwnProxyBridgeAlive())
                return;
            if (ProxyBridgeRunning())
            {
                // Уже есть живой ProxyBridge (наш прежний, службы или чужой) —
                // второй экземпляр не нужен.
                if (proxyPid != 0)
                    ThreadPool.QueueUserWorkItem(delegate { HideProxyBridgeWindow(); });
                return;
            }
            try
            {
                string exe = Path.Combine(proxyDir, "ProxyBridge.exe");
                ProcessStartInfo info = new ProcessStartInfo(exe);
                info.WorkingDirectory = proxyDir;
                info.UseShellExecute = true;
                // Права администратора ProxyBridge.exe не нужны: движок живёт в
                // службе, а окно лишь связывается с ней. Лишний UAC здесь только
                // мешал старту (человек мог не заметить запрос и отменить его).
                Process started = Process.Start(info);
                proxyProcess = started;
                proxyPid = started != null ? started.Id : 0;
                Log("ProxyBridge запущен" + (proxyPid != 0 ? " (pid " + proxyPid + ")" : ""));
                ThreadPool.QueueUserWorkItem(delegate { HideProxyBridgeWindow(); });
            }
            catch (Exception e)
            {
                Log("Не удалось запустить ProxyBridge: " + e.Message);
            }
        }

        private bool WaitProxyBridge(int seconds)
        {
            for (int i = 0; i < seconds * 2; i++)
            {
                if (ProxyBridgeRunning())
                {
                    if (proxyPid == 0)
                    {
                        try
                        {
                            Process[] procs = Process.GetProcessesByName("ProxyBridge");
                            if (procs.Length > 0)
                                proxyPid = procs[0].Id;
                        }
                        catch { }
                    }
                    return true;
                }
                Thread.Sleep(500);
            }
            return false;
        }

        private bool MarkerOwned()
        {
            // Метка наша, только если в ней записан настоящий порт (число 1..65535).
            // Пустой или испорченный файл — не признак нашей установки.
            try
            {
                string path = Path.Combine(configDir, "proxybridge_owned.txt");
                if (!File.Exists(path))
                    return false;
                int saved;
                return int.TryParse(File.ReadAllText(path).Trim(), out saved) && saved > 0 && saved < 65536;
            }
            catch
            {
                return false;
            }
        }

        private bool OwnProxyBridgeAlive()
        {
            // Маркер на диске — признак нашей установки; pid в памяти теряется
            // после перезапуска окна. Если маркер есть и жив процесс — это наш.
            if (MarkerOwned())
            {
                var procs = Process.GetProcessesByName("ProxyBridge");
                if (procs.Length > 0)
                {
                    proxyPid = procs[0].Id;
                    return true;
                }
                return false;
            }
            if (proxyPid == 0)
                return false;
            try
            {
                Process process = Process.GetProcessById(proxyPid);
                if (process.HasExited)
                    return false;
                return string.Equals(process.ProcessName, "ProxyBridge", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        /// Останавливает только НАШ ProxyBridge (тот, что запустили мы). Чужие
        /// экземпляры и служба ProxyBridgeSvc остаются жить.
        private void StopOwnProxyBridge()
        {
            if (!OwnProxyBridgeAlive())
            {
                proxyPid = 0;
                proxyProcess = null;
                return;
            }
            int pid = proxyPid;
            try
            {
                Process process = Process.GetProcessById(pid);
                process.Kill();
                process.WaitForExit(3000);
                Log("Наш ProxyBridge остановлен (pid " + pid + ")");
            }
            catch (Exception e)
            {
                Log("Не удалось остановить наш ProxyBridge (pid " + pid + "): " + e.Message);
            }
            proxyPid = 0;
            proxyProcess = null;
        }

        private void HideProxyBridgeWindow()
        {
            for (int i = 0; i < 20; i++)
            {
                Thread.Sleep(500);
                // Сворачиваем окно только нашего процесса, чужие не трогаем.
                if (proxyPid != 0)
                {
                    try
                    {
                        Process own = Process.GetProcessById(proxyPid);
                        own.Refresh();
                        if (own.MainWindowHandle != IntPtr.Zero)
                        {
                            ShowWindow(own.MainWindowHandle, 0);
                            return;
                        }
                        continue;
                    }
                    catch { return; }
                }
                foreach (Process process in Process.GetProcessesByName("ProxyBridge"))
                {
                    if (process.MainWindowHandle != IntPtr.Zero)
                    {
                        ShowWindow(process.MainWindowHandle, 0);
                        return;
                    }
                }
            }
        }

        private void WriteProfile()
        {
            try
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                string root = Path.Combine(appData, "ProxyBridge");
                string profiles = Path.Combine(root, "profiles");
                Directory.CreateDirectory(profiles);

                List<object> rules = new List<object>();
                foreach (string app in apps)
                {
                    if (IsBridgeProcess(app))
                        continue;
                    // DNS (UDP 53) выпускаем напрямую: HTTP-прокси UDP не умеет,
                    // а без резолва питоновские приложения выглядят "мёртвыми".
                    rules.Add(Rule(app, "UDP", "DIRECT", "53"));
                    rules.Add(Rule(app, "TCP", "PROXY"));
                    rules.Add(Rule(app, "UDP", "BLOCK"));
                }
                if (rules.Count == 0)
                    rules.Add(Rule("*", "BOTH", "DIRECT"));

                Dictionary<string, object> profile = new Dictionary<string, object>();
                profile["Version"] = "1.0";
                profile["Name"] = ProfileName;
                profile["IsTrafficLoggingEnabled"] = true;
                profile["AutoClearConnectionLogs"] = true;
                profile["LogEveryConnection"] = false;
                profile["Language"] = "en";
                profile["CloseToTray"] = true;
                profile["FontZoom"] = 100;
                profile["NextProxyConfigId"] = 2;
                profile["ProxyConfigs"] = new object[]
                {
                    new Dictionary<string, object>
                    {
                        { "Id", 1 },
                        { "Name", AppName },
                        { "Type", "http" },
                        { "Host", "127.0.0.1" },
                        { "Port", port.ToString() },
                        { "Username", "" },
                        { "Password", "" },
                        { "SendDomainToProxy", true }
                    }
                };
                profile["ProxyRules"] = rules.ToArray();
                profile["LogFilters"] = new object[0];

                JavaScriptSerializer serializer = new JavaScriptSerializer();
                string profilePath = Path.Combine(profiles, ProfileName + ".pbprofile");
                if (!Program.WriteTextSafe(profilePath, serializer.Serialize(profile)))
                    throw new IOException("не удалось записать " + profilePath);

                string settingsFile = Path.Combine(root, "settings.json");
                Dictionary<string, object> pbSettings = new Dictionary<string, object>();
                if (File.Exists(settingsFile))
                {
                    try
                    {
                        Dictionary<string, object> existing =
                            serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(settingsFile, Encoding.UTF8));
                        if (existing != null)
                            pbSettings = existing;
                    }
                    catch { }
                }
                pbSettings["ActiveProfileName"] = ProfileName;
                pbSettings["CheckForUpdatesOnStartup"] = false;
                if (!pbSettings.ContainsKey("LastUpdateCheck"))
                    pbSettings["LastUpdateCheck"] = "0001-01-01T00:00:00";
                if (!pbSettings.ContainsKey("StartWithWindows"))
                    pbSettings["StartWithWindows"] = false;
                if (!Program.WriteTextSafe(settingsFile, serializer.Serialize(pbSettings)))
                    throw new IOException("не удалось записать " + settingsFile);
                Log("Профиль обновлён: " + profilePath);
            }
            catch (Exception e)
            {
                Log("Ошибка записи профиля: " + e.Message);
            }
        }

        /// <summary>Процессы, на которых работает сам мост BunnySwitch. Их нельзя
        /// заворачивать в перехват: правила матчатся по имени процесса, поэтому
        /// мост начнёт перехватывать собственный трафик к Bunny (петля, CPU 100%).</summary>
        private static bool IsBridgeProcess(string name)
        {
            if (string.IsNullOrEmpty(name))
                return false;
            string n = name.Trim().ToLowerInvariant();
            if (!n.EndsWith(".exe"))
                return false;
            string stem = n.Substring(0, n.Length - 4);
            if (stem == "bunny_runner" || stem == "bunny_bridge" || stem == "bunnyswitch")
                return true;
            if (stem == "pyw")
                return true;
            // pythonw.exe остаётся запрещённым: под этим именем живёт второй мост
            // (Hermes, 127.0.0.1:8888). python.exe разрешён — с предупреждением.
            return IsPythonWindowless(stem);
        }

        private static bool IsPythonWindowless(string stem)
        {
            if (!stem.StartsWith("python"))
                return false;
            string rest = stem.Substring(6);
            if (!rest.StartsWith("w"))
                return false;
            rest = rest.Substring(1);
            foreach (char c in rest)
            {
                if (!char.IsDigit(c) && c != '.')
                    return false;
            }
            return true;
        }

        private static bool IsPythonFamily(string name)
        {
            if (string.IsNullOrEmpty(name))
                return false;
            string n = name.Trim().ToLowerInvariant();
            if (!n.EndsWith(".exe"))
                return false;
            string stem = n.Substring(0, n.Length - 4);
            if (stem == "py")
                return true;
            if (!stem.StartsWith("python"))
                return false;
            string rest = stem.Substring(6);
            if (rest.StartsWith("w"))
                rest = rest.Substring(1);
            foreach (char c in rest)
            {
                if (!char.IsDigit(c) && c != '.')
                    return false;
            }
            return true;
        }

        private static Dictionary<string, object> Rule(string app, string protocol, string action)
        {
            return Rule(app, protocol, action, "*");
        }

        private static Dictionary<string, object> Rule(string app, string protocol, string action, string ports)
        {
            return new Dictionary<string, object>
            {
                { "Name", AppName + ": " + app + (ports == "*" ? "" : " / " + protocol + " " + ports) },
                { "ProcessName", app },
                { "TargetHosts", "*" },
                { "TargetPorts", ports },
                { "TargetDomains", "*" },
                { "Protocol", protocol },
                { "Action", action },
                { "IsEnabled", true },
                { "LocalhostViaProxy", false },
                { "ProxyConfigId", 1 }
            };
        }

        private static bool ProfileExists()
        {
            string path = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "ProxyBridge", "profiles", ProfileName + ".pbprofile");
            return File.Exists(path);
        }

        private void RestartProxyBridge()
        {
            if (noProxyBridge)
            {
                Log("Тестовый режим: ProxyBridge не трогаем");
                return;
            }
            WriteProfile();
            if (OwnProxyBridgeAlive())
            {
                StopOwnProxyBridge();
            }
            else if (ProxyBridgeRunning())
            {
                // Работает чужой ProxyBridge (служба или другая установка) —
                // его не убиваем: профиль общий, а служба не наша.
                Log("ProxyBridge запущен не нами — не перезапускаем");
                return;
            }
            Thread.Sleep(900);
            StartProxyBridge();
            if (!WaitProxyBridge(10))
            {
                Log("ProxyBridge не появился после запуска — пробую запустить ещё раз");
                StartProxyBridge();
                WaitProxyBridge(10);
            }
        }

        // ------------------------------------------------------------ bridge

        private void StartBridge()
        {
            try
            {
                // Мост запускается под СОБСТВЕННЫМ именем (bunny_runner.exe), а не
                // pythonw.exe: ProxyBridge матчит правила по ProcessName, поэтому
                // мост больше не попадает под правила и петля невозможна.
                string embedded = Path.Combine(baseDir, "python", "bunny_runner.exe");
                if (!File.Exists(embedded))
                    embedded = Path.Combine(baseDir, "python", "pythonw.exe");
                string file;
                string arguments;
                if (File.Exists(embedded))
                {
                    file = embedded;
                    arguments = "\"" + bridgeScript + "\"";
                }
                else
                {
                    file = "py.exe";
                    arguments = "-3 \"" + bridgeScript + "\"";
                }

                ProcessStartInfo info = new ProcessStartInfo(file, arguments);
                info.WorkingDirectory = Path.GetDirectoryName(bridgeScript);
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.EnvironmentVariables["BUNNY_BRIDGE_PORT"] = port.ToString();
                info.EnvironmentVariables["BUNNY_CONTROL_TOKEN"] = controlToken;
                bridgeProcess = Process.Start(info);
                Log("Мост запущен: " + file);
            }
            catch (Exception e)
            {
                Log("Не удалось запустить мост: " + e.Message);
            }
        }

        private readonly object restartGate = new object();
        private bool restartingBridge;

        /// <summary>Полный перезапуск моста: остановить, дождаться свободного порта, запустить заново.
        /// Пока идёт перезапуск, повторные нажатия игнорируются.</summary>
        private bool RestartBridgeNow(string reason)
        {
            lock (restartGate)
            {
                if (restartingBridge)
                    return false;
                restartingBridge = true;
            }
            try
            {
                Log("Перезапуск моста: " + reason);
                StopBridgeNow();
                StartBridge();
                bool ok = WaitBridge(30);
                bridgeFailCount = 0;
                bridgeHealAttempts = 0;
                bridgeNeedsManual = false;
                lastBridgeHealUtc = DateTime.UtcNow;
                Log(ok ? "Мост перезапущен" : "Мост не поднялся после перезапуска");
                return ok;
            }
            finally
            {
                lock (restartGate)
                    restartingBridge = false;
            }
        }

        /// <summary>Остановить мост: попросить выйти, убить свой процесс, снять зависший
        /// слушатель нашего порта (только python/bunny_runner — чужое не трогаем).</summary>
        private void StopBridgeNow()
        {
            try { HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-stop", 1500); } catch { }
            try
            {
                if (bridgeProcess != null && !bridgeProcess.HasExited)
                {
                    if (!bridgeProcess.WaitForExit(3000))
                    {
                        bridgeProcess.Kill();
                        bridgeProcess.WaitForExit(3000);
                    }
                }
            }
            catch { }
            // Ждём, пока порт освободится. Смотрим именно «кто слушает»:
            // зависший слушатель может не отвечать на подключение вовсе,
            // но порт держит, и новый мост из-за этого не поднимется.
            for (int i = 0; i < 20 && PortPids().Count > 0; i++)
                Thread.Sleep(250);
            if (PortPids().Count > 0)
            {
                Log("Порт " + port + " занят, снимаю зависший слушатель");
                KillPortOwners();
                for (int i = 0; i < 12 && PortPids().Count > 0; i++)
                    Thread.Sleep(250);
            }
        }

        /// <summary>Процессы, слушающие наш порт (по netstat).</summary>
        private List<int> PortPids()
        {
            List<int> pids = new List<int>();
            try
            {
                ProcessStartInfo info = new ProcessStartInfo("netstat.exe", "-ano -p tcp");
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                string text;
                using (Process netstat = Process.Start(info))
                {
                    text = netstat.StandardOutput.ReadToEnd();
                    netstat.WaitForExit(4000);
                }
                string needle = "127.0.0.1:" + port + " ";
                foreach (string raw in text.Split('\n'))
                {
                    string line = raw.Trim();
                    if (!line.Contains(needle) || !line.Contains("LISTENING"))
                        continue;
                    string[] parts = line.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    int pid;
                    if (parts.Length >= 5 && int.TryParse(parts[parts.Length - 1], out pid)
                        && !pids.Contains(pid))
                        pids.Add(pid);
                }
            }
            catch { }
            return pids;
        }

        // shortcut: разбираем вывод netstat вместо Win32 API; если появится
        // System.Management — заменить на поиск процесса по владельцу порта.
        private void KillPortOwners()
        {
            foreach (int pid in PortPids())
            {
                try
                {
                    using (Process stale = Process.GetProcessById(pid))
                    {
                        string path = "";
                        try { path = stale.MainModule.FileName; } catch { }
                        if (path.IndexOf("bunny_runner", StringComparison.OrdinalIgnoreCase) < 0
                            && path.IndexOf("python", StringComparison.OrdinalIgnoreCase) < 0)
                            continue; // чужой процесс на нашем порту не убиваем
                        Log("Снимаю зависший мост pid=" + pid);
                        stale.Kill();
                        stale.WaitForExit(3000);
                    }
                }
                catch { }
            }
        }

        private bool WaitBridge(int seconds)
        {
            for (int i = 0; i < seconds * 2; i++)
            {
                if (BridgePing(700))
                    return true;
                Thread.Sleep(500);
            }
            return false;
        }

        private bool BridgePing(int timeoutMs = 1500)
        {
            try
            {
                return HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-ping", timeoutMs)
                    .IndexOf("OK BunnySwitch bridge", StringComparison.Ordinal) >= 0;
            }
            catch
            {
                return false;
            }
        }

        private bool BridgeProtocolCurrent()
        {
            try
            {
                return HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-status", 4000)
                    .IndexOf("\"traffic_ok\"", StringComparison.Ordinal) >= 0;
            }
            catch
            {
                // Не смогли прочитать — не трогаем живой мост.
                return true;
            }
        }

        private string HttpGet(string url, int timeoutMs)
        {
            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
            request.Proxy = null;
            request.KeepAlive = false;
            request.Timeout = timeoutMs;
            request.ReadWriteTimeout = timeoutMs;
            if (!string.IsNullOrEmpty(controlToken))
                request.Headers["X-Bridge-Token"] = controlToken;
            using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
            using (StreamReader reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                return reader.ReadToEnd();
        }

        private Dictionary<string, object> BridgeStatus()
        {
            // Список строится по всем провайдерам: первый ответ может ждать
            // загрузку их каталогов, поэтому лимит больше обычного опроса.
            string json = HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-status", 15000);
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            return serializer.Deserialize<Dictionary<string, object>>(json);
        }

        private Dictionary<string, object> BridgePlaces()
        {
            string json = HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-places", 15000);
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            return serializer.Deserialize<Dictionary<string, object>>(json);
        }

        private bool statusBusy;

        private void UpdateStatus()
        {
            if (exiting || statusBusy)
                return;
            statusBusy = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    Dictionary<string, object> data = BridgeStatus();
                    if (data.ContainsKey("pending"))
                        return; // мост ещё собирает первый ответ — подождём
                    Dictionary<string, object> places = null;
                    try { places = BridgePlaces(); }
                    catch { }
                    // Мост жив: сбрасываем счётчики восстановления.
                    bridgeFailCount = 0;
                    bridgeHealAttempts = 0;
                    bridgeNeedsManual = false;
                    ProxyWatchdog();
                    Ui(delegate { ApplyStatus(data, places); });
                }
                catch (Exception e)
                {
                    // Список серверов тянется из каталогов провайдеров и иногда идёт
                    // дольше 15 с. Это не значит, что мост мёртв, поэтому сначала
                    // дёргаем лёгкий ping: живой мост не перезапускаем и не пугаем.
                    if (BridgePing())
                    {
                        // Данные не пришли вовремя, но мост жив: оставляем на экране
                        // прошлое состояние (обычно «Подключено») и не пугаем зря.
                        bridgeFailCount = 0;
                        if (shownErrors < 3)
                        {
                            Log("Статус не пришёл вовремя, мост жив: " + e.Message);
                            shownErrors++;
                        }
                        return;
                    }
                    bridgeFailCount++;
                    if (bridgeFailCount >= 2)
                    {
                        BridgeRecover(e);
                    }
                    else
                    {
                        Ui(delegate
                        {
                            SetStatus("Мост не отвечает", Theme.Bad);
                            SetTrayState(false);
                            if (shownErrors < 3)
                            {
                                Log("Нет связи с мостом: " + e.Message);
                                shownErrors++;
                            }
                        });
                    }
                }
                finally
                {
                    statusBusy = false;
                }
            });
        }

        private void OnCheckTelegram(object sender, EventArgs e)
        {
            if (exiting)
                return;
            btnDiag.Enabled = false;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string json = HttpGet("http://127.0.0.1:" + port
                        + "/bunny-bridge-diag", 40000);
                    Dictionary<string, object> data = new JavaScriptSerializer()
                        .Deserialize<Dictionary<string, object>>(json);
                    Dictionary<string, object> checks = data.ContainsKey("checks")
                        ? data["checks"] as Dictionary<string, object> : null;
                    List<string> parts = new List<string>();
                    bool allOk = checks != null;
                    if (checks != null)
                    {
                        foreach (KeyValuePair<string, object> pair in checks)
                        {
                            Dictionary<string, object> item = pair.Value as Dictionary<string, object>;
                            if (item == null)
                                continue;
                            bool ok = item.ContainsKey("ok") && Convert.ToBoolean(item["ok"]);
                            string code = item.ContainsKey("code") && item["code"] != null
                                ? Convert.ToString(item["code"]) : "—";
                            string ms = item.ContainsKey("ms") && item["ms"] != null
                                ? Convert.ToString(item["ms"]) + " мс" : "—";
                            string error = item.ContainsKey("error")
                                ? Convert.ToString(item["error"]) : "";
                            string url = pair.Key.Replace("https://", "");
                            Log("Telegram " + url + ": " + (ok ? "ok" : "fail")
                                + " code=" + code + " ms=" + ms
                                + (string.IsNullOrEmpty(error) ? "" : " error=" + error));
                            parts.Add(url + " " + (ok ? "OK" : "FAIL") + "/" + ms);
                            if (!ok)
                                allOk = false;
                        }
                    }
                    string exitIp = data.ContainsKey("exit_ip")
                        ? Convert.ToString(data["exit_ip"]) : "";
                    string current = data.ContainsKey("current")
                        ? Convert.ToString(data["current"]) : "";
                    Log("Telegram: выход " + (string.IsNullOrEmpty(exitIp) ? "не получен" : exitIp)
                        + ", узел " + current);
                    Ui(delegate
                    {
                        SetStatus("Telegram: " + (allOk ? "доступен" : "проблема"),
                            allOk ? Theme.Ok : Theme.Bad,
                            string.Join(", ", parts.ToArray())
                            + (string.IsNullOrEmpty(exitIp) ? "" : "\nExit IP: " + exitIp));
                    });
                }
                catch (Exception ex)
                {
                    Log("Проверка Telegram не удалась: " + ex.Message);
                    Ui(delegate
                    {
                        SetStatus("Telegram: нет ответа", Theme.Bad, ex.Message);
                    });
                }
                finally
                {
                    Ui(delegate { btnDiag.Enabled = true; });
                }
            });
        }

        /// <summary>
        /// Самоподъём моста: после двух неудачных опросов подряд перезапускаем
        /// bunny_runner и ждём до 30 с. Не чаще 1 раза в 30 с, максимум 3 попытки.
        /// </summary>
        private void BridgeRecover(Exception reason)
        {
            if (exiting)
                return;
            if (reconnecting)
                return; // идёт ручной перезапуск — не мешаем
            if (bridgeHealAttempts >= HealMaxAttempts)
            {
                if (!bridgeNeedsManual)
                {
                    bridgeNeedsManual = true;
                    Log("Мост не поднимается после " + HealMaxAttempts
                        + " попыток — нужен ручной перезапуск (" + reason.Message + ")");
                }
                Ui(delegate
                {
                    SetStatus("Нужен ручной перезапуск", Theme.Bad);
                    SetTrayState(false);
                });
                return;
            }
            if (lastBridgeHealUtc != DateTime.MinValue
                && (DateTime.UtcNow - lastBridgeHealUtc).TotalSeconds < HealCooldownSeconds)
            {
                Ui(delegate
                {
                    SetStatus("Мост не отвечает", Theme.Bad);
                    SetTrayState(false);
                });
                return;
            }

            lastBridgeHealUtc = DateTime.UtcNow;
            bridgeHealAttempts++;
            Log("Мост не отвечает (" + reason.Message + "). Перезапуск моста "
                + bridgeHealAttempts + "/" + HealMaxAttempts);
            Ui(delegate
            {
                SetStatus("Перезапуск моста (" + bridgeHealAttempts + "/" + HealMaxAttempts + ")…",
                    Theme.Warn);
                SetTrayState(false);
            });

            try
            {
                StopBridgeNow();
            }
            catch { }

            StartBridge();
            if (WaitBridge(30))
            {
                bridgeFailCount = 0;
                Log("Мост восстановлен (попытка " + bridgeHealAttempts + "/" + HealMaxAttempts + ")");
                return;
            }
            Log("Мост не поднялся после перезапуска (попытка "
                + bridgeHealAttempts + "/" + HealMaxAttempts + ")");
            Ui(delegate
            {
                SetStatus("Мост не поднимается (" + bridgeHealAttempts + "/" + HealMaxAttempts + ")",
                    Theme.Bad);
            });
        }

        /// <summary>
        /// Присмотр за ProxyBridge: служба не запущена — поднимаем службу;
        /// служба есть, а процесса нет — запускаем ProxyBridge.exe.
        /// Проверяем не чаще раза в 10 с, лечим не чаще раза в 30 с и не более 3 раз.
        /// </summary>
        private void ProxyWatchdog()
        {
            if (noProxyBridge || proxyDir == null || exiting)
                return;
            DateTime now = DateTime.UtcNow;
            if (lastProxyCheckUtc != DateTime.MinValue
                && (now - lastProxyCheckUtc).TotalSeconds < 10)
                return;
            lastProxyCheckUtc = now;

            bool service = ServiceRunning();
            if (service && ProxyBridgeRunning())
            {
                proxyHealAttempts = 0;
                proxyNeedsManual = false;
                return;
            }
            if (proxyHealAttempts >= HealMaxAttempts)
            {
                if (!proxyNeedsManual)
                {
                    proxyNeedsManual = true;
                    Log("ProxyBridge не поднимается после " + HealMaxAttempts
                        + " попыток — нужен ручной запуск ProxyBridge");
                }
                return;
            }
            if (lastProxyHealUtc != DateTime.MinValue
                && (now - lastProxyHealUtc).TotalSeconds < HealCooldownSeconds)
                return;

            lastProxyHealUtc = now;
            proxyHealAttempts++;
            if (!service)
            {
                Log("ProxyBridge: служба не запущена — восстановление "
                    + proxyHealAttempts + "/" + HealMaxAttempts);
                StartService();
                service = ServiceRunning();
            }
            if (service && !ProxyBridgeRunning())
            {
                Log("ProxyBridge: служба есть, процесса нет — восстановление "
                    + proxyHealAttempts + "/" + HealMaxAttempts);
                WriteProfile();
                StartProxyBridge();
            }
        }

        private void ApplyStatus(Dictionary<string, object> data,
            Dictionary<string, object> places)
        {
            currentServer = Convert.ToString(data["server"]);
            autoSwitch = Convert.ToBoolean(data["autoswitch"]);
            string providerKey = data.ContainsKey("provider") ? Convert.ToString(data["provider"]) : "bunny";
            ApplyProviders(data);

            string serverTitle = Convert.ToString(data["server_title"]);
            string host = Convert.ToString(data["host"]);
            string portText = Convert.ToString(data["port"]);
            string lastError = Convert.ToString(data["last_error"]);
            string source = Convert.ToString(data["source"]);
            object latencyRaw = data["latency_ms"];
            object expiresRaw = data["expires_in"];
            object trafficRaw = data.ContainsKey("traffic_ok") ? data["traffic_ok"] : null;
            bool? trafficOk = null;
            if (trafficRaw != null)
            {
                try { trafficOk = Convert.ToBoolean(trafficRaw); }
                catch { trafficOk = null; }
            }
            string deepError = data.ContainsKey("deep_error")
                ? Convert.ToString(data["deep_error"]) : "";

            if (!string.IsNullOrEmpty(lastError))
                SetStatus("Проблема", Theme.Bad, lastError);
            else if (trafficOk == false)
                SetStatus("Нет интернета через узел", Theme.Bad,
                    string.IsNullOrEmpty(deepError)
                        ? "Мост отвечает, но реальный сайт через узел не открылся."
                        : deepError);
            else if (source == "browser")
                SetStatus("Подключено", Theme.Warn, "Сессия из кэша браузера — API Bunny недоступен.");
            else if (trafficOk == null)
                SetStatus("Подключаюсь", Theme.Warn, "Проверяю, открываются ли сайты через узел…");
            else
                SetStatus("Подключено", Theme.Ok, "Сайты открываются через узел.");

            string[] placeParts = currentPlaceName.Split(
                new[] { " · " }, StringSplitOptions.RemoveEmptyEntries);
            string placeOnly = placeParts.Length > 0 ? placeParts[0].Trim() : "—";
            string shortOnly = placeParts.Length > 1 ? placeParts[1].Trim() : "";
            string nodeText = string.IsNullOrEmpty(serverTitle)
                ? currentServer : serverTitle;
            string[] nodeParts = nodeText.Split(
                new[] { " · " }, StringSplitOptions.RemoveEmptyEntries);
            List<string> kept = new List<string>();
            foreach (string part in nodeParts)
            {
                string trimmed = part.Trim();
                if (string.Equals(trimmed, placeOnly, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(trimmed, shortOnly, StringComparison.OrdinalIgnoreCase)
                    || trimmed == "—"
                    || trimmed.IndexOf(':') >= 0
                    || trimmed == currentServer
                    || trimmed == providerKey + ":" + currentServer)
                    continue;
                kept.Add(trimmed);
            }
            // Название места и узла уже в первой строке; сырой ключ узла в окно не тащим.
            nodeText = kept.Count > 0 ? string.Join(" · ", kept.ToArray()) : "";
            string address = string.IsNullOrEmpty(host) ? "—" : host + ":" + portText;
            string pingText = latencyRaw == null ? "—" : Convert.ToInt32(latencyRaw) + " мс";
            string head;
            if (string.IsNullOrEmpty(placeOnly) || placeOnly == "—")
                head = "Сервер: " + (string.IsNullOrEmpty(nodeText) ? "—" : nodeText);
            else
                head = "Сервер: " + placeOnly
                    + (string.IsNullOrEmpty(shortOnly) ? "" : " · " + shortOnly)
                    + (string.IsNullOrEmpty(nodeText) ? "" : " · " + nodeText);
            lblServer.Text = head + "\n" + address + " · " + pingText;
            tips.SetToolTip(lblServer, head
                + "\nАдрес: " + address + "\nПинг: " + pingText
                + "\nУзел: " + providerKey + ":" + currentServer);

            tileLatency.Value = pingText;
            tips.SetToolTip(tileLatency, "Пинг текущего узла (то же число, что в списке серверов).");

            int seconds = expiresRaw == null ? 0 : Convert.ToInt32(expiresRaw);
            tileSession.Value = seconds > 0
                ? (seconds / 60).ToString("00") + ":" + (seconds % 60).ToString("00")
                : "—";
            tips.SetToolTip(tileSession, "Сколько ещё живёт текущая сессия Bunny.");

            updating = true;
            try
            {
                chkAuto.Checked = autoSwitch;
                if (places != null && places.ContainsKey("places"))
                    ApplyServers(places["places"] as System.Collections.ArrayList);
                else if (lastServerList != null)
                    ApplyServers(lastServerList);
            }
            finally
            {
                updating = false;
            }

            bool anyApp = false;
            runningNames.Clear();
            foreach (string app in apps)
            {
                string name = Path.GetFileNameWithoutExtension(app);
                if (!string.IsNullOrEmpty(name) && Process.GetProcessesByName(name).Length > 0)
                {
                    runningNames.Add(app);
                    anyApp = true;
                }
            }
            int activeConns = data["active_conns"] == null ? 0 : Convert.ToInt32(data["active_conns"]);
            int activityAge = data["activity_age"] == null ? -1 : Convert.ToInt32(data["activity_age"]);
            bool connected = trafficOk != false && string.IsNullOrEmpty(lastError)
                && (activeConns > 0 || (anyApp && activityAge >= 0 && activityAge <= 90));
            SetTrayState(connected);
            UpdateProxyMode();
            UpdateLaunchState();
            lstApps.Invalidate();
            btnAutoSwitch.Fill = autoSwitch ? Theme.RowSel : Theme.Card;
            btnAutoSwitch.LineColor = autoSwitch ? Theme.Accent : Theme.Border;
            btnAutoSwitch.Invalidate();
            shownErrors = 0;
        }

        /// <summary>Показывает, чем именно сейчас ходит трафик: перехват
        /// ProxyBridge, системный прокси или ничего не настроено.</summary>
        private void UpdateProxyMode()
        {
            string text;
            Color color;
            if (systemProxyOn)
            {
                text = "Перехват: прокси";
                color = Theme.Accent;
                tips.SetToolTip(pillProxyMode, "Трафик идёт через системный прокси 127.0.0.1:" + port + ".");
            }
            else if (!noProxyBridge && !string.IsNullOrEmpty(proxyDir))
            {
                text = "Перехват: ProxyBridge";
                color = Color.FromArgb(30, 140, 96);
                tips.SetToolTip(pillProxyMode, "Перехват включён: выбранные программы идут через ProxyBridge.");
            }
            else
            {
                text = "Перехват: выкл";
                color = Theme.Secondary;
                tips.SetToolTip(pillProxyMode, "Перехват и системный прокси не настроены — трафик идёт напрямую.");
            }
            pillProxyMode.Text = text;
            pillProxyMode.DotColor = color;
            if (pnlBar.Width > 0)
                LayoutBar();
            pillProxyMode.Invalidate();
        }

        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, int dwOption,
            IntPtr lpBuffer, int dwBufferLength);

        private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const int INTERNET_OPTION_REFRESH = 37;

        private const string ProxyKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private const string ProxyBackupFileName = "system_proxy_backup.json";
        private static readonly string[] ProxyValueNames = { "ProxyEnable", "ProxyServer", "ProxyOverride" };

        private bool systemProxyOn;

        private string ProxyBackupPath
        {
            get { return Path.Combine(configDir, ProxyBackupFileName); }
        }

        private static void RefreshProxySettings()
        {
            try
            {
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
            }
            catch { }
        }

        private static void ApplyProxyValues(RegistryKey key, Dictionary<string, object> values)
        {
            foreach (string name in ProxyValueNames)
            {
                object raw;
                if (!values.TryGetValue(name, out raw) || raw == null)
                {
                    key.DeleteValue(name, false);
                    continue;
                }
                if (raw is int || raw is long || raw is short || raw is byte)
                    key.SetValue(name, Convert.ToInt32(raw), RegistryValueKind.DWord);
                else if (raw is bool)
                    key.SetValue(name, ((bool)raw) ? 1 : 0, RegistryValueKind.DWord);
                else
                    key.SetValue(name, Convert.ToString(raw), RegistryValueKind.String);
            }
        }

        /// Восстанавливает ProxyEnable/ProxyServer/ProxyOverride из файла-резерва.
        /// Возвращает null, если резерва нет; иначе "ok" или текст ошибки.
        /// Статический метод: вызывается и из обработчиков аварийного выхода.
        internal static string TryRestoreProxyBackup(string backupPath)
        {
            if (string.IsNullOrEmpty(backupPath) || !File.Exists(backupPath))
                return null;
            try
            {
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                Dictionary<string, object> values = serializer.Deserialize<Dictionary<string, object>>(
                    File.ReadAllText(backupPath, Encoding.UTF8));
                if (values == null)
                    values = new Dictionary<string, object>();
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(ProxyKeyPath, true))
                {
                    if (key == null)
                        return "нет доступа к реестру";
                    ApplyProxyValues(key, values);
                }
                RefreshProxySettings();
                try { File.Delete(backupPath); } catch { }
                return "ok";
            }
            catch (Exception e)
            {
                return e.Message;
            }
        }

        private void SaveProxyBackup(RegistryKey key)
        {
            // Резерв пишем один раз: там должны остаться значения, которые были
            // ДО первого включения нашего прокси, даже если прокси включали повторно.
            if (File.Exists(ProxyBackupPath))
                return;
            Dictionary<string, object> backup = new Dictionary<string, object>();
            foreach (string name in ProxyValueNames)
                backup[name] = key.GetValue(name);
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            Directory.CreateDirectory(configDir);
            if (!Program.WriteTextSafe(ProxyBackupPath, serializer.Serialize(backup)))
                Log("Не удалось сохранить резерв системного прокси: " + ProxyBackupPath);
        }

        private void EnableSystemProxy()
        {
            if (systemProxyOn)
                return;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(ProxyKeyPath, true))
                {
                    if (key == null)
                        return;
                    SaveProxyBackup(key);
                    key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                    key.SetValue("ProxyServer", "127.0.0.1:" + port, RegistryValueKind.String);
                    key.SetValue("ProxyOverride", "<local>", RegistryValueKind.String);
                }
                RefreshProxySettings();
                systemProxyOn = true;
                Log("Включён системный прокси 127.0.0.1:" + port);
            }
            catch (Exception e)
            {
                Log("Системный прокси не включён: " + e.Message);
            }
        }

        private void DisableSystemProxy()
        {
            systemProxyOn = false;
            string result = TryRestoreProxyBackup(ProxyBackupPath);
            if (result == null)
                return;
            if (result == "ok")
                Log("Системный прокси восстановлен из резерва");
            else
                Log("Системный прокси не восстановлен: " + result);
        }

        private void SetTrayState(bool connected)
        {
            try
            {
                Icon icon = connected ? iconBlue : iconRed;
                if (tray != null)
                {
                    tray.Icon = icon;
                    tray.Text = connected
                        ? AppName + " — трафик идёт (заяц бдит)"
                        : AppName + " — трафик стоит, заяц грустит";
                }
                Icon = icon;
            }
            catch { }
        }

        private static string Shorten(string text, int max)
        {
            if (string.IsNullOrEmpty(text) || text.Length <= max)
                return text;
            return text.Substring(0, max - 1) + "…";
        }

        private void SetStatus(string text, Color color)
        {
            SetStatus(text, color, null);
        }

        // Тёмная боковая панель: красный и оранжевый статусы на ней тусклые — поднимаем яркость для текста.
        private static Color LiftOnDark(Color c)
        {
            if (c == Theme.Bad)
                return Color.FromArgb(255, 122, 108);
            if (c == Theme.Warn)
                return Color.FromArgb(255, 150, 96);
            if (c == Theme.Muted || c == Theme.Secondary)
                return Theme.OnDarkDim;
            return c;
        }

        private void SetStatus(string text, Color color, string detail)
        {
            Ui(delegate
            {
                lblStatus.Text = text;
                lblStatus.ForeColor = LiftOnDark(color);
                statusColor = color;
                statusDotColor = LiftOnDark(color);
                int mood = color == Theme.Bad ? 3 : (color == Theme.Warn ? 2 : (color == Theme.Ok ? 1 : 0));
                mascot.Mood = mood;
                if (mood != lastMood)
                {
                    lastMood = mood;
                    UpdateQuipForStatus();
                }
                tips.SetToolTip(lblStatus, string.IsNullOrEmpty(detail) ? text : detail);
                if (!reconnecting)
                    btnReconnect.Text = "Перезапустить";
                pnlSide.Invalidate();
            });
        }

        private void Ui(Action action)
        {
            if (IsDisposed || !IsHandleCreated)
            {
                try { action(); } catch { }
                return;
            }
            if (InvokeRequired)
            {
                try { BeginInvoke(action); } catch (InvalidOperationException) { }
            }
            else
            {
                action();
            }
        }

        // ------------------------------------------------------------ actions

        private void OnServerChecked(object sender, EventArgs e)
        {
            if (updating)
                return;
            RadioButton radio = sender as RadioButton;
            if (radio == null || !radio.Checked)
                return;
            string key = Convert.ToString(radio.Tag);
            if (key != currentProvider + ":" + currentServer)
                SwitchTo(key);
        }

        private void OnServerClick(object sender, EventArgs e)
        {
            RadioButton radio = sender as RadioButton;
            if (radio != null && Convert.ToString(radio.Tag) == currentProvider + ":" + currentServer)
                radio.Checked = true;
        }

        // Список серверов — один общий: /bunny-bridge-status отдаёт узлы всех
        // включённых провайдеров с пингом, лучшие первыми.
        private List<ServerItem> ParsePlaceItems(System.Collections.ArrayList list)
        {
            List<ServerItem> items = new List<ServerItem>();
            if (list == null)
                return items;
            foreach (object item in list)
            {
                Dictionary<string, object> entry = item as Dictionary<string, object>;
                if (entry == null || !entry.ContainsKey("provider"))
                    continue;
                ServerItem place = new ServerItem();
                place.Provider = Convert.ToString(entry["provider"]);
                place.Key = entry.ContainsKey("best_key") ? Convert.ToString(entry["best_key"]) : "";
                place.Place = entry.ContainsKey("place") ? Convert.ToString(entry["place"]) : "";
                place.Short = entry.ContainsKey("short") ? Convert.ToString(entry["short"]) : "";
                place.Name = entry.ContainsKey("name") ? Convert.ToString(entry["name"])
                    : place.Place + " · " + place.Short;
                place.BestTitle = entry.ContainsKey("best_title")
                    ? Convert.ToString(entry["best_title"]) : place.Key;
                if (string.IsNullOrEmpty(place.Provider) || string.IsNullOrEmpty(place.Key))
                    continue;
                object pingRaw = entry.ContainsKey("ping_ms") ? entry["ping_ms"] : null;
                if (pingRaw != null)
                {
                    try { place.Ping = Convert.ToInt32(pingRaw); }
                    catch { place.Ping = null; }
                }
                place.Alive = !entry.ContainsKey("alive") || Convert.ToBoolean(entry["alive"]);
                place.Current = entry.ContainsKey("current") && Convert.ToBoolean(entry["current"]);
                place.ListedCurrent = place.Current;
                items.Add(place);
            }
            return items;
        }

        private string ServerRowText(ServerItem place)
        {
            if (place.Auto)
                return "Лучший сейчас";
            return place.Place + " · " + place.Short;
        }

        private string ServerRowTip(ServerItem place)
        {
            if (place.Auto)
                return "Самый быстрый живой узел на этот момент.\n"
                    + "Выбор закрепит его; автоматическое переключение — отдельный тумблер.";
            return place.Name + "\nУзел: " + place.BestTitle;
        }

        private string PlacePingText(ServerItem place)
        {
            return place.Ping.HasValue ? place.Ping.Value + " мс" : "—";
        }

        private Color PlacePingColor(ServerItem place)
        {
            return place.Alive && place.Ping.HasValue
                ? Theme.Accent2 : Theme.Secondary;
        }

        private void ApplyServers(System.Collections.ArrayList list)
        {
            lastServerList = list;
            List<ServerItem> all = ParsePlaceItems(list);
            // «Текущий» определяем по статусу, а не по флагу из списка мест:
            // список может отставать на десятки секунд, и выбор отскакивал назад.
            string statusKey = currentProvider + ":" + currentServer;
            bool anyByStatus = false;
            foreach (ServerItem place in all)
            {
                place.Current = place.Tag == statusKey
                    || statusKey == place.Key
                    || statusKey.EndsWith(":" + place.Provider + ":" + place.Key)
                    || statusKey.EndsWith(":" + place.Key);
                if (place.Current)
                    anyByStatus = true;
            }
            // У «лучшего» узла места ключ может отличаться от текущего узла
            // (например, после ручного выбора) — тогда берём отметку current от моста.
            if (!anyByStatus)
            {
                foreach (ServerItem place in all)
                {
                    if (place.ListedCurrent)
                    {
                        place.Current = true;
                        break;
                    }
                }
            }
            currentPlaceName = "";
            foreach (ServerItem place in all)
                if (place.Current)
                    currentPlaceName = place.Name;

            List<ServerItem> shown = new List<ServerItem>();
            if (all.Count > 0)
            {
                ServerItem best = null;
                foreach (ServerItem place in all)
                    if (place.Alive) { best = place; break; }
                if (best == null)
                    best = all[0];
                if (serversExpanded)
                {
                    // В раскрытом виде все места показываем ровно по одному разу.
                    shown.AddRange(all);
                }
                else
                {
                    best.Auto = true;
                    shown.Add(best);
                    int top = 0;
                    foreach (ServerItem place in all)
                    {
                        if (place.Auto || top >= 3)
                            continue;
                        shown.Add(place);
                        top++;
                    }
                    ServerItem current = null;
                    foreach (ServerItem place in all)
                        if (place.Current) { current = place; break; }
                    if (current != null && !shown.Contains(current))
                        shown.Add(current);
                }
            }

            bool showToggle = all.Count > 4;
            List<string> tags = new List<string>();
            foreach (ServerItem place in shown)
                tags.Add(place.Tag);
            string signature = (serversExpanded ? "E" : "C") + "|" + all.Count + "|"
                + string.Join("|", tags.ToArray());
            if (signature != serverListSignature)
            {
                RebuildServerRadios(shown, showToggle, all.Count);
                serverListSignature = signature;
            }

            serverKeys.Clear();
            foreach (ServerItem place in all)
                serverKeys.Add(place.Tag);

            ServerItem shownCurrent = null;
            foreach (ServerItem place in shown)
            {
                if (place.Current)
                {
                    shownCurrent = place;
                    break;
                }
            }
            bool scrollToCurrent = shownCurrent != null && shownCurrent.Tag != shownServer;
            shownServer = shownCurrent != null ? shownCurrent.Tag : "";
            for (int i = 0; i < serverRadios.Count && i < shown.Count; i++)
            {
                string text = ServerRowText(shown[i]);
                bool current = shown[i].Current;
                if (serverRadios[i].Text != text)
                    serverRadios[i].Text = text;
                if (serverRadios[i].IsCurrent != current)
                    serverRadios[i].IsCurrent = current;
                if (serverRadios[i].Checked != current)
                    serverRadios[i].Checked = current;
                tips.SetToolTip(serverRadios[i], ServerRowTip(shown[i]));
                string ping = PlacePingText(shown[i]);
                if (serverRadios[i].PingText != ping)
                    serverRadios[i].PingText = ping;
                serverRadios[i].PingColor = PlacePingColor(shown[i]);
                serverRadios[i].Invalidate();
                if (current && scrollToCurrent)
                    pnlServers.ScrollControlIntoView(serverRadios[i]);
            }
            LayoutServersCard();
        }

        private void RebuildServerRadios(List<ServerItem> items, bool showToggle, int total)
        {
            pnlServers.SuspendLayout();
            try
            {
                Control[] old = new Control[pnlServers.Controls.Count];
                pnlServers.Controls.CopyTo(old, 0);
                foreach (Control control in old)
                    control.Dispose();
                pnlServers.Controls.Clear();
                serverRadios.Clear();
                btnServersMore = null;

                for (int i = 0; i < items.Count; i++)
                {
                    ServerRow row = new ServerRow();
                    row.UiScale = scale;
                    row.Font = serverFont ?? F(13f, FontStyle.Regular);
                    row.SetBounds(0, S(2 + i * 44), S(556), S(44));
                    row.Text = ServerRowText(items[i]);
                    row.Tag = items[i].Tag;
                    tips.SetToolTip(row, ServerRowTip(items[i]));
                    row.PingText = PlacePingText(items[i]);
                    row.PingColor = PlacePingColor(items[i]);
                    row.CheckedChanged += OnServerChecked;
                    row.Click += OnServerClick;
                    pnlServers.Controls.Add(row);
                    serverRadios.Add(row);
                }
                if (showToggle)
                {
                    BunnyButton more = new BunnyButton();
                    more.UiScale = scale;
                    more.MakeSecondary();
                    more.Font = F(12, FontStyle.Regular);
                    more.Text = serversExpanded ? "Свернуть" : "Показать все места (" + total + ")";
                    more.SetBounds(S(12), S(6 + items.Count * 44),
                        Math.Max(S(60), pnlServers.ClientSize.Width - S(24)), S(36));
                    more.Click += delegate
                    {
                        serversExpanded = !serversExpanded;
                        BeginInvoke((MethodInvoker)delegate
                        {
                            ApplyServers(lastServerList);
                        });
                    };
                    pnlServers.Controls.Add(more);
                    btnServersMore = more;
                }
                if (items.Count == 0)
                {
                    Label empty = new Label();
                    empty.Text = "Мост ещё не ответил — список появится через пару секунд.";
                    empty.ForeColor = Theme.Muted;
                    empty.BackColor = Theme.Card;
                    empty.Font = F(12, FontStyle.Regular);
                    empty.SetBounds(0, S(8), Math.Max(S(60), pnlServers.ClientSize.Width - S(8)), S(40));
                    pnlServers.Controls.Add(empty);
                }
            }
            finally
            {
                pnlServers.ResumeLayout();
                LayoutServersCard();
                NoHorizontalScroll();
            }
        }

        private void SwitchTo(string key)
        {
            if (string.IsNullOrEmpty(key))
                return;
            // Сразу отмечаем выбор в списке: статус придёт через секунду-две,
            // а окно не должно показывать старый сервер.
            int cut = key.IndexOf(':');
            if (cut > 0)
            {
                currentProvider = key.Substring(0, cut);
                currentServer = key.Substring(cut + 1);
                if (lastServerList != null)
                    ApplyServers(lastServerList);
            }
            Log("Переключение на " + key);
            SetStatus("Переключаюсь…", Theme.Warn, "Проверяю новый сервер.");
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string result = HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-switch?server="
                        + Uri.EscapeDataString(key), 20000);
                    Log("Ответ: " + Shorten(result, 200));
                    UpdateStatus();
                }
                catch (Exception e)
                {
                    Log("Ошибка переключения: " + e.Message);
                }
            });
        }

        private void ApplyProviders(Dictionary<string, object> data)
        {
            currentProvider = data.ContainsKey("provider")
                ? Convert.ToString(data["provider"]) : "";
        }

        private void OnAutoChanged(object sender, EventArgs e)
        {
            if (updating)
                return;
            try
            {
                string value = chkAuto.Checked ? "1" : "0";
                HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-autoswitch?on=" + value, 5000);
                Log("Автопереключение: " + (chkAuto.Checked ? "вкл" : "выкл"));
            }
            catch (Exception ex)
            {
                Log("Ошибка автопереключения: " + ex.Message);
            }
        }

        private bool reconnecting;

        /// <summary>Кнопка «Перезапустить»: полностью останавливает и заново
        /// поднимает мост, окно при этом не трогаем. Повторные нажатия
        /// до конца перезапуска игнорируются.</summary>
        private void OnReconnect(object sender, EventArgs e)
        {
            if (reconnecting)
                return;
            reconnecting = true;
            btnReconnect.Enabled = false;
            btnReconnect.Text = "Перезапускаю…";
            SetStatus("Перезапуск моста…", Theme.Warn);
            Log("Ручной перезапуск моста:");
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (RestartBridgeNow("кнопка"))
                    {
                        // Проверку трафика не ждём: её и так делает сам мост
                        // каждые 25 секунд. Перезапуск считается законченным сразу.
                        UpdateStatus();
                    }
                    else
                    {
                        Ui(delegate
                        {
                            SetStatus("Мост не поднялся", Theme.Bad,
                                "Нажмите «Перезапустить» ещё раз через полминуты.");
                        });
                    }
                }
                catch (Exception ex)
                {
                    Log("Ошибка перезапуска моста: " + ex.Message);
                    Ui(delegate { SetStatus("Мост не отвечает", Theme.Bad, ex.Message); });
                }
                finally
                {
                    Ui(delegate
                    {
                        reconnecting = false;
                        btnReconnect.Enabled = true;
                        btnReconnect.Text = "Перезапустить";
                    });
                }
            });
        }

        private void OnAddApp(object sender, EventArgs e)
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Filter = "Программы и скрипты (*.exe;*.py;*.cmd;*.bat)|*.exe;*.py;*.cmd;*.bat|Все файлы (*.*)|*.*";
                dialog.Multiselect = true;
                dialog.Title = "Выберите программы или скрипты";
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                bool changed = false;
                List<string> rejected = new List<string>();
                foreach (string path in dialog.FileNames)
                {
                    string name = Path.GetFileName(path);
                    if (string.IsNullOrEmpty(name))
                        continue;
                    string ext = Path.GetExtension(path).ToLowerInvariant();

                    // Скрипты: перехват не нужен и вреден — идём через переменные окружения.
                    if (ext == ".py" || ext == ".cmd" || ext == ".bat" || ext == ".ps1")
                    {
                        AddEnvApp(path);
                        continue;
                    }

                    if (IsBridgeProcess(name))
                    {
                        rejected.Add(name);
                        continue;
                    }

                    // python.exe разрешаем, но предупреждаем: правило матчится по имени,
                    // значит под прокси пойдёт ЛЮБОЙ процесс с таким именем.
                    if (IsPythonFamily(name))
                    {
                        DialogResult answer = MessageBox.Show(this,
                            "«" + name + "» — интерпретатор Python.\n\n"
                            + "Правила перехвата сравниваются только с именем процесса, поэтому "
                            + "через прокси пойдёт любой процесс с именем " + name + ".\n\n"
                            + "Мост " + AppName + " работает как bunny_runner.exe, так что петли не будет. "
                            + "Для одного скрипта проще добавить сам .py (режим [env]). Продолжить?",
                            AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                        if (answer != DialogResult.Yes)
                        {
                            rejected.Add(name + " (отменено)");
                            continue;
                        }
                    }
                    if (!apps.Contains(name))
                    {
                        apps.Add(name);
                        changed = true;
                    }
                }
                if (rejected.Count > 0)
                {
                    MessageBox.Show(this,
                        "Пропущено: " + string.Join(", ", rejected.ToArray()) + "\n\n"
                        + "Под этими процессами работает сам мост: bunny_runner.exe (мост на 8899) "
                        + "или pythonw.exe (мост Hermes на 8888). Правила матчатся по имени процесса, "
                        + "поэтому перехват замкнул бы мост сам на себя — петля, сеть пропадает, "
                        + "CPU 100%. Мост и так ходит в Bunny напрямую.",
                        AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    Log("Отклонены процессы моста: " + string.Join(", ", rejected.ToArray()));
                }
                if (changed)
                {
                    FillApps();
                    SaveSettings();
                    Log("Список приложений обновлён, ProxyBridge перезапускается…");
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        RestartProxyBridge();
                        Log("ProxyBridge перезапущен");
                    });
                }
            }
        }

        private void OnRemoveApp(object sender, EventArgs e)
        {
            int index = lstApps.SelectedIndex;
            if (index < 0 || index >= listKeys.Count)
                return;
            string key = listKeys[index];
            if (key.StartsWith("env:", StringComparison.Ordinal))
            {
                string envName = key.Substring(4);
                for (int i = envApps.Count - 1; i >= 0; i--)
                {
                    if (envApps[i].Name == envName)
                        envApps.RemoveAt(i);
                }
                FillApps();
                SaveSettings();
                Log("Удалено (env): " + envName);
                return;
            }
            string name = key;
            apps.Remove(name);
            FillApps();
            SaveSettings();
            Log("Удалено: " + name + ", ProxyBridge перезапускается…");
            ThreadPool.QueueUserWorkItem(delegate
            {
                RestartProxyBridge();
                Log("ProxyBridge перезапущен");
            });
        }

        private void OnApplyApps(object sender, EventArgs e)
        {
            Log("Применение профиля, ProxyBridge перезапускается…");
            ThreadPool.QueueUserWorkItem(delegate
            {
                RestartProxyBridge();
                Log("Профиль применён, ProxyBridge перезапущен");
            });
        }

        // ------------------------------------------------------------ env-режим
        // Проксирование без перехвата: приложение само читает HTTP(S)_PROXY.
        // Работает для python (openai/httpx/requests), node, curl, git и т.п.
        // Петля невозможна: мост не участвует в правилах вообще.

        private void AddEnvApp(string path)
        {
            try
            {
                string name = Path.GetFileName(path);
                if (string.IsNullOrEmpty(name))
                    return;
                foreach (EnvApp existing in envApps)
                {
                    if (string.Equals(existing.Target, path, StringComparison.OrdinalIgnoreCase))
                    {
                        Log("Уже в списке: " + name);
                        return;
                    }
                }
                EnvApp app = new EnvApp();
                app.Name = name;
                app.Target = path;
                app.Workdir = Path.GetDirectoryName(path);
                app.Args = "";
                app.Kind = Path.GetExtension(path).ToLowerInvariant();
                envApps.Add(app);
                FillApps();
                SaveSettings();
                string launcher = WriteEnvLauncher(app);
                Log("Добавлено (env, без перехвата): " + name
                    + (launcher != null ? " -> " + launcher : ""));
            }
            catch (Exception e)
            {
                Log("Не удалось добавить " + path + ": " + e.Message);
            }
        }

        private string LaunchersDir()
        {
            string dir = Path.Combine(baseDir, "launchers");
            Directory.CreateDirectory(dir);
            return dir;
        }

        private static string SafeFileName(string name)
        {
            StringBuilder builder = new StringBuilder();
            foreach (char c in name)
                builder.Append(char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_' ? c : '_');
            return builder.ToString();
        }

        /// <summary>Порт живого моста: свой (8899), иначе мост Hermes (8888).</summary>
        private int EnvProxyPort()
        {
            if (BridgePing())
                return port;
            try
            {
                if (HttpGet("http://127.0.0.1:8888/bunny-bridge-ping", 1200)
                        .IndexOf("OK", StringComparison.Ordinal) >= 0)
                    return 8888;
            }
            catch { }
            return port;
        }

        private string WriteEnvLauncher(EnvApp app)
        {
            try
            {
                string launcher = Path.Combine(LaunchersDir(),
                    SafeFileName(Path.GetFileNameWithoutExtension(app.Name)) + ".cmd");
                string proxy = "http://127.0.0.1:" + EnvProxyPort();
                StringBuilder text = new StringBuilder();
                text.Append("@echo off\r\n");
                text.Append("%SystemRoot%\\System32\\chcp.com 65001 >nul\r\n");
                text.Append("rem Generated by NuVpnPogodi: egress via HTTP(S)_PROXY env vars.\r\n");
                text.Append("set \"HTTP_PROXY=" + proxy + "\"\r\n");
                text.Append("set \"HTTPS_PROXY=" + proxy + "\"\r\n");
                text.Append("set \"http_proxy=" + proxy + "\"\r\n");
                text.Append("set \"https_proxy=" + proxy + "\"\r\n");
                text.Append("set \"ALL_PROXY=\"\r\n");
                text.Append("set \"all_proxy=\"\r\n");
                text.Append("set \"NO_PROXY=localhost,127.0.0.1,::1\"\r\n");
                text.Append("set \"no_proxy=localhost,127.0.0.1,::1\"\r\n");
                if (!string.IsNullOrEmpty(app.Workdir) && Directory.Exists(app.Workdir))
                    text.Append("cd /d \"" + app.Workdir + "\"\r\n");
                string args = string.IsNullOrEmpty(app.Args) ? "" : " " + app.Args;
                if (app.Kind == ".py")
                {
                    string interpreter = PythonForTarget(app.Target);
                    if (interpreter != null)
                    {
                        text.Append("\"" + interpreter + "\" \"" + app.Target + "\"" + args + "\r\n");
                    }
                    else
                    {
                        // Нет venv рядом: пробуем python из PATH, затем лаунчер py -3.
                        text.Append("%SystemRoot%\\System32\\where.exe python.exe >nul 2>&1\r\n");
                        text.Append("if errorlevel 1 (\r\n");
                        text.Append("  py.exe -3 \"" + app.Target + "\"" + args + "\r\n");
                        text.Append(") else (\r\n");
                        text.Append("  python.exe \"" + app.Target + "\"" + args + "\r\n");
                        text.Append(")\r\n");
                    }
                }
                else if (app.Kind == ".cmd" || app.Kind == ".bat")
                    text.Append("call \"" + app.Target + "\"" + args + "\r\n");
                else
                    text.Append("\"" + app.Target + "\"" + args + "\r\n");
                if (app.Kind == ".py" || app.Kind == ".cmd" || app.Kind == ".bat")
                    text.Append("pause\r\n");
                File.WriteAllText(launcher, text.ToString(), new UTF8Encoding(false));
                return launcher;
            }
            catch (Exception e)
            {
                Log("Не удалось создать запускалку: " + e.Message);
                return null;
            }
        }

        /// <summary>Интерпретатор для .py: .venv/venv рядом со скриптом, иначе python из PATH.</summary>
        private static string PythonForTarget(string target)
        {
            try
            {
                string dir = Path.GetDirectoryName(target);
                for (int i = 0; i < 5 && !string.IsNullOrEmpty(dir); i++)
                {
                    string[] candidates =
                    {
                        Path.Combine(dir, ".venv", "Scripts", "python.exe"),
                        Path.Combine(dir, "venv", "Scripts", "python.exe")
                    };
                    foreach (string candidate in candidates)
                    {
                        if (File.Exists(candidate))
                            return candidate;
                    }
                    dir = Path.GetDirectoryName(dir);
                }
            }
            catch { }
            return null;
        }

        private void LaunchEnvApp(EnvApp app)
        {
            string launcher = WriteEnvLauncher(app);
            if (launcher == null)
                return;
            try
            {
                ProcessStartInfo info = new ProcessStartInfo("cmd.exe",
                    "/c start \"\" \"" + launcher + "\"");
                info.UseShellExecute = true;
                info.WorkingDirectory = LaunchersDir();
                Process.Start(info);
                Log("Запущено через env-прокси (порт " + EnvProxyPort() + "): " + app.Name);
            }
            catch (Exception e)
            {
                Log("Ошибка запуска: " + e.Message);
            }
        }

        private void OnLaunchApp(object sender, EventArgs e)
        {
            int index = lstApps.SelectedIndex;
            if (index < 0 || index >= listKeys.Count)
            {
                MessageBox.Show(this, "Выберите программу в списке.", AppName,
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string key = listKeys[index];
            if (key.StartsWith("env:", StringComparison.Ordinal))
            {
                string name = key.Substring(4);
                foreach (EnvApp app in envApps)
                {
                    if (app.Name == name)
                    {
                        LaunchEnvApp(app);
                        return;
                    }
                }
                return;
            }
            MessageBox.Show(this,
                "«" + key + "» перехватывается правилом ProxyBridge.\n\n"
                + "Запустите программу обычным способом — прокси применится автоматически, "
                + "пока " + AppName + " и ProxyBridge запущены.", AppName,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void OnOpenProxyBridge(object sender, EventArgs e)
        {
            StartProxyBridge();
        }

        private void OnBrowserCacheChanged(object sender, EventArgs e)
        {
            if (updating)
                return;
            bool enabled = chkBrowserCache.Checked;
            SaveSettings();
            Log(enabled ? "Браузерный резерв включён"
                        : "Браузерный резерв выключен (только API)");
            // Мост читает флаг при старте, поэтому перезапускаем его.
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-stop", 3000); }
                catch { }
                try
                {
                    if (bridgeProcess != null && !bridgeProcess.HasExited)
                        bridgeProcess.WaitForExit(4000);
                }
                catch { }
                StartBridge();
                if (WaitBridge(30))
                    Log("Мост перезапущен с новым браузерным резервом");
                else
                    Log("Мост не поднялся после смены браузерного резерва");
            });
        }

        /// <summary>Путь к системной утилите. Короткие имена не используем: если
        /// PATH процесса испорчен, schtasks/sc/cmd тихо не находятся.</summary>
        private static string SystemExe(string name)
        {
            string dir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            return string.IsNullOrEmpty(dir) ? name : Path.Combine(dir, name);
        }

        private static string StartupTaskXml()
        {
            return RunHidden(SystemExe("schtasks.exe"),
                "/Query /TN \"" + TaskName + "\" /XML", 15000);
        }

        /// <summary>Есть ли реально задача автозапуска (XML отдаёт <Task ...>).</summary>
        private static bool StartupTaskExists()
        {
            return StartupTaskXml().IndexOf("<Task", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>Задача указывает на этот же exe, а не на старую папку.</summary>
        private static bool StartupTaskPointsHere()
        {
            return StartupTaskXml().IndexOf(Application.ExecutablePath,
                StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>Создаёт или удаляет задачу и ПРОВЕРЯЕТ результат.
        /// Возвращает null при успехе, иначе текст причины.</summary>
        private static string ApplyStartupTask(bool enabled)
        {
            if (!enabled)
            {
                if (Program.IsElevated())
                    RunHidden(SystemExe("schtasks.exe"), "/Delete /TN \"" + TaskName + "\" /F", 20000);
                else
                    Program.RunElevated(SystemExe("schtasks.exe"),
                        "/Delete /TN \"" + TaskName + "\" /F", 20000);
                return StartupTaskExists() ? "задача автозапуска не удалилась" : null;
            }

            // Миграция со старого бренда: удаляем оставшуюся задачу "BunnySwitch".
            // Если её нет, schtasks вернёт ошибку — она нам не мешает.
            if (Program.IsElevated())
                RunHidden(SystemExe("schtasks.exe"),
                    "/Delete /TN \"" + LegacyTaskName + "\" /F", 20000);
            else
                Program.RunElevated(SystemExe("schtasks.exe"),
                    "/Delete /TN \"" + LegacyTaskName + "\" /F", 20000);

            string exe = Application.ExecutablePath;
            string quoted = "\"" + exe + "\"";
            string arguments = "/Create /TN \"" + TaskName + "\" /TR \"" +
                quoted.Replace("\"", "\\\"") + " --tray\" /SC ONLOGON /RL HIGHEST /F";
            string output = "";
            if (Program.IsElevated())
                output = RunHidden(SystemExe("schtasks.exe"), arguments, 20000);
            else if (!Program.RunElevated(SystemExe("schtasks.exe"), arguments, 20000))
                output = "запрос прав администратора отклонён";
            if (StartupTaskExists())
                return null;
            string detail = (output ?? "").Trim();
            if (detail.Length > 300)
                detail = detail.Substring(0, 300);
            return string.IsNullOrEmpty(detail) ? "задача не создалась" : detail;
        }

        /// <summary>Галочка «Запускать при входе» должна соответствовать
        /// реальной задаче: флаг в настройках сам по себе ничего не запускает.</summary>
        private void VerifyStartupState()
        {
            bool wanted = autostartWanted;
            bool exists = StartupTaskExists();
            if (!wanted && !exists)
                return;

            if (wanted && exists)
            {
                if (StartupTaskPointsHere())
                {
                    Log("Автозапуск: задача на месте");
                    return;
                }
                Log("Автозапуск: задача указывает на старую папку — пересоздаю");
                string recreateError = ApplyStartupTask(true);
                if (recreateError == null)
                {
                    Log("Автозапуск: задача пересоздана для " + Application.ExecutablePath);
                    return;
                }
                Log("Автозапуск: пересоздать задачу не удалось — " + recreateError);
                SetStartupCheck(false);
                return;
            }

            if (wanted)
            {
                string error = ApplyStartupTask(true);
                if (error == null)
                {
                    Log("Автозапуск: задачи не было — создана заново");
                }
                else
                {
                    Log("Автозапуск: создать задачу не удалось — " + error);
                    SetStartupCheck(false);
                }
                return;
            }

            string deleteError = ApplyStartupTask(false);
            Log(deleteError == null
                ? "Автозапуск: галочка снята, лишняя задача удалена"
                : "Автозапуск: задачу удалить не удалось — " + deleteError);
        }

        private void SetStartupCheck(bool value)
        {
            autostartWanted = value;
            Ui(delegate
            {
                updating = true;
                try { chkStartup.Checked = value; }
                finally { updating = false; }
                SaveSettings();
            });
        }

        private void OnStartupChanged(object sender, EventArgs e)
        {
            if (updating)
                return;
            bool enabled = chkStartup.Checked;
            autostartWanted = enabled;
            SaveSettings();
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string error = ApplyStartupTask(enabled);
                    if (!enabled)
                    {
                        Log(error == null ? "Автозапуск выключен"
                            : "Автозапуск выключен, но задача осталась: " + error);
                        return;
                    }
                    if (error == null)
                    {
                        Log("Автозапуск включён (задача проверена)");
                        return;
                    }
                    Log("Автозапуск не включился: " + error);
                    SetStartupCheck(false);
                    Ui(delegate
                    {
                        MessageBox.Show(this,
                            "Не удалось включить автозапуск.\n\n" + error
                            + "\n\nГалочка снята, чтобы не обещать лишнего.",
                            AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    });
                }
                catch (Exception ex)
                {
                    Log("Ошибка автозапуска: " + ex.Message);
                }
            });
        }

        private string NextServer(string key)
        {
            if (serverKeys.Count == 0)
                return "";
            int index = serverKeys.IndexOf(key);
            if (index < 0)
                return serverKeys[0];
            return serverKeys[(index + 1) % serverKeys.Count];
        }

        // ------------------------------------------------------------ tray / exit

        private void HideToTray()
        {
            Hide();
            if (tray != null)
                tray.ShowBalloonTip(1500, AppName,
                    "Свёрнуто в трей. Заяц сидит у норы и стережёт трафик.", ToolTipIcon.Info);
        }

        private void ShowMoreMenu(object sender, EventArgs e)
        {
            try { Directory.CreateDirectory(logsDir); } catch { }
            ContextMenuStrip menu = new ContextMenuStrip();
            StyleMenu(menu);
            menu.Items.Add("Открыть папку логов", null,
                delegate { try { Process.Start("explorer.exe", logsDir); } catch { } });
            menu.Items.Add("Перезапустить мост", null,
                delegate { OnReconnect(null, EventArgs.Empty); });
            menu.Items.Add("Открыть ProxyBridge", null, delegate { StartProxyBridge(); });
            menu.Items.Add("Свернуть в трей", null, delegate { HideToTray(); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Погладить зайца", null, delegate { PetTheBunny(); });
            menu.Items.Add("Дать зайцу морковку", null, delegate { FeedTheBunny(); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Выход", null, delegate { ExitApp(); });
            menu.Show(btnMore, new Point(0, btnMore.Height + S(2)));
        }

        private void ShowFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (exiting)
                return;
            // При выключении/перезагрузке Windows и завершении из диспетчера
            // не показываем диалог и не блокируем завершение сеанса.
            if (e.CloseReason == CloseReason.WindowsShutDown
                || e.CloseReason == CloseReason.TaskManagerClosing)
            {
                exiting = true;
                DisableSystemProxy();
                return;
            }
            e.Cancel = true;
            if (closeAction == "tray")
            {
                HideToTray();
                return;
            }
            if (closeAction == "exit")
            {
                ExitApp();
                return;
            }
            bool remember;
            string choice = AskCloseAction(out remember);
            if (remember && choice != "")
            {
                closeAction = choice;
                SaveSettings();
            }
            if (choice == "tray")
                HideToTray();
            else if (choice == "exit")
                ExitApp();
        }

        // Крестик: спросить «в трей или выйти?» и, если попросили, запомнить выбор.
        private string AskCloseAction(out bool remember)
        {
            remember = false;
            string choice = "";
            using (Form dlg = new Form())
            {
                dlg.Text = AppName;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.MinimizeBox = false;
                dlg.MaximizeBox = false;
                dlg.ShowInTaskbar = false;
                dlg.Font = Font;
                dlg.ClientSize = new Size(S(452), S(196));
                dlg.BackColor = Theme.Bg;

                Label title = new Label();
                title.SetBounds(S(18), S(16), S(416), S(26));
                title.Text = "Зайчик спрашивает";
                title.Font = F(15, FontStyle.Bold);
                title.ForeColor = Theme.Text;
                dlg.Controls.Add(title);

                Label message = new Label();
                message.SetBounds(S(18), S(46), S(416), S(52));
                message.Text = "Свернуть в трей (интернет продолжит работать) или закрыть программу?";
                message.ForeColor = Theme.Text;
                dlg.Controls.Add(message);

                CheckBox rememberBox = new CheckBox();
                rememberBox.SetBounds(S(18), S(100), S(416), S(24));
                rememberBox.Text = "Запомнить выбор и больше не спрашивать";
                rememberBox.ForeColor = Theme.Muted;
                dlg.Controls.Add(rememberBox);

                BunnyButton trayButton = new BunnyButton();
                trayButton.SetBounds(S(18), S(142), S(130), S(36));
                trayButton.Text = "В трей";
                trayButton.MakeAccent();
                trayButton.DialogResult = DialogResult.OK;
                dlg.Controls.Add(trayButton);

                BunnyButton exitButton = new BunnyButton();
                exitButton.SetBounds(S(160), S(142), S(130), S(36));
                exitButton.Text = "Выйти";
                exitButton.MakeSecondary();
                dlg.Controls.Add(exitButton);

                BunnyButton cancelButton = new BunnyButton();
                cancelButton.SetBounds(S(302), S(142), S(132), S(36));
                cancelButton.Text = "Отмена";
                cancelButton.MakeSecondary();
                cancelButton.DialogResult = DialogResult.Cancel;
                dlg.Controls.Add(cancelButton);

                dlg.AcceptButton = trayButton;
                dlg.CancelButton = cancelButton;
                exitButton.Click += delegate { choice = "exit"; dlg.DialogResult = DialogResult.OK; };
                dlg.FormClosing += delegate { if (choice == "" && dlg.DialogResult == DialogResult.OK) choice = "tray"; };

                dlg.ShowDialog(this);
                remember = rememberBox.Checked;
                if (dlg.DialogResult == DialogResult.Cancel)
                    choice = "";
            }
            return choice;
        }

        private void ExitApp()
        {
            exiting = true;
            try
            {
                if (timer != null)
                    timer.Stop();
                DisableSystemProxy();
                try { HttpGet("http://127.0.0.1:" + port + "/bunny-bridge-stop", 3000); } catch { }
                StopOwnProxyBridge();
                if (bridgeProcess != null && !bridgeProcess.HasExited)
                {
                    try { bridgeProcess.Kill(); } catch { }
                }
            }
            catch { }
            if (tray != null)
                tray.Visible = false;
            Application.Exit();
        }

        // ------------------------------------------------------------ log

        private void Log(string message)
        {
            Ui(delegate
            {
                try
                {
                    string line = DateTime.Now.ToString("HH:mm:ss") + "  " + message;
                    if (txtLog.Lines.Length > 400)
                        txtLog.Text = string.Join("\r\n", txtLog.Lines, 200, txtLog.Lines.Length - 200);
                    txtLog.AppendText(line + "\r\n");
                    Directory.CreateDirectory(logsDir);
                    try
                    {
                        FileInfo info = new FileInfo(guiLog);
                        if (info.Exists && info.Length > 2 * 1024 * 1024)
                        {
                            string old = guiLog + ".1";
                            if (File.Exists(old))
                                File.Delete(old);
                            File.Move(guiLog, old);
                        }
                    }
                    catch { }
                    File.AppendAllText(guiLog, DateTime.Now.ToString("yyyy-MM-dd ") + line + "\r\n", Encoding.UTF8);
                    try
                    {
                        File.AppendAllText(Path.Combine(Path.GetTempPath(), "BunnySwitch-gui.log"),
                            DateTime.Now.ToString("yyyy-MM-dd ") + line + "\r\n", Encoding.UTF8);
                    }
                    catch { }
                }
                catch { }
            });
        }
    }
}
