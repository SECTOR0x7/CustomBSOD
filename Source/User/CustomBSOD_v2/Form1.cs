using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Diagnostics;

namespace BsodController
{
    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCommandLineW();

        [DllImport("ntdll.dll", CharSet = CharSet.Unicode)]
        private static extern void RtlInitUnicodeString(out UNICODE_STRING DestinationString, [MarshalAs(UnmanagedType.LPWStr)] string SourceString);

        [DllImport("ntdll.dll")]
        private static extern uint NtCreateKey(out IntPtr KeyHandle, uint DesiredAccess, ref OBJECT_ATTRIBUTES ObjectAttributes, uint TitleIndex, IntPtr Class, uint CreateOptions, out uint Disposition);

        [DllImport("ntdll.dll")]
        private static extern uint NtSetValueKey(IntPtr KeyHandle, ref UNICODE_STRING ValueName, uint TitleIndex, uint Type, IntPtr Data, uint DataSize);

        [DllImport("ntdll.dll")]
        private static extern uint NtLoadDriver(ref UNICODE_STRING DriverServiceName);

        [DllImport("ntdll.dll")]
        private static extern uint NtUnloadDriver(ref UNICODE_STRING DriverServiceName);

        [DllImport("ntdll.dll")]
        private static extern uint RtlAdjustPrivilege(uint Privilege, bool Enable, bool CurrentThread, out bool Enabled);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("ntdll.dll", SetLastError = true)]
        private static extern int RtlGetVersion(ref OSVERSIONINFOW lpVersionInformation);

        private delegate bool ConsoleCtrlDelegate(uint dwCtrlType);

        [DllImport("Kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate HandlerRoutine, bool Add);

        private static ConsoleCtrlDelegate _handler;

        private static bool Handler(uint dwCtrlType)
        {
            switch (dwCtrlType)
            {
                case 0:
                case 1:
                case 2:
                    ControlDriver(_loadedDriverRegistryPath, false);
                    break;
            }
            return false;
        }
        public static int[] GetSystemVersion()
        {
            var osvi = new OSVERSIONINFOW();
            osvi.dwOSVersionInfoSize = (uint)Marshal.SizeOf(osvi);
            int status = RtlGetVersion(ref osvi);
            if (status == 0)
            {
                return new int[]
                {
                    (int)osvi.dwMajorVersion,
                    (int)osvi.dwMinorVersion,
                    (int)osvi.dwBuildNumber
                };
            }
            return new int[] { 0, 0, 0 };
        }

        public static bool IsWindowsVistaOr7()
        {
            int[] version = GetSystemVersion();
            return version.Length >= 2 && version[0] == 6 && (version[1] == 0 || version[1] == 1);
        }

        public static bool IsWindows8()
        {
            int[] version = GetSystemVersion();
            return version[0] == 6 && (version[1] == 2 || version[1] == 3);
        }

        public static bool IsWindows11NewBlueScreen()
        {
            int[] version = GetSystemVersion();
            return version.Length >= 3 && version[0] >= 10 && (version[2] > 26100 || (version[2] == 26100 && GetSystemUbr() >= 4770));
        }

        private static int GetSystemUbr()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    object value = key == null ? null : key.GetValue("UBR");
                    return value == null ? 0 : Convert.ToInt32(value, CultureInfo.InvariantCulture);
                }
            }
            catch
            {
                return 0;
            }
        }

        public static bool ForceWindows10BlueScreenEffect { get; set; }
        public static bool KeepDriverLoadedAfterExit { get; set; }

        public static bool NoDpiAware { get; private set; }
        private static string _restartArguments;

        public static void RestartWithDpiAwareness(Form owner, bool enable)
        {
            _restartArguments = enable ? string.Empty : "-NoDPIAware";
            owner.Close();
        }

        public static bool IsQrCustomizationSupported()
        {
            int[] version = GetSystemVersion();
            return version.Length >= 3 && version[0] == 10 && version[2] >= 10240 && version[2] <= 26100 && (version[2] == 26100 ? GetSystemUbr() < 4770 : true);
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct UNICODE_STRING
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct OBJECT_ATTRIBUTES
        {
            public uint Length;
            public IntPtr RootDirectory;
            public IntPtr ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor;
            public IntPtr SecurityQualityOfService;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct OSVERSIONINFOW
        {
            public uint dwOSVersionInfoSize;
            public uint dwMajorVersion;
            public uint dwMinorVersion;
            public uint dwBuildNumber;
            public uint dwPlatformId;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string szCSDVersion;
        }

        private static OBJECT_ATTRIBUTES InitializeObjectAttributes(IntPtr ObjectName, uint Attributes, IntPtr RootDirectory, IntPtr SecurityDescriptor)
        {
            OBJECT_ATTRIBUTES oa = new OBJECT_ATTRIBUTES
            {
                Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES)),
                RootDirectory = RootDirectory,
                ObjectName = ObjectName,
                Attributes = Attributes,
                SecurityDescriptor = SecurityDescriptor,
                SecurityQualityOfService = IntPtr.Zero
            };
            return oa;
        }

        private const uint KEY_ALL_ACCESS = 0xF003F;
        private const uint REG_OPTION_NON_VOLATILE = 0x00000000;
        private const uint REG_DWORD = 4;
        private const uint REG_EXPAND_SZ = 2;
        private const uint OBJ_CASE_INSENSITIVE = 0x00000040;
        private const uint SE_LOAD_DRIVER_PRIVILEGE = 10;
        private static bool CreateDriverRegistry(string serviceName, string sysPath)
        {
            string ntRegPath = $@"\Registry\Machine\SYSTEM\CurrentControlSet\Services\{serviceName}";
            RtlInitUnicodeString(out UNICODE_STRING keyName, ntRegPath);
            IntPtr pKeyName = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            Marshal.StructureToPtr(keyName, pKeyName, false);
            OBJECT_ATTRIBUTES objAttr = InitializeObjectAttributes(pKeyName, OBJ_CASE_INSENSITIVE, IntPtr.Zero, IntPtr.Zero);
            uint status = NtCreateKey(out IntPtr hKey, KEY_ALL_ACCESS, ref objAttr, 0, IntPtr.Zero, REG_OPTION_NON_VOLATILE, out uint disposition);
            Marshal.FreeHGlobal(pKeyName);
            if (status != 0) return false;
            Tuple<string, uint, uint>[] vals = new Tuple<string, uint, uint>[]
            {
                Tuple.Create("Type", REG_DWORD, 1u),
                Tuple.Create("Start", REG_DWORD, 3u),
                Tuple.Create("ErrorControl", REG_DWORD, 1u)
            };
            foreach (var v in vals)
            {
                RtlInitUnicodeString(out UNICODE_STRING valName, v.Item1);
                IntPtr pData = Marshal.AllocHGlobal(sizeof(uint));
                Marshal.WriteInt32(pData, (int)v.Item3);
                status = NtSetValueKey(hKey, ref valName, 0, v.Item2, pData, sizeof(uint));
                Marshal.FreeHGlobal(pData);
                if (status != 0)
                {
                    CloseHandle(hKey);
                    return false;
                }
            }
            string imagePath = @"\??\" + Path.GetFullPath(sysPath);
            RtlInitUnicodeString(out UNICODE_STRING valImagePath, "ImagePath");
            byte[] imagePathBytes = Encoding.Unicode.GetBytes(imagePath + "\0");
            IntPtr pImagePath = Marshal.AllocHGlobal(imagePathBytes.Length);
            Marshal.Copy(imagePathBytes, 0, pImagePath, imagePathBytes.Length);
            status = NtSetValueKey(hKey, ref valImagePath, 0, REG_EXPAND_SZ, pImagePath, (uint)imagePathBytes.Length);
            Marshal.FreeHGlobal(pImagePath);
            if (status != 0)
            {
                CloseHandle(hKey);
                return false;
            }
            CloseHandle(hKey);
            return true;
        }

        private static string _loadedDriverRegistryPath;
        internal static bool KeepDriverLoadedForHookPolicy { get; set; }
        public static uint LoadDriver()
        {
            return LoadDriver(true);
        }
        private static uint LoadDriver(bool interactive)
        {
            byte[] sysFileContent = new byte[] {
                #error Replace this line of text with the binary data from BSOD.sys
            };
            string sysPath = interactive ? "BSOD.sys" : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "BSOD.sys");
            if (interactive)
            {
                try { File.Delete(sysPath); } catch { }
                try { File.WriteAllBytes(sysPath, sysFileContent); } catch { }
            }
            else if (!File.Exists(sysPath) || !sysFileContent.SequenceEqual(File.ReadAllBytes(sysPath))) File.WriteAllBytes(sysPath, sysFileContent);
            string drvName = "CustomBSOD";
            bool registryCreated = CreateDriverRegistry(drvName, sysPath);
            if (!interactive && !registryCreated) throw new InvalidOperationException("无法创建驱动服务注册表项");
            uint privilegeStatus = RtlAdjustPrivilege(SE_LOAD_DRIVER_PRIVILEGE, true, false, out _);
            if (!interactive && privilegeStatus != 0) return privilegeStatus;
            string regPath = $@"\Registry\Machine\System\CurrentControlSet\Services\{drvName}";
            uint status = ControlDriver(regPath, true);
            _loadedDriverRegistryPath = regPath;
            if (interactive && status == 0xC0000428)
            {
                LanguageManager.Show("当前系统未打开testsigning，无法正常加载驱动！\n请打开管理员cmd并输入以下命令后重启系统:\nbcdedit /set testsigning on", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Process.Start("cmd.exe", LanguageManager.T($"/c @echo 是否执行bcdedit /set testsigning on？&@echo 按下任意键执行此命令并重启系统...&@pause>nul 2>&1&%windir%\\{(Environment.Is64BitProcess ? "System32" : "Sysnative")}\\bcdedit.exe /set testsigning on&&shutdown -r -t 0 -f||echo 设置失败！请尝试手动设置&pause>nul 2>&1"));
                Environment.Exit(1);
            }
            return status;
        }

        private static uint ControlDriver(string registryPath, bool load)
        {
            if (!load && KeepDriverLoadedAfterExit) return 0;
            IntPtr buffer = Marshal.StringToHGlobalUni(registryPath);
            try
            {
                var name = new UNICODE_STRING
                {
                    Length = checked((ushort)(registryPath.Length * 2)),
                    MaximumLength = checked((ushort)((registryPath.Length + 1) * 2)),
                    Buffer = buffer
                };
                return load ? NtLoadDriver(ref name) : NtUnloadDriver(ref name);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static readonly Regex CliArgument = new Regex(@"\G(?:(?<unload>(?i:Unload|""Unload""))|""(?<command>(?:[^""\\]|\\.)*)"")(?=[ \t]|\z)", RegexOptions.CultureInvariant);
        private static bool IsCliSeparator(char value)
        {
            return value == ' ' || value == '\t';
        }

        private static void SkipCliSeparators(string commandLine, ref int position)
        {
            while (position < commandLine.Length && IsCliSeparator(commandLine[position])) position++;
        }

        private static void SkipStartupArgument(string commandLine, ref int position, bool executable)
        {
            bool quoted = false;
            int backslashes = 0;
            while (position < commandLine.Length)
            {
                char value = commandLine[position];
                if (!quoted && IsCliSeparator(value)) break;

                if (value == '"' && (executable || backslashes % 2 == 0))
                {
                    if (!executable && quoted && position + 1 < commandLine.Length && commandLine[position + 1] == '"') position++;
                    else quoted = !quoted;
                }
                backslashes = value == '\\' ? backslashes + 1 : 0;
                position++;
            }
            SkipCliSeparators(commandLine, ref position);
        }

        private static List<string> ParseCliCommands(string commandLine, int cliIndex, out bool unload)
        {
            int position = 0;
            for (int index = -1; index <= cliIndex; index++) SkipStartupArgument(commandLine, ref position, index == -1);
            var commands = new List<string>();
            unload = false;
            while (position < commandLine.Length)
            {
                Match argument = CliArgument.Match(commandLine, position);
                if (argument.Groups["unload"].Success) unload = true;
                else commands.Add(argument.Groups["command"].Value.Replace("\\\"", "\""));
                position += argument.Length;
                SkipCliSeparators(commandLine, ref position);
            }

            return commands;
        }

        private static int RunCli(int cliIndex)
        {
            try
            {
                string commandLine = Marshal.PtrToStringUni(GetCommandLineW());
                List<string> commands = ParseCliCommands(commandLine, cliIndex, out bool unload);
                uint status = LoadDriver(false);
                const uint StatusImageAlreadyLoaded = 0xC000010E;
                if (status != 0 && status != StatusImageAlreadyLoaded)
                {
                    Console.Error.WriteLine("Failed to load the driver (NTSTATUS 0x{0:X8})", status);
                    return 1;
                }
                var client = new DeviceClient();
                int exitCode = 0;
                for (int index = 0; index < commands.Count; index++)
                {
                    try { client.Send(commands[index]); }
                    catch (Win32Exception ex)
                    {
                        Console.Error.WriteLine("Failed to send command {0}: {1}", index + 1, ex.Message);
                        exitCode = 1;
                    }
                }
                if (unload)
                {
                    status = ControlDriver(_loadedDriverRegistryPath, false);
                    if (status != 0)
                    {
                        Console.Error.WriteLine("Failed to unload the driver (NTSTATUS 0x{0:X8})", status);
                        exitCode = 1;
                    }
                }

                return exitCode;
            }
            catch (FormatException ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 2;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
        }

        [STAThread]
        private static void Main(string[] args)
        {
            int cliIndex = Array.FindIndex(args, arg => string.Equals(arg, "-CLI", StringComparison.OrdinalIgnoreCase));
            if (cliIndex >= 0)
            {
                Environment.ExitCode = RunCli(cliIndex);
                return;
            }
            Console.Title = "CustomBSOD Debug Window";
            _handler = Handler;
            SetConsoleCtrlHandler(_handler, true);
            NoDpiAware = Array.Exists(args, arg => string.Equals(arg, "-NoDPIAware", StringComparison.OrdinalIgnoreCase));
            if (!NoDpiAware) SetProcessDPIAware();
            Console.WriteLine("Initializing Language Settings...");
            LanguageManager.LoadSavedLanguage();
            Console.WriteLine("Successfully");
            new DeviceClient().StartDebugLogPump();
            Console.WriteLine("Initializing Driver...");
            uint status = LoadDriver();
            if (status == 0) Console.WriteLine("Successfully");
            else Console.Error.WriteLine("Failed to load the driver (NTSTATUS 0x{0:X8})", status);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            ControlDriver(_loadedDriverRegistryPath, false);
            if (_restartArguments != null)
            {
                try
                {
                    Process.Start(new ProcessStartInfo(Application.ExecutablePath, _restartArguments) { WorkingDirectory = Application.StartupPath, UseShellExecute = true });
                }
                catch (Exception ex)
                {
                    LanguageManager.Show("重启程序失败：" + ex.Message, "重启失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }
    }

    internal static class LanguageManager
    {
        private sealed class TextState
        {
            public string Original;
            public Font Font;
            public bool AutoSize;
        }

        private static readonly Dictionary<Control, TextState> Labels = new Dictionary<Control, TextState>();
        private static readonly HashSet<Control> NoFit = new HashSet<Control>();

        public static void ExcludeFit(Control control) { if (control != null) NoFit.Add(control); }
        private static readonly Dictionary<ComboBox, string[]> ComboItems = new Dictionary<ComboBox, string[]>();
        private static readonly Dictionary<Control, string> ExampleInputs = new Dictionary<Control, string>();
        private static readonly HashSet<Control> Bound = new HashSet<Control>();
        private static bool _changing;
        private static bool _english;
        public static bool IsEnglish { get { return _english; } }

        public static void LoadSavedLanguage()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\CustomBSOD")) _english = key != null && string.Equals(key.GetValue("Language") as string, "en", StringComparison.OrdinalIgnoreCase);
            }
            catch { _english = false; }
        }

        public static void SetEnglish(bool english)
        {
            _english = english;
            try
            {
                using (Microsoft.Win32.RegistryKey key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\CustomBSOD")) if (key != null) key.SetValue("Language", english ? "en" : "zh-CN", Microsoft.Win32.RegistryValueKind.String);
            }
            catch { }
        }

        private static bool HasChinese(string value)
        {
            if (string.IsNullOrEmpty(value)) return false;
            foreach (char ch in value) if ((ch >= '\u3400' && ch <= '\u9fff') || (ch >= '\uf900' && ch <= '\ufaff')) return true;
            return false;
        }

        private static readonly Dictionary<string, string> Translations = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            { "DPI感知", "DPI Awareness" },
            { "通过禁用DPI感知，让一些显示不正常的机器能正常显示界面", "Disable DPI awareness to fix display problems on some PCs." },
            { "禁用DPI感知并重启程序", "Disable DPI awareness and restart" },
            { "启用DPI感知，获得更好的界面体验，若你的电脑开启DPI感知后无法正常显示界面，请不要启用", "Enable DPI awareness for sharper UI. Leave it off if your PC cannot display the interface correctly." },
            { "启用DPI感知并重启程序", "Enable DPI awareness and restart" },
            { "语言 / Language", "Language / 语言" },
            { "切换界面语言，立即生效", "Changes the interface language immediately." },
            { "重启程序失败：", "Failed to restart the program: " },
            { "重启失败", "Restart Failed" },
            { "自定义蓝屏", "Custom BSOD" },
            { "CustomBSOD —— 让你自定义你的蓝屏！", "CustomBSOD — Make the blue screen your own!" },
            { "首页", "Home" },
            { "连接内核驱动并选择需要发送的控制命令", "Connect to the kernel driver and choose commands to send." },
            { "驱动连接", "Driver Connection" },
            { "控制程序通过 \\\\.\\BSOD 发送命令，需要管理员权限", "Commands are sent through \\\\.\\BSOD; administrator access is required." },
            { "检测设备", "Check Device" },
            { "尝试重连设备", "Reconnect Device" },
            { "尚未检测", "Not checked" },
            { "驱动已连接", "Driver connected" },
            { "设备不可用", "Device unavailable" },
            { "设备检测", "Device Check" },
            { "已成功打开 ", "Successfully opened " },
            { "无法访问 ", "Cannot access " },
            { "无法连接驱动", "Cannot Connect to Driver" },
            { "终止代码与失败的操作", "Stop Code / What Failed" },
            { "自定义蓝屏中显示的终止代码和失败的操作文本", "Customize the stop code and failing operation shown on the BSOD." },
            { "终止代码", "Stop Code" },
            { "失败的操作", "What Failed" },
            { "应用终止代码", "Apply Stop Code" },
            { "应用失败的操作", "Apply Failure" },
            { "终止代码已设置", "Stop code applied" },
            { "失败的操作已设置", "Failed operation applied" },
            { "终止代码预览", "Stop Code Preview" },
            { "失败的操作预览", "Failed Operation Preview" },
            { "修改蓝屏颜色", "BSOD Colors" },
            { "颜色", "Colors" },
            { "Windows 7 VGA 蓝屏配色", "Windows 7 VGA blue-screen palette" },
            { "使用调色板或直接输入 8 位 ARGB 十六进制值", "Pick colors or enter 8-digit ARGB hex values." },
            { "背景颜色", "Background Color" },
            { "文字颜色", "Text Colors" },
            { "背景色", "Background" },
            { "前景色", "Foreground" },
            { "屏幕背景色", "Screen Background" },
            { "文字配色", "Text Colors" },
            { "屏幕背景 ARGB", "Screen background ARGB" },
            { "文字背景 ARGB", "Text background ARGB" },
            { "文字前景 ARGB", "Text foreground ARGB" },
            { "背景色 ARGB", "Background ARGB" },
            { "应用背景色", "Apply Background" },
            { "应用文字颜色", "Apply Text Colors" },
            { "背景色已设置", "Background color applied" },
            { "文字颜色已设置", "Text colors applied" },
            { "背景颜色预览", "Background Preview" },
            { "文字颜色预览", "Text Color Preview" },
            { "Windows 7 修改颜色", "Windows 7 Color Settings" },
            { "引用 Win7 配色", "Apply" },
            { "Windows 7 配色预览", "Windows 7 Palette Preview" },
            { "Windows 7 配色回调已注册", "Windows 7 color callback registered" },
            { "调色", "Color..." },
            { "替换蓝屏文本", "Replace BSOD Text" },
            { "替换文本", "Replace Text" },
            { "ChangeText 替换蓝屏文本", "ChangeText — Replace BSOD Text" },
            { "配置蓝屏显示文本；可设置 1–100 条", "Configure 1–100 lines of BSOD text." },
            { "应用全部替换文本", "Apply All Text" },
            { "替换文本配置已设置\n", "Text replacements applied\n" },
            { "替换文本预览", "Text Replacement Preview" },
            { "显示字符串", "Display Text" },
            { "显示字符串/图片", "DisplayString / Image" },
            { "显示字符串/图片预览", "Text / Image Preview" },
            { "每一条都可以保留为文字，或转换成自定义图片画布", "Each entry can be text or a custom image canvas." },
            { "默认 5 条，最多 100 条，可将任意一条转换为图片", "5 entries by default, up to 100; convert any entry to an image." },
            { "发送全部内容", "Send All Entries" },
            { "DisplayString 配置已发送", "DisplayString settings sent" },
            { "DisplayString / DisplayImage 配置已发送", "DisplayString / DisplayImage settings sent" },
            { "Windows 7 DisplayString 配置已发送", "Windows 7 DisplayString settings sent" },
            { "VGA 显示字符串", "VGA DisplayString" },
            { "VGA 显示字符串预览", "VGA DisplayString Preview" },
            { "显示字符串预览", "Display Text Preview" },
            { "背景左", "Background L" },
            { "背景上", "Background T" },
            { "背景右", "Background R" },
            { "背景下", "Background B" },
            { "任意 RGB", "Custom RGB" },
            { "VGA 16 色", "VGA 16 Colors" },
            { "16 色", "16 Colors" },
            { "索引", "Index" },
            { "背景 ARGB", "Background ARGB" },
            { "文字 ARGB", "Text ARGB" },
            { "选择「任意 RGB」的条目使用以下颜色（整个命令只能设置一次）", "Entries set to 'Custom RGB' use the colors below (set only once per command)." },
            { "选择「任意 RGB」的条目使用以下颜色", "Entries set to 'Custom RGB' use the colors below." },
            { "任意 RGB 颜色只能设置一次。", "Custom RGB colors can only be set once." },
            { "Win7 16 色调色板", "Windows 7 16-Color Palette" },
            { "DisplayString 颜色参数 0–F 对应以下 16 色", "DisplayString color 0–F maps to the 16 colors below." },
            { "VGA 调色板", "VGA Palette" },
            { "VGA 颜色参数 0–F 对应以下 16 色", "VGA color 0–F maps to the 16 colors below." },
            { "黑色", "Black" },
            { "深红色", "Dark Red" },
            { "深绿色", "Dark Green" },
            { "棕色", "Brown" },
            { "深蓝色", "Dark Blue" },
            { "深紫色", "Dark Magenta" },
            { "深青色", "Dark Cyan" },
            { "深灰色", "Dark Gray" },
            { "浅灰色", "Light Gray" },
            { "红色", "Red" },
            { "绿色", "Green" },
            { "黄色", "Yellow" },
            { "蓝色", "Blue" },
            { "品红色", "Magenta" },
            { "青色", "Cyan" },
            { "浅蓝色", "Light Blue" },
            { "浅绿色", "Light Green" },
            { "浅青色", "Light Cyan" },
            { "浅红色", "Light Red" },
            { "浅品红色", "Light Magenta" },
            { "白色", "White" },
            { "条目类型", "Entry Type" },
            { "延迟", "Delay" },
            { "区域左", "Scroll L" },
            { "区域上", "Scroll T" },
            { "区域右", "Scroll R" },
            { "区域下", "Scroll B" },
            { "滚屏区域左", "Scroll area L" },
            { "滚屏区域上", "Scroll area T" },
            { "滚屏区域右", "Scroll area R" },
            { "滚屏区域下", "Scroll area B" },
            { "绘制所有东西前清屏", "Clear screen before drawing" },
            { "循环显示所有配置", "Loop through all entries" },
            { "绘制前清屏", "Clear before drawing" },
            { "清屏背景", "Clear color" },
            { "清屏背景 ARGB", "Clear-screen ARGB" },
            { "文本", "Text" },
            { "文本（不能包含双引号）", "Text (no double quotes)" },
            { "文本（双引号将自动转义）", "Text (double quotes are auto-escaped)" },
            { "屏幕模式", "Screen Mode" },
            { "启用闪烁", "Enable\nblinking" },
            { "彩色", "Rainbow\nMode" },
            { "警告: 闪烁和 8–F 的 16 色亮背景互不兼容!", "Warning: blinking and bright 8–F backgrounds cannot be combined!" },
            { "背景色（0–F）", "Background (0–F)" },
            { "前景色（0–F）", "Foreground (0–F)" },
            { "转为图片", "Image Mode" },
            { "转为文字", "Text Mode" },
            { "转为延迟", "Delay Mode" },
            { "将在上一条命令执行完后延迟", "After the previous command, wait " },
            { "毫秒后执行下一条命令", " ms before the next command" },
            { "宽", "Width" },
            { "高", "Height" },
            { "X 坐标", "X Position" },
            { "Y 坐标", "Y Position" },
            { "粗细", "Thickness" },
            { "字号", "Font Size" },
            { "缩放", "Zoom" },
            { "缩放倍数", "Zoom Factor" },
            { "选择", "Select" },
            { "画笔", "Brush" },
            { "橡皮", "Eraser" },
            { "填充", "Fill" },
            { "直线", "Line" },
            { "矩形", "Rectangle" },
            { "椭圆", "Ellipse" },
            { "文字", "Text" },
            { "导入图像", "Import" },
            { "撤销", "Undo" },
            { "重做", "Redo" },
            { "清空", "Clear" },
            { "复制", "Copy" },
            { "粘贴", "Paste" },
            { "当前工具：画笔", "Current tool: Brush" },
            { "当前工具：", "Current tool: " },
            { "重建画布", "Rebuild" },
            { "预览", "Preview" },
            { "预览已修改的所有配置", "Preview All Changes" },
            { "预览效果可能与实际效果不同", "Preview may differ from the actual result" },
            { " — 预览效果可能与实际效果不同 (按下Esc 退出)", " — Preview may differ from reality (Esc to exit)" },
            { "无法生成预览", "Cannot Create Preview" },
            { "全部设置预览", "All Settings Preview" },
            { "修改二维码", "Edit QR Code" },
            { "将二维码改成自定义的图像", "Replace the QR code with a custom image." },
            { "二维码画板", "QR Code Canvas" },
            { "二维码图像", "QR Code Image" },
            { "宽（行数）", "Width(row)" },
            { "长（列数）", "Length(col)" },
            { "应用二维码", "Apply QR" },
            { "二维码图像已应用", "QR image applied" },
            { "未能从驱动读取有效的画布尺寸", "Could not read valid canvas dimensions from the driver." },
            { "等待从驱动读取 H × W", "Waiting for driver H × W" },
            { "有效：", "Valid: " },
            { "无效：", "Invalid: " },
            { "导入图像到二维码画板", "Import Image to QR Canvas" },
            { "导入图像到 DisplayImage 画布", "Import Image to DisplayImage Canvas" },
            { "图像文件|*.png;*.jpg;*.jpeg;*.bmp;*.gif|所有文件|*.*", "Image files|*.png;*.jpg;*.jpeg;*.bmp;*.gif|All files|*.*" },
            { "尺寸不可用", "Dimensions Unavailable" },
            { "尺寸无效", "Invalid Dimensions" },
            { "无法导入图像", "Cannot Import Image" },
            { "无法复制图像", "Cannot Copy Image" },
            { "无法粘贴图像", "Cannot Paste Image" },
            { "无法应用二维码", "Cannot Apply QR Image" },
            { "二维码画板无效或尚未读取到驱动尺寸。", "QR canvas is invalid or driver dimensions are not available." },
            { "二维码尺寸已变更。请重新读取画板图像并更新相应步骤。", "QR dimensions changed. Reload the canvas image and update the affected steps." },
            { "尚未从驱动读取 GP_RECT_DESC，无法确定二维码画布像素数", "GP_RECT_DESC has not been read from the driver; cannot determine QR canvas pixel count." },
            { "宽 × 长必须等于驱动返回的 H × W\n\nH × W：", "Width × length must match the driver's H × W.\n\nH × W: " },
            { "\n要求像素数：", "\nRequired pixels: " },
            { "\nARGB 像素数：", "\nARGB pixels: " },
            { "画布尺寸必须大于 0", "Canvas dimensions must be greater than zero." },
            { "画布数据项数量不等于驱动返回的 H × W", "The canvas pixel count does not match the driver's H × W." },
            { "图片画布尺寸与像素数据不一致", "Image canvas dimensions do not match the pixel data." },
            { "图片宽和高必须大于 0", "Image width and height must be greater than zero." },
            { "是否应用当前二维码图像？\n\n宽 × 长：", "Apply the current QR image?\n\nWidth × length: " },
            { "是否发送当前配置？\n命令长度:", "Send these settings?\nCommand length: " },
            { "像素", "pixels" },
            { " 像素", " pixels" },
            { " 字符", " characters" },
            { "第 ", "Entry " },
            { " 条的延迟毫秒数不能为空。", ": delay (ms) must not be empty." },
            { "Windows 7 彩色蓝屏", "Windows 7 Rainbow BSOD" },
            { "Windows 7 彩色蓝屏预览", "Windows 7 Rainbow Preview" },
            { "Windows 7 蓝屏回调已注册", "Windows 7 BSOD callback registered" },
            { "R7 注册蓝屏回调，让 Windows 7 实现彩色蓝屏", "R7 registers a callback to enable colorful Windows 7 BSODs." },
            { "特效与触发", "Effects & Trigger" },
            { "彩色蓝屏、手动触发和工具", "Rainbow BSOD effects, manual triggers, and tools." },
            { "彩色蓝屏", "Rainbow BSOD" },
            { "彩色蓝屏预览", "Rainbow BSOD Preview" },
            { "彩虹蓝屏", "Rainbow BSOD" },
            { "驱动将反复调用蓝屏绘制函数来达到彩色蓝屏", "The driver repeatedly redraws the BSOD for rainbow colors." },
            { "启动动态彩虹", "Start Rainbow" },
            { "注册", "Register" },
            { "主动 BugCheck", "Trigger BugCheck" },
            { "立即触发蓝屏", "Trigger a BSOD immediately" },
            { "触发蓝屏", "Trigger BSOD" },
            { "触发蓝屏前可刷新磁盘写入缓存，降低数据丢失风险", "Flush disk write caches before a BSOD to reduce data loss." },
            { "如果你看到了这条消息，说明驱动运行失败了", "If you see this message, the driver failed to run." },
            { "蓝屏版本效果", "BSOD Style" },
{ "在当前新版蓝屏和 Windows 10 旧版蓝屏效果之间切换", "Switch between the new BSOD and the classic Windows 10 style." },
            { "切换为新版本蓝屏效果", "Use New BSOD Style" },
            { "切换为老版本蓝屏效果", "Use Classic BSOD Style" },
{ "已切换为新版本蓝屏效果", "Switched to the new BSOD style" },
            { "已切换为老版本蓝屏效果", "Switched to the classic BSOD style" },
            { "工具", "Tools" },
            { "卸载所有钩子", "Remove All Hooks" },
            { "卸载钩子命令已发送", "Remove-hooks command sent" },
            { "刷新所有磁盘", "Flush All Disks" },
            { "刷新磁盘命令已发送", "Disk-flush command sent" },
            { "卸载驱动设置", "Driver Unload Settings" },
            { "开启时关闭窗口自动恢复所有钩子，关闭时不恢复钩子，即使驱动卸载钩子仍能生效", "On: restore all hooks on exit. Off: leave hooks active even after unloading the driver." },
            { "卸载驱动时恢复所有钩子", "Restore all hook when unloading" },
            { "关闭程序后不卸载驱动", "Keep the driver loaded after exit" },
            { "应用卸载设置", "Apply Settings" },
            { "已设置关闭程序后不卸载驱动。", "The driver will stay loaded after the program exits." },
            { "已设置关闭程序后卸载驱动。", "The driver will be unloaded after the program exits." },
            { "蓝屏回调", "BSOD Callback" },
            { "选择蓝屏出现时要应用的外观设置，步骤将从上到下执行。", "Choose appearance changes to apply on a BSOD, in top-to-bottom order." },
            { "执行顺序", "Execution Order" },
            { "步骤设置", "Step Settings" },
            { "上移", "Up" },
            { "下移", "Down" },
            { "删除", "Delete" },
            { "添加步骤", "Add Step" },
            { "更新选中步骤", "Update Step" },
            { "预览外观", "Preview Style" },
            { "注册回调", "Register Callback" },
            { "蓝屏回调设置", "BSOD Callback Settings" },
            { "蓝屏回调外观预览", "BSOD Callback Preview" },
            { "要显示的终止代码", "Stop code to display" },
            { "要显示的文件名或说明", "Filename or description to display" },
            { "在下方画板绘制，添加步骤时将自动使用当前画板内容。", "Draw on the canvas below; its contents will be used when adding a step." },
            { "已记录 ", "Saved " },
            { "，添加步骤时将自动使用当前画板内容。", "; the saved canvas will be used when adding a step." },
            { "请先删除彩虹蓝屏，再添加步骤。", "Remove the rainbow BSOD step before adding another." },
            { "彩虹蓝屏固定为最后一步。", "The rainbow BSOD step must be last." },
            { "请先删除显示字符串/图片步骤，再添加新步骤。", "Remove the Display String/Image step before adding another." },
            { "请先在「特效与触发」切换到支持二维码的蓝屏样式。", "Select a QR-compatible BSOD style under Effects & Trigger first." },
            { "请填写要显示的文本。", "Enter the text to display." },
            { "文本转为驱动编码后包含双引号或空字符。", "Encoded text contains a double quote or a null character." },
            { "未知的蓝屏回调步骤。", "Unknown BSOD callback step." },
            { " 条文本", " text entries" },
            { "填充方式", "Fill Mode" },
            { "顺序替换 (不足则保留原文)", "Sequential (keep originals)" },
            { "重复最后一条 (不足则重复最后一条)", "Repeat last (fill gaps)" },
            { "循环使用全部 (不足则循环使用字符串列表)", "Cycle all replacement texts" },
            { "固定位置 (一条原始文本固定对应一条字符串) (彩虹蓝屏推荐使用此模式)", "Fixed mapping (rainbow BSOD recommends using this mode)" },
            { "固定位置 (一条原始文本固定对应一条字符串) (彩虹蓝屏专用)", "Fixed mapping (one original text per string) (For Rainbow BSOD use)" },
            { "固定位置 (一条原始文本固定对应一条字符串)", "Fixed mapping (one original text per string)" },
            { "跳过包含 % 的原始字符串", "Skip original strings containing %" },
            { "Windows 7 仅支持不含 NUL 的 ASCII 文本，单条文本不能超过 32760 个字符。", "Windows 7 supports only ASCII text without NUL characters, up to 32760 characters per entry." },
            { "固定位置模式下，预览文本可能与真实替换的文本不一致。", "Fixed mapping: preview text may differ from the actual replacement." },
            { "渲染速度: ", "Rendering speed: " },
            { "已达到最快渲染速度", "Maximum rendering speed reached" },
            { "渲染速度提示", "Rendering Speed Tip" },
            { "Windows 8 至少需要 8 条文本才能使用渲染速度", "Windows 8: at least 8 texts needed for rendering speed" },
            { "Windows 10 至少需要 10 条文本才能使用渲染速度", "Windows 10: at least 10 texts needed for rendering speed" },
            { "Windows 11 至少需要 10 条文本才能使用渲染速度", "Windows 11: at least 10 texts needed for rendering speed" },
            { "Windows 11 新版至少需要 4 条文本才能使用渲染速度", "New Windows 11 BSOD: at least 4 texts needed for rendering speed" },
            { "自定义文本 ", "Custom Text " },
            { "(终止代码整行)", "(full stop-code line)" },
            { "(失败的操作整行)", "(full what-failed line)" },
            { "(对应百分比)", "(progress percentage)" },
            { "(对于百分比)", "(progress percentage)" },
            { "(对应蓝屏终止代码)", "(BSOD stop code)" },
            { "(对应失败的操作的驱动)", "(failing driver)" },
            { "(完成 ", "(complete " },
            { "(完成", "(complete" },
            { "0% 完成", "0% complete" },
            { "% 完成", "% complete" },
            { "（完成 0%）", " (0% complete)" },
            { "你的电脑遇到问题，需要重新启动", "Your PC ran into a problem and needs to restart." },
            { "你的电脑遇到问题，需要重新启动。", "Your PC ran into a problem and needs to restart." },
            { "你的电脑遇到问题，需要重启。", "Your PC ran into a problem and needs to restart." },
            { "你的设备遇到问题，需要重启。", "Your device ran into a problem and needs to restart." },
            { "我们只收集某些错误信息，然后为你重新启动", "We're just collecting some error info, and then we'll restart for you." },
            { "我们只收集某些错误信息，然后为你重新启动。", "We're just collecting some error info, and then we'll restart for you." },
            { "我们只收集某些错误信息，然后你可以重新启动。", "We're just collecting some error info, and then you can restart." },
            { "如果你想了解更多信息，则可以稍后在线搜索此错误:", "If you'd like to know more, you can search online later for this error:" },
            { "如果你想了解更多信息，则可以稍后在线搜索此错误: ", "If you'd like to know more, you can search online later for this error: " },
            { "有关此问题的详细信息和可能的解决方法，请访问:", "For more information about this issue and possible fixes, visit " },
            { "有关此问题的详细信息和可能的解决方法，请访问 https://www.windows.com/stopcode", "For more information about this issue and possible fixes, visit https://www.windows.com/stopcode" },
            { "如果致电支持人员，请向他们提供以下信息:", "If you call a support person, give them this info:" },
            { "终止代码:", "Stop code:" },
            { "终止代码: ", "Stop code: " },
            { "失败的操作:", "What failed:" },
            { "失败的操作: ", "What failed: " },
            { "手动发送命令", "Send Raw Command" },
            { "输入原始命令字符串并发送", "Enter and send a raw command string." },
            { "发送命令", "Send Command" },
            { "请输入命令", "Enter a command." },
            { "是否发送以下命令？\n", "Send the following commands?\n" },
            { "是否发送此条命令？\n{preview}", "Send this command?\n{preview}" },
            { "是否发送此条命令？", "Send this command?" },
            { "确认", "Confirm" },
            { "确认应用", "Confirm Apply" },
            { "命令已发送", "Command Sent" },
            { "命令发送失败", "Command Failed" },
            { "发送失败", "Send failed" },
            { "应用成功", "Applied Successfully" },
            { "应用失败", "Apply Failed" },
            { "提示", "Notice" },
            { "错误", "Error" },
            { "文本不能包含 NUL 字符", "Text cannot contain a NUL character." },
            { "驱动协议不支持字符串中的双引号", "The driver protocol does not support double quotes in strings." },
            { "命令不能为空", "Command cannot be empty." },
            { "固定位置模式的文本不能含 NUL，单条文本不能超过 8188 个 UTF-16 字符。", "Fixed-mode text cannot contain NUL and must not exceed 8,188 UTF-16 characters per entry." },
            { "文本格式无效", "Invalid Text Format" },
            { "字符串配置无效", "Invalid Text Settings" },
            { "当前条目不是图片模式", "This entry is not in image mode." },
            { "当前同时启用了闪烁和 8–F 亮色背景Windows 7 文本模式中两者不能同时生效\n\n仍要按当前参数发送吗？", "Blinking and bright 8–F backgrounds are both enabled, but cannot work together in Windows 7 text mode.\n\nSend these settings anyway?" },
            { "闪烁与亮色背景不兼容", "Blinking Conflicts with Bright Background" },
            { "图片会在文字之后绘制\n\n勾选“绘制前清屏”会先清除屏幕，因此之前绘制的文字也会被清除\n仍要勾选吗？", "Images are drawn after text.\n\n'Clear before drawing' also erases previously drawn text.\nKeep this option enabled?" },
            { "确认图片清屏", "Confirm Clear Before Image" },
            { "勾选「跳过包含 % 的原始字符串」会导致渲染速度变得很慢，增加渲染数量也无法提升速度。\n如果需要更快的渲染速度，请取消勾选该选项。", "Skipping original strings containing % makes rendering much slower. Increasing the render count will not help.\nTo improve speed, disable this option." },
            { "\n……（命令过长，已省略其余 ", "\n... (command too long; omitted the remaining " },
            { " 个字符）", " characters)" },
            { "驱动返回了错误的 H 和 W (H 或 W 不大于 0)", "Driver returned invalid H and W (one or both are zero)." },
            { "驱动返回的 H({description.H}) 或 W({description.W}) 超出画布支持范围", "Driver H({description.H}) or W({description.W}) exceeds the canvas limits." },
            { "驱动返回的 H(", "Driver returned H(" },
            { ") 或 W(", ") or W(" },
            { ") 超出画布支持范围", ") exceeds the canvas limits." },
            { "驱动返回的 H × W 超出画布支持范围", "Driver H × W exceeds the canvas limits." },
            { "WriteFile 写入设备失败", "WriteFile failed to write to the device." },
            { "ReadFile 读取 GP_RECT_DESC 失败", "ReadFile failed to read GP_RECT_DESC." },
            { "ReadFile 返回的 GP_RECT_DESC 数据不完整", "ReadFile returned incomplete GP_RECT_DESC data." },
            { "CreateFileW 无法打开设备 ", "CreateFileW cannot open device " },
            { "当前系统未打开testsigning，无法正常加载驱动！\n请打开管理员cmd并输入以下命令后重启系统:\nbcdedit /set testsigning on", "Test-signing mode is disabled, so the driver cannot load.\nOpen an elevated Command Prompt, run the following command, then restart Windows:\nbcdedit /set testsigning on" },
            { "是否执行bcdedit /set testsigning on？", "Run bcdedit /set testsigning on?" },
            { "按下任意键执行此命令并重启系统...", "Press any key to run the command and restart Windows..." },
            { "设置失败！请尝试手动设置", "Setup failed. Try running the command manually." }
        };

        private static readonly List<KeyValuePair<string, string>> ReplacementOrder = BuildReplacementOrder();

        private static List<KeyValuePair<string, string>> BuildReplacementOrder()
        {
            List<KeyValuePair<string, string>> items = new List<KeyValuePair<string, string>>(Translations);
            items.Sort((a, b) => b.Key.Length.CompareTo(a.Key.Length));
            return items;
        }

        public static string T(string text)
        {
            return _english ? ToEnglish(text) : text;
        }

        private static string ToEnglish(string text)
        {
            if (!HasChinese(text)) return text;
            string result;
            if (Translations.TryGetValue(text, out result)) return result;
            result = text;
            foreach (KeyValuePair<string, string> pair in ReplacementOrder) if (result.IndexOf(pair.Key, StringComparison.Ordinal) >= 0) result = result.Replace(pair.Key, pair.Value);
            return result;
        }

        public static DialogResult Show(string message, string caption)
        {
            return MessageBox.Show(T(message), T(caption));
        }

        public static DialogResult Show(string message, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            return MessageBox.Show(T(message), T(caption), buttons, icon);
        }

        public static DialogResult Show(IWin32Window owner, string message, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            return MessageBox.Show(owner, T(message), T(caption), buttons, icon);
        }

        public static void Attach(Control root)
        {
            if (root == null || !Bound.Add(root)) return;
            TextBoxBase textBox = root as TextBoxBase;
            if (textBox != null)
            {
                if (HasChinese(textBox.Text) && ToEnglish(textBox.Text) != textBox.Text) ExampleInputs[root] = textBox.Text;
            }
            else if (!(root is ComboBox) && !(root is ListBox) && !(root is NumericUpDown))
            {
                Labels.Add(root, new TextState { Original = root.Text, Font = root.Font, AutoSize = root is Label ? ((Label)root).AutoSize : (root is CheckBox && ((CheckBox)root).AutoSize) });
                root.TextChanged += OnControlTextChanged;
            }
            ComboBox combo = root as ComboBox;
            if (combo != null && !string.Equals(combo.Tag as string, "LanguageSwitcher", StringComparison.Ordinal))
            {
                string[] originals = new string[combo.Items.Count];
                bool hasStrings = false;
                for (int i = 0; i < combo.Items.Count; i++)
                {
                    originals[i] = combo.Items[i] as string;
                    if (HasChinese(originals[i])) hasStrings = true;
                }
                if (hasStrings) ComboItems[combo] = originals;
            }
            root.ControlAdded += delegate (object sender, ControlEventArgs e) { Attach(e.Control); };
            root.Disposed += delegate
            {
                Bound.Remove(root);
                Labels.Remove(root);
                ExampleInputs.Remove(root);
                if (combo != null) ComboItems.Remove(combo);
            };
            foreach (Control child in root.Controls) Attach(child);
            ApplySingle(root);
        }

        private static void OnControlTextChanged(object sender, EventArgs args)
        {
            if (_changing) return;
            Control control = (Control)sender;
            TextState state;
            if (Labels.TryGetValue(control, out state))
            {
                state.Original = control.Text;
                ApplySingle(control);
            }
        }

        public static void Refresh(Control root)
        {
            if (root == null) return;
            ApplySingle(root);
            foreach (Control child in root.Controls) Refresh(child);
            BugCheckCallbackPage callbackPage = root as BugCheckCallbackPage;
            if (callbackPage != null) callbackPage.RefreshActionLabels();
            ListBox list = root as ListBox;
            if (list != null && list.Items.Count > 0)
            {
                int selected = list.SelectedIndex;
                list.BeginUpdate();
                try
                {
                    for (int i = 0; i < list.Items.Count; i++) list.Items[i] = list.Items[i];
                    if (list.SelectedIndex != selected) list.SelectedIndex = selected;
                }
                finally { list.EndUpdate(); }
                list.Invalidate();
            }
        }

        private static void ApplySingle(Control control)
        {
            if (_changing || control.IsDisposed) return;
            TextState state;
            if (Labels.TryGetValue(control, out state))
            {
                _changing = true;
                try
                {
                    string translated = _english ? T(state.Original) : state.Original;
                    if (control.Text != translated) control.Text = translated;
                    if (!NoFit.Contains(control)) FitText(control, state);
                }
                finally { _changing = false; }
            }
            string sample;
            TextBoxBase textBox = control as TextBoxBase;
            if (textBox != null && !textBox.Modified && ExampleInputs.TryGetValue(control, out sample))
            {
                string translated = _english ? T(sample) : sample;
                if (textBox.Text == sample || textBox.Text == ToEnglish(sample))
                    if (textBox.Text != translated) { textBox.Text = translated; textBox.Modified = false; }
            }
            ComboBox combo = control as ComboBox;
            string[] originalItems;
            if (combo != null && ComboItems.TryGetValue(combo, out originalItems) && combo.Items.Count == originalItems.Length)
            {
                combo.BeginUpdate();
                try
                {
                    for (int i = 0; i < originalItems.Length; i++)
                    {
                        if (originalItems[i] == null) continue;
                        string newText = _english ? T(originalItems[i]) : originalItems[i];
                        if (!Equals(combo.Items[i], newText)) combo.Items[i] = newText;
                    }
                }
                finally { combo.EndUpdate(); }
            }
        }

        private static void FitText(Control control, TextState state)
        {
            if (control is ModernButton) return;
            CheckBox check = control as CheckBox;
            if (check != null)
            {
                if (!_english)
                {
                    check.Font = state.Font;
                    check.AutoSize = state.AutoSize;
                    return;
                }
                check.AutoSize = state.AutoSize;
                if (check.Parent == null || !check.Visible || check.Parent.ClientSize.Width < 100) return;
                if (check.Parent is FlowLayoutPanel) return;
                int available = Math.Max(64, check.Parent.ClientSize.Width - check.Left - 8);
                foreach (Control other in check.Parent.Controls) if (other != check && other.Visible && other.Left > check.Left && other.Top < check.Bottom && other.Bottom > check.Top) available = Math.Max(64, Math.Min(available, other.Left - check.Left - 8));
                Font candidate = state.Font;
                Size measured = TextRenderer.MeasureText(check.Text, candidate, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
                while (measured.Width + 26 > available && candidate.SizeInPoints > 7F)
                {
                    candidate = new Font(state.Font.FontFamily, Math.Max(7F, candidate.SizeInPoints - 0.5F), state.Font.Style, GraphicsUnit.Point);
                    measured = TextRenderer.MeasureText(check.Text, candidate, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
                }
                check.Font = candidate;
                if (measured.Width + 26 > available)
                {
                    check.AutoSize = false;
                    check.Size = new Size(available, Math.Max(check.Height, candidate.Height * 2 + 4));
                }
                else check.AutoSize = state.AutoSize;
                return;
            }
            Label label = control as Label;
            if (label == null) return;
            if (state.Font.SizeInPoints >= 15F) { if (!ReferenceEquals(label.Font, state.Font)) label.Font = state.Font; label.AutoSize = state.AutoSize; return; }
            if (!_english)
            {
                if (!ReferenceEquals(label.Font, state.Font)) label.Font = state.Font;
                label.AutoSize = state.AutoSize;
                return;
            }
            if (label.Parent == null || !label.Visible || label.Parent.ClientSize.Width < 100) return;
            label.AutoSize = state.AutoSize;
            int maxWidth = Math.Max(80, label.Parent.ClientSize.Width - label.Left - 18);
            foreach (Control sibling in label.Parent.Controls)
            {
                if (sibling == label || !sibling.Visible) continue;
                if (sibling.Left > label.Left && sibling.Top < label.Bottom && sibling.Bottom > label.Top) maxWidth = Math.Max(80, Math.Min(maxWidth, sibling.Left - label.Left - 10));
            }
            if (!state.AutoSize) maxWidth = Math.Min(maxWidth, label.Width);
            Font fitted = state.Font;
            Size size = TextRenderer.MeasureText(label.Text, fitted, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
            while (size.Width > maxWidth && fitted.SizeInPoints > 7.5F)
            {
                fitted = new Font(state.Font.FontFamily, Math.Max(7.5F, fitted.SizeInPoints - 0.5F), fitted.Style, GraphicsUnit.Point);
                size = TextRenderer.MeasureText(label.Text, fitted, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
            }
            if (!ReferenceEquals(label.Font, fitted)) label.Font = fitted;
            if (size.Width > maxWidth)
            {
                label.AutoSize = false;
                int maxHeight = Math.Max(fitted.Height + 2, label.Parent.ClientSize.Height - label.Top - 4);
                foreach (Control sibling in label.Parent.Controls) if (sibling != label && sibling.Visible && sibling.Top >= label.Bottom && sibling.Left < label.Left + maxWidth && sibling.Right > label.Left) maxHeight = Math.Min(maxHeight, Math.Max(fitted.Height + 2, sibling.Top - label.Top - 4));
                Size needed = TextRenderer.MeasureText(label.Text, fitted, new Size(maxWidth, int.MaxValue), TextFormatFlags.WordBreak);
                label.Size = new Size(maxWidth, Math.Min(maxHeight, needed.Height + 4));
            }
            else if (state.AutoSize) label.AutoSize = true;
        }
    }

    internal static class Ui
    {
        public static readonly Color Window = Color.FromArgb(244, 247, 251);
        public static readonly Color Sidebar = Color.White;
        public static readonly Color Card = Color.White;
        public static readonly Color CardAlt = Color.FromArgb(239, 244, 250);
        public static readonly Color Input = Color.FromArgb(250, 252, 255);
        public static readonly Color Border = Color.FromArgb(215, 224, 236);
        public static readonly Color Accent = Color.FromArgb(37, 99, 235);
        public static readonly Color AccentHover = Color.FromArgb(29, 78, 216);
        public static readonly Color Text = Color.FromArgb(24, 34, 52);
        public static readonly Color Muted = Color.FromArgb(91, 107, 132);
        public static readonly Color Green = Color.FromArgb(22, 163, 116);
        public static readonly Color Red = Color.FromArgb(214, 54, 74);
        public static readonly Color Amber = Color.FromArgb(194, 120, 3);
        public static readonly Color SoftWarning = Color.FromArgb(255, 248, 229);
        public static readonly Color SoftPurple = Color.FromArgb(249, 244, 255);
        public static readonly Color SoftRed = Color.FromArgb(255, 242, 244);

        public static Label Label(string text, float size, FontStyle style, Color color)
        {
            return new Label
            {
                AutoSize = true,
                Text = text,
                ForeColor = color,
                Font = new Font("Segoe UI", size, style),
                BackColor = Color.Transparent
            };
        }

        public static TextBox TextBox(string text, bool multiline)
        {
            return new TextBox
            {
                Text = text,
                Multiline = multiline,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = Input,
                ForeColor = Text,
                Font = new Font("Segoe UI", 10F),
                ScrollBars = multiline ? ScrollBars.Vertical : ScrollBars.None
            };
        }

        public static CheckBox CheckBox(string text, bool value)
        {
            return new CheckBox
            {
                Text = text,
                Checked = value,
                AutoSize = true,
                ForeColor = Text,
                BackColor = Color.Transparent,
                Font = new Font("Segoe UI", 9.5F),
                FlatStyle = FlatStyle.Flat
            };
        }

        public static void ResizeRows(FlowLayoutPanel rows, int minimumWidth)
        {
            int width = Math.Max(minimumWidth, rows.Width - rows.Padding.Horizontal - SystemInformation.VerticalScrollBarWidth);
            rows.SuspendLayout();
            try
            {
                foreach (Control row in rows.Controls) if (row.Width != width) row.Width = width;
            }
            finally
            {
                rows.ResumeLayout();
            }
        }

        public static void RoundRegion(Control control, int radius)
        {
            if (control.Width <= 0 || control.Height <= 0) return;
            using (GraphicsPath path = RoundedPath(new Rectangle(0, 0, control.Width, control.Height), radius)) control.Region = new Region(path);
        }

        public static GraphicsPath RoundedPath(Rectangle bounds, int radius)
        {
            int diameter = radius * 2;
            GraphicsPath path = new GraphicsPath();
            path.AddArc(bounds.Left, bounds.Top, diameter, diameter, 180, 90);
            path.AddArc(bounds.Right - diameter, bounds.Top, diameter, diameter, 270, 90);
            path.AddArc(bounds.Right - diameter, bounds.Bottom - diameter, diameter, diameter, 0, 90);
            path.AddArc(bounds.Left, bounds.Bottom - diameter, diameter, diameter, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    internal sealed class DeviceClient
    {
        public const string DevicePath = @"\\.\BSOD";
        private const uint GenericRead = 0x80000000;
        private const uint GenericWrite = 0x40000000;
        private const uint FileShareRead = 0x00000001;
        private const uint FileShareWrite = 0x00000002;
        private const uint OpenExisting = 3;
        private const uint FileAttributeNormal = 0x00000080;
        private const uint IoctlGetDebugLog = (0x22u << 16) | (0x801u << 2);
        private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(IntPtr hFile, out GP_RECT_DESC lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, IntPtr lpInBuffer, uint nInBufferSize, byte[] lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential)]
        public struct GP_RECT_DESC
        {
            public uint H;
            public uint W;
            public uint BitsPerPixel;
            public uint Stride;
            public uint Flags;
            public uint Padding;
            public IntPtr PixelData;
        }

        public void Probe()
        {
            IntPtr handle = OpenDevice(GenericWrite);
            CloseHandle(handle);
        }

        public void Send(string command)
        {
            if (string.IsNullOrWhiteSpace(command)) throw new ArgumentException("命令不能为空", "command");
            byte[] data = Encoding.UTF8.GetBytes(command + "\0");
            IntPtr handle = OpenDevice(GenericRead | GenericWrite);
            try
            {
                uint bytesWritten;
                bool success = WriteFile(handle, data, checked((uint)data.Length), out bytesWritten, IntPtr.Zero);
                if (!success)
                {
                    int error = Marshal.GetLastWin32Error();
                    throw new Win32Exception(error, "WriteFile 写入设备失败, Error Code:" + error);
                }
                if (command == "UU 0") Program.KeepDriverLoadedForHookPolicy = true;
                else if (command == "UU 1") Program.KeepDriverLoadedForHookPolicy = false;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        public GP_RECT_DESC ReadRectangleDescription()
        {
            IntPtr handle = OpenDevice(GenericWrite | GenericRead);
            try
            {
                GP_RECT_DESC description;
                uint expectedSize = checked((uint)Marshal.SizeOf(typeof(GP_RECT_DESC)));
                uint bytesRead;
                bool success = ReadFile(handle, out description, expectedSize, out bytesRead, IntPtr.Zero);
                if (!success)
                {
                    int error = Marshal.GetLastWin32Error();
                    throw new Win32Exception(error, "ReadFile 读取 GP_RECT_DESC 失败");
                }
                if (bytesRead < expectedSize) throw new InvalidOperationException("ReadFile 返回的 GP_RECT_DESC 数据不完整");
                return description;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        public void StartDebugLogPump()
        {
            System.Threading.Thread pump = new System.Threading.Thread(PumpDebugLog);
            pump.IsBackground = true;
            pump.Start();
        }

        private static void PumpDebugLog()
        {
            byte[] buffer = new byte[16777216];
            IntPtr handle = IntPtr.Zero;
            while (true)
            {
                try
                {
                    if (handle == IntPtr.Zero) handle = OpenDevice(GenericRead | GenericWrite);
                    uint returned;
                    if (DeviceIoControl(handle, IoctlGetDebugLog, IntPtr.Zero, 0, buffer, (uint)buffer.Length, out returned, IntPtr.Zero))
                    {
                        if (returned > 0)
                        {
                            string[] lines = Encoding.UTF8.GetString(buffer, 0, (int)returned).Split('\n');
                            int count = lines.Length;
                            if (count > 0 && lines[count - 1].Length == 0) count--;
                            for (int i = 0; i < count; i++) Console.WriteLine(lines[i].TrimEnd('\r'));
                        }
                    }
                    else
                    {
                        CloseHandle(handle);
                        handle = IntPtr.Zero;
                    }
                }
                catch
                {
                    if (handle != IntPtr.Zero) CloseHandle(handle);
                    handle = IntPtr.Zero;
                }
                System.Threading.Thread.Sleep(200);
            }
        }

        private static IntPtr OpenDevice(uint desiredAccess)
        {
            IntPtr handle = CreateFileW(DevicePath, desiredAccess, FileShareRead | FileShareWrite, IntPtr.Zero, OpenExisting, FileAttributeNormal, IntPtr.Zero);
            if (handle == InvalidHandleValue)
            {
                int error = Marshal.GetLastWin32Error();
                throw new Win32Exception(error, "CreateFileW 无法打开设备 " + DevicePath + "");
            }
            return handle;
        }
    }

    internal delegate bool CommandRequestHandler(string command, string successMessage, bool wait = false);
    internal delegate bool LargeCommandRequestHandler(string command, string confirmationMessage, string successMessage);
    internal delegate void PreviewRequestHandler(PreviewSnapshot snapshot, string title);
    internal delegate DeviceClient.GP_RECT_DESC RectDescriptionRequestHandler();

    internal sealed class ModernButton : Button
    {
        private bool _hover;
        private bool _selected;
        private bool _adjustingSize;
        private bool _sizeCaptured;
        private int _baseWidth;
        private Font _referenceFont;
        private Color _baseColor = Ui.Accent;

        public ModernButton()
        {
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            ForeColor = Color.White;
            Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
            _referenceFont = Font;
            Cursor = Cursors.Hand;
            Height = 40;
            BackColor = _baseColor;
            AutoEllipsis = true;
            UseVisualStyleBackColor = false;
            Padding = new Padding(12, 0, 12, 0);
        }

        public Color BaseColor
        {
            get { return _baseColor; }
            set { _baseColor = value; RefreshColor(); }
        }

        public bool SelectedState
        {
            get { return _selected; }
            set { _selected = value; RefreshColor(); }
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _hover = true;
            RefreshColor();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hover = false;
            RefreshColor();
            base.OnMouseLeave(e);
        }

        protected override void OnTextChanged(EventArgs e)
        {
            base.OnTextChanged(e);
            EnsureTextFits();
        }

        protected override void OnFontChanged(EventArgs e)
        {
            base.OnFontChanged(e);
            EnsureTextFits();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            EnsureTextFits();
            Ui.RoundRegion(this, 7);
        }

        private void EnsureTextFits()
        {
            if (_adjustingSize) return;
            AutoEllipsis = false;
            if (!_sizeCaptured) return;
            _adjustingSize = true;
            try
            {
                int padding = Padding.Horizontal + 8;
                int required = MeasureText(_referenceFont, padding);
                int width = _baseWidth;
                if (required > width) width = Math.Min(required, Math.Max(width, GrowthRoom()));
                Font font = _referenceFont;
                if (MeasureText(font, padding) > width)
                {
                    float size = _referenceFont.SizeInPoints;
                    while (size > 6.5F)
                    {
                        size = Math.Max(6.5F, size - 0.5F);
                        font = new Font(_referenceFont.FontFamily, size, _referenceFont.Style, GraphicsUnit.Point);
                        if (MeasureText(font, padding) <= width) break;
                    }
                }
                if (font.SizeInPoints == _referenceFont.SizeInPoints)
                {
                    if (!ReferenceEquals(Font, _referenceFont)) Font = _referenceFont;
                }
                else if (!ReferenceEquals(Font, font)) Font = font;
                if (Width != width)
                {
                    bool anchoredRight = (Anchor & AnchorStyles.Right) != 0 && (Anchor & AnchorStyles.Left) == 0;
                    int rightEdge = Right;
                    Size = new Size(width, Height);
                    if (anchoredRight) Left = rightEdge - width;
                }
            }
            finally { _adjustingSize = false; }
        }

        private int MeasureText(Font font, int padding)
        {
            if (string.IsNullOrEmpty(Text)) return padding;
            return TextRenderer.MeasureText(Text, font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix).Width + padding;
        }

        private int GrowthRoom()
        {
            Control parent = Parent;
            if (parent == null) return Width;
            if (parent is FlowLayoutPanel) return Math.Max(Width, parent.ClientSize.Width - Margin.Horizontal);
            if ((Anchor & AnchorStyles.Right) != 0 && (Anchor & AnchorStyles.Left) == 0)
            {
                int leftLimit = 8;
                foreach (Control sibling in parent.Controls)
                {
                    if (sibling == this) continue;
                    if (sibling.Top >= Bottom || sibling.Bottom <= Top) continue;
                    if (sibling.Right <= Left) leftLimit = Math.Max(leftLimit, sibling.Right + 8);
                }
                return Right - leftLimit;
            }
            int rightLimit = parent.ClientSize.Width - 8;
            foreach (Control sibling in parent.Controls)
            {
                if (sibling == this) continue;
                if (sibling.Top >= Bottom || sibling.Bottom <= Top) continue;
                if (sibling.Left >= Right - 1) rightLimit = Math.Min(rightLimit, sibling.Left - 8);
            }
            return rightLimit - Left;
        }

        protected override void SetBoundsCore(int x, int y, int width, int height, BoundsSpecified specified)
        {
            if (!_adjustingSize && (specified & BoundsSpecified.Width) != 0 && width > 0) { _baseWidth = width; _sizeCaptured = true; }
            base.SetBoundsCore(x, y, width, height, specified);
        }

        protected override void OnParentChanged(EventArgs e)
        {
            base.OnParentChanged(e);
            if (Parent == null) return;
            Parent.SizeChanged -= ParentSizeChanged;
            Parent.SizeChanged += ParentSizeChanged;
            EnsureTextFits();
        }

        private void ParentSizeChanged(object sender, EventArgs e)
        {
            EnsureTextFits();
        }

        private void RefreshColor()
        {
            Color actual;
            if (_selected) actual = Ui.Accent;
            else if (_hover) actual = _baseColor == Ui.Accent ? Ui.AccentHover : (IsDark(_baseColor) ? ControlPaint.Light(_baseColor, 0.08F) : Color.FromArgb(226, 234, 246));
            else actual = _baseColor;
            BackColor = actual;
            ForeColor = IsDark(actual) ? Color.White : Ui.Text;
            FlatAppearance.MouseOverBackColor = actual;
            FlatAppearance.MouseDownBackColor = IsDark(actual) ? ControlPaint.Dark(actual, 0.06F) : Color.FromArgb(214, 225, 241);
        }

        private static bool IsDark(Color color)
        {
            double luminance = (0.299 * color.R) + (0.587 * color.G) + (0.114 * color.B);
            return luminance < 155.0;
        }
    }

    internal sealed class CardPanel : Panel
    {
        public CardPanel()
        {
            BackColor = Ui.Card;
            Padding = new Padding(22);
            DoubleBuffered = true;
            Resize += delegate { Ui.RoundRegion(this, 12); Invalidate(); };
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (Width < 3 || Height < 3) return;
            using (Pen pen = new Pen(Ui.Border))
            using (GraphicsPath path = Ui.RoundedPath(new Rectangle(0, 0, Width - 1, Height - 1), 12))
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                e.Graphics.DrawPath(pen, path);
            }
        }
    }

    internal class PageView : Panel
    {
        private readonly FlowLayoutPanel _stack;
        private Control _fillCard;
        private bool _resizingChildren;

        public PageView(string title, string subtitle)
        {
            Dock = DockStyle.Fill;
            BackColor = Ui.Window;
            _stack = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoScroll = true,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                Padding = new Padding(30, 24, 30, 30),
                BackColor = Ui.Window
            };
            Controls.Add(_stack);
            Panel heading = new Panel { Height = 78, BackColor = Ui.Window, Margin = new Padding(0, 0, 0, 12) };
            Label titleLabel = Ui.Label(title, 20F, FontStyle.Bold, Ui.Text);
            titleLabel.Location = new Point(0, 0);
            Label subLabel = Ui.Label(subtitle, 9.5F, FontStyle.Regular, Ui.Muted);
            subLabel.Location = new Point(1, 53);
            heading.Controls.Add(titleLabel);
            heading.Controls.Add(subLabel);
            _stack.Controls.Add(heading);
            _stack.SizeChanged += delegate { ResizeChildren(); };
        }

        public void AddCard(Control control, bool fillHeight = false)
        {
            control.Margin = new Padding(0, 0, 0, 16);
            if (fillHeight)
            {
                control.MinimumSize = new Size(control.MinimumSize.Width, control.Height);
                _fillCard = control;
            }
            _stack.Controls.Add(control);
            ResizeChildren();
        }

        private void ResizeChildren()
        {
            if (_resizingChildren) return;
            _resizingChildren = true;
            _stack.SuspendLayout();
            try
            {
                int scrollbarSpace = Math.Max(22, SystemInformation.VerticalScrollBarWidth);
                int availableWidth = _stack.Width - _stack.Padding.Horizontal - scrollbarSpace;
                int width = Math.Max(700, availableWidth);
                int availableHeight = _stack.Height - _stack.Padding.Vertical;
                if (width + _stack.Padding.Horizontal > _stack.Width) availableHeight -= SystemInformation.HorizontalScrollBarHeight;

                foreach (Control control in _stack.Controls)
                {
                    availableHeight -= control.Margin.Vertical;
                    if (control == _fillCard) continue;
                    availableHeight -= control.Height;
                    if (control.Width != width) control.Width = width;
                }
                if (_fillCard != null)
                {
                    Size size = new Size(width, Math.Max(_fillCard.MinimumSize.Height, availableHeight));
                    if (_fillCard.Size != size) _fillCard.Size = size;
                }
            }
            finally
            {
                _stack.ResumeLayout();
                _resizingChildren = false;
            }
        }
    }

    internal class NoWheelComboBox : ComboBox
    {
        private const int WM_MOUSEWHEEL = 0x020A;
        private bool _hover;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        protected override void OnMouseEnter(EventArgs e) { _hover = true; base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; base.OnMouseLeave(e); }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_MOUSEWHEEL && !_hover && !DroppedDown)
            {
                Control target = Parent;
                while (target != null)
                {
                    ScrollableControl scrollable = target as ScrollableControl;
                    if (scrollable != null && scrollable.AutoScroll) break;
                    target = target.Parent;
                }
                if (target != null) SendMessage(target.Handle, WM_MOUSEWHEEL, m.WParam, m.LParam);
                return;
            }
            base.WndProc(ref m);
        }
    }

    internal sealed class ColorPickerBox : UserControl
    {
        private readonly Label _label;
        private readonly Panel _preview;
        private readonly TextBox _hex;
        private uint _value;

        public ColorPickerBox(string label, uint value)
        {
            Height = 72;
            Width = 270;
            BackColor = Color.Transparent;
            _label = Ui.Label(label, 8.5F, FontStyle.Regular, Ui.Muted);
            _label.Location = new Point(0, 0);
            Controls.Add(_label);
            _preview = new Panel
            {
                Location = new Point(0, 25),
                Size = new Size(34, 29),
                Cursor = Cursors.Hand,
                BorderStyle = BorderStyle.FixedSingle
            };
            _preview.Click += PickColor;
            Controls.Add(_preview);
            _hex = Ui.TextBox(string.Empty, false);
            _hex.CharacterCasing = CharacterCasing.Upper;
            _hex.Location = new Point(42, 25);
            _hex.Size = new Size(118, 29);
            _hex.MaxLength = 10;
            _hex.Leave += delegate { ParseHex(); };
            _hex.KeyDown += delegate (object sender, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { ParseHex(); e.SuppressKeyPress = true; }
            };
            Controls.Add(_hex);
            ModernButton pick = new ModernButton
            {
                Text = "调色",
                Location = new Point(168, 24),
                Size = new Size(88, 31),
                BaseColor = Ui.CardAlt
            };
            pick.Click += PickColor;
            Controls.Add(pick);
            Value = value;
        }

        public uint Value
        {
            get { ParseHex(); return _value; }
            set
            {
                _value = value;
                _hex.Text = value.ToString("X8", CultureInfo.InvariantCulture);
                _preview.BackColor = Color.FromArgb(unchecked((int)value));
            }
        }

        public uint VgaDacValue
        {
            get
            {
                ParseHex();
                Color color = Color.FromArgb(unchecked((int)_value));
                uint r = (uint)Math.Round(color.R * 63.0 / 255.0);
                uint g = (uint)Math.Round(color.G * 63.0 / 255.0);
                uint b = (uint)Math.Round(color.B * 63.0 / 255.0);
                return r | (g << 8) | (b << 16);
            }
        }

        private void PickColor(object sender, EventArgs e)
        {
            using (ColorDialog dialog = new ColorDialog())
            {
                dialog.FullOpen = true;
                dialog.AnyColor = true;
                dialog.Color = Color.FromArgb(unchecked((int)_value));
                if (dialog.ShowDialog(FindForm()) == DialogResult.OK) Value = 0xFF000000u | ((uint)dialog.Color.R << 16) | ((uint)dialog.Color.G << 8) | dialog.Color.B;
            }
        }

        private void ParseHex()
        {
            string text = (_hex.Text ?? string.Empty).Trim();
            if (text.StartsWith("#", StringComparison.Ordinal)) text = text.Substring(1);
            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) text = text.Substring(2);
            uint parsed;
            if (uint.TryParse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out parsed))
            {
                _value = parsed;
                _hex.Text = parsed.ToString("X8", CultureInfo.InvariantCulture);
                _preview.BackColor = Color.FromArgb(unchecked((int)parsed));
            }
            else _hex.Text = _value.ToString("X8", CultureInfo.InvariantCulture);
        }
    }

    internal sealed class NumericField : UserControl
    {
        private readonly NumericUpDown _number;

        public NumericField(string label, uint value, uint maximum)
        {
            Width = 140;
            Height = 58;
            BackColor = Color.Transparent;
            Label caption = Ui.Label(label, 8.5F, FontStyle.Regular, Ui.Muted);
            caption.Location = new Point(0, 0);
            Controls.Add(caption);
            _number = new NumericUpDown
            {
                Location = new Point(0, 27),
                Size = new Size(128, 29),
                Minimum = 0,
                Maximum = maximum,
                Value = Math.Min(value, maximum),
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 10F),
                ThousandsSeparator = false
            };
            Controls.Add(_number);
        }

        public uint Value { get { return decimal.ToUInt32(_number.Value); } set { _number.Value = value; } }
    }

    internal sealed class MainForm : Form
    {
        private readonly DeviceClient _client = new DeviceClient();
        private readonly Dictionary<string, PageView> _pages = new Dictionary<string, PageView>();
        private readonly Dictionary<string, ModernButton> _navButtons = new Dictionary<string, ModernButton>();
        private readonly List<ModernButton> _navButtonOrder = new List<ModernButton>();
        private readonly bool _windows7 = Program.IsWindowsVistaOr7();
        private readonly bool _qrSupported = Program.IsQrCustomizationSupported();
        private readonly bool _blueScreenStyleSwitchSupported = Program.IsWindows11NewBlueScreen();
        private Panel _content;
        private PageView _visiblePage;
        private Label _statusLabel;
        private Panel _statusDot;
        private TextBox _stopCodeText;
        private TextBox _failedOperationText;
        private ColorPickerBox _backgroundColor;
        private ColorPickerBox _textBackColor;
        private ColorPickerBox _textForeColor;
        private ColorPickerBox _windows7ForeColor;
        private ColorPickerBox _windows7BackColor;
        private ChangeTextPage _changeTextPage;
        private QrEditorPage _qrEditorPage;
        private DisplayStringsPage _displayStringsPage;
        private bool _rainbowPreviewEnabled;
        private bool _stopCodeApplied;
        private string _appliedStopCode;
        private bool _failedOperationApplied;
        private string _appliedFailedOperation;
        private bool _backgroundColorApplied;
        private Color _appliedBackgroundColor;
        private bool _textColorsApplied;
        private Color _appliedTextBackgroundColor;
        private Color _appliedTextForegroundColor;
        private bool _windows7ColorsApplied;
        private Color _appliedWindows7ForegroundColor;
        private Color _appliedWindows7BackgroundColor;
        private ModernButton _blueScreenStyleButton;
        private ComboBox _languageCombo;

        public MainForm()
        {
            Text = "自定义蓝屏";
            StartPosition = FormStartPosition.CenterScreen;
            MinimumSize = new Size(1160, 760);
            Size = new Size(1320, 860);
            BackColor = Ui.Window;
            ForeColor = Ui.Text;
            Font = new Font("Segoe UI", 9F);
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ShowIcon = false;
            BuildShell();
            BuildPages();
            LanguageManager.Attach(this);
            ShowPage("home");
            Shown += delegate { LanguageManager.Refresh(this); ProbeDevice(false); };
            ResizeEnd += delegate { if (LanguageManager.IsEnglish) LanguageManager.Refresh(this); };
        }

        private void BuildShell()
        {
            TableLayoutPanel shell = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 2,
                RowCount = 1,
                Margin = Padding.Empty,
                Padding = Padding.Empty,
                BackColor = Ui.Window
            };
            shell.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 263F));
            shell.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            shell.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            Controls.Add(shell);
            Panel sidebar = new Panel { Dock = DockStyle.Fill, Margin = Padding.Empty, BackColor = Ui.Sidebar };
            shell.Controls.Add(sidebar, 0, 0);
            Label logo = Ui.Label("CustomBSOD", 13F, FontStyle.Bold, Ui.Text);
            logo.Location = new Point(24, 24);
            sidebar.Controls.Add(logo);
            string[,] nav =
            {
                { "home", "首页" },
                { "stop", "终止代码与失败的操作" },
                { "colors", "修改蓝屏颜色" },
                { "change", "替换蓝屏文本" },
                { "qr", "修改二维码" },
                { "display", Program.IsWindowsVistaOr7() ? "显示字符串" : "显示字符串/图片" },
                { "callback", "蓝屏回调" },
                { "effects", "特效与触发" },
                { "manual", "手动发送命令" }
            };
            int y = 102;
            for (int i = 0; i < nav.GetLength(0); i++)
            {
                string key = nav[i, 0];
                if (_windows7 && key == "callback") continue;
                if (!_qrSupported && !_blueScreenStyleSwitchSupported && key == "qr") continue;
                bool initiallyVisible = key != "qr" || _qrSupported;
                ModernButton button = new ModernButton
                {
                    AutoEllipsis = true,
                    Text = nav[i, 1],
                    TextAlign = ContentAlignment.MiddleLeft,
                    Padding = new Padding(5, 0, 0, 0),
                    Location = new Point(14, y),
                    Size = new Size(232, 43),
                    BaseColor = Ui.Sidebar,
                    Tag = key,
                    Visible = initiallyVisible
                };
                button.Click += delegate (object sender, EventArgs e)
                {
                    ShowPage((string)((Control)sender).Tag);
                };
                sidebar.Controls.Add(button);
                _navButtons.Add(key, button);
                _navButtonOrder.Add(button);
                if (initiallyVisible) y += 50;
            }
            Panel statusArea = new Panel { Dock = DockStyle.Bottom, Height = 78, BackColor = Ui.Sidebar };
            sidebar.Controls.Add(statusArea);
            _statusDot = new Panel { Location = new Point(24, 19), Size = new Size(10, 10), BackColor = Ui.Amber };
            _statusDot.Resize += delegate { Ui.RoundRegion(_statusDot, 5); };
            statusArea.Controls.Add(_statusDot);
            _statusLabel = Ui.Label("尚未检测", 9F, FontStyle.Bold, Ui.Muted);
            _statusLabel.Location = new Point(42, 14);
            statusArea.Controls.Add(_statusLabel);
            Label device = Ui.Label(DeviceClient.DevicePath, 8F, FontStyle.Regular, Ui.Muted);
            device.Location = new Point(24, 42);
            statusArea.Controls.Add(device);
            TableLayoutPanel right = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Margin = Padding.Empty,
                Padding = Padding.Empty,
                BackColor = Ui.Window,
                ColumnCount = 1,
                RowCount = 2
            };
            right.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 66F));
            right.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            shell.Controls.Add(right, 1, 0);
            Panel top = new Panel { Dock = DockStyle.Fill, Margin = Padding.Empty, BackColor = Ui.Sidebar };
            right.Controls.Add(top, 0, 0);
            Label appTitle = Ui.Label("CustomBSOD —— 让你自定义你的蓝屏！", 11F, FontStyle.Bold, Ui.Text);
            appTitle.Location = new Point(30, 23);
            top.Controls.Add(appTitle);
            ModernButton reconnect = new ModernButton
            {
                Text = "尝试重连设备",
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Size = new Size(150, 38),
                Location = new Point(right.Width - 180, 14),
                BaseColor = Ui.CardAlt
            };
            reconnect.Click += delegate { Program.LoadDriver(); ProbeDevice(true); };
            top.Controls.Add(reconnect);
            top.Resize += delegate { reconnect.Left = top.ClientSize.Width - reconnect.Width - 30; };
            _content = new Panel { Dock = DockStyle.Fill, Margin = Padding.Empty, BackColor = Ui.Window };
            right.Controls.Add(_content, 0, 1);
        }

        private void BuildPages()
        {
            AddPage("home", BuildHomePage());
            AddPage("stop", BuildStopCodePage());
            AddPage("colors", BuildColorsPage());
            _changeTextPage = new ChangeTextPage(TrySendCommand, ShowPreview, () => _failedOperationApplied);
            AddPage("change", _changeTextPage);
            if (_qrSupported || _blueScreenStyleSwitchSupported)
            {
                _qrEditorPage = new QrEditorPage(TrySendLargeCommand, _client.ReadRectangleDescription);
                AddPage("qr", _qrEditorPage);
            }
            _displayStringsPage = new DisplayStringsPage(TrySendCommand, TrySendLargeCommand, ShowPreview);
            AddPage("display", _displayStringsPage);
            if (!_windows7) AddPage("callback", new BugCheckCallbackPage(_windows7, _qrEditorPage, SendCommand, ShowPreview, () => _failedOperationApplied, _client.ReadRectangleDescription, TrySendLargeCommand));
            AddPage("effects", BuildEffectsPage());
            AddPage("manual", BuildManualPage());
        }

        private void AddPage(string key, PageView page)
        {
            _pages.Add(key, page);
            page.Visible = false;
            _content.Controls.Add(page);
        }

        protected override void OnResizeBegin(EventArgs e)
        {
            base.OnResizeBegin(e);
            _content.SuspendLayout();
        }

        protected override void OnResizeEnd(EventArgs e)
        {
            _content.ResumeLayout();
            base.OnResizeEnd(e);
        }

        private PageView BuildHomePage()
        {
            PageView page = new PageView("首页", "连接内核驱动并选择需要发送的控制命令");
            CardPanel connection = new CardPanel { Height = 174 };
            Label title = Ui.Label("驱动连接", 13F, FontStyle.Bold, Ui.Text);
            title.Location = new Point(22, 19);
            connection.Controls.Add(title);
            Label desc = Ui.Label("控制程序通过 \\\\.\\BSOD 发送命令，需要管理员权限", 9.5F, FontStyle.Regular, Ui.Muted);
            desc.Location = new Point(22, 52);
            connection.Controls.Add(desc);
            ModernButton check = new ModernButton { Text = "检测设备", Location = new Point(22, 101), Size = new Size(138, 38) };
            check.Click += delegate { ProbeDevice(true); };
            connection.Controls.Add(check);
            page.AddCard(connection);

            CardPanel dpiCard = new CardPanel { Height = 175 };
            Label dpiTitle = Ui.Label("DPI感知", 13F, FontStyle.Bold, Ui.Text);
            dpiTitle.Location = new Point(22, 19);
            dpiCard.Controls.Add(dpiTitle);
            Label dpiDescription = Ui.Label(Program.NoDpiAware ? "启用DPI感知，获得更好的界面体验，若你的电脑开启DPI感知后无法正常显示界面，请不要启用" : "通过禁用DPI感知，让一些显示不正常的机器能正常显示界面", 9.5F, FontStyle.Regular, Ui.Muted);
            dpiDescription.AutoSize = false;
            dpiDescription.Location = new Point(22, 52);
            dpiDescription.Size = new Size(820, 48);
            dpiCard.Controls.Add(dpiDescription);
            dpiCard.Resize += delegate { dpiDescription.Width = Math.Max(200, dpiCard.ClientSize.Width - 44); };
            ModernButton dpiButton = new ModernButton
            {
                Text = Program.NoDpiAware ? "启用DPI感知并重启程序" : "禁用DPI感知并重启程序",
                Location = new Point(22, 112),
                Size = new Size(340, 40)
            };
            dpiButton.Click += delegate { Program.RestartWithDpiAwareness(this, Program.NoDpiAware); };
            dpiCard.Controls.Add(dpiButton);
            page.AddCard(dpiCard);

            CardPanel languageCard = new CardPanel { Height = 157 };
            Label languageTitle = Ui.Label("语言", 13F, FontStyle.Bold, Ui.Text);
            languageTitle.Location = new Point(22, 19);
            languageCard.Controls.Add(languageTitle);
            Label languageDescription = Ui.Label("切换界面语言，立即生效", 9.5F, FontStyle.Regular, Ui.Muted);
            languageDescription.Location = new Point(22, 52);
            languageCard.Controls.Add(languageDescription);
            _languageCombo = new NoWheelComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Font = new Font("Segoe UI", 10F),
                Location = new Point(22, 90),
                Size = new Size(220, 30),
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                Tag = "LanguageSwitcher"
            };
            _languageCombo.Items.AddRange(new object[] { "中文", "English" });
            _languageCombo.SelectedIndex = LanguageManager.IsEnglish ? 1 : 0;
            _languageCombo.SelectedIndexChanged += delegate
            {
                LanguageManager.SetEnglish(_languageCombo.SelectedIndex == 1);
                LanguageManager.Refresh(this);
                _content.Invalidate(true);
            };
            languageCard.Controls.Add(_languageCombo);
            page.AddCard(languageCard);
            return page;
        }

        private PageView BuildStopCodePage()
        {
            PageView page = new PageView("终止代码与失败的操作", "自定义蓝屏中显示的终止代码和失败的操作文本");
            CardPanel card = new CardPanel { Height = 240 };
            Label title = Ui.Label("终止代码", 13F, FontStyle.Bold, Ui.Text);
            title.Location = new Point(22, 19);
            card.Controls.Add(title);
            _stopCodeText = Ui.TextBox("CUSTOM_STOP_CODE", false);
            _stopCodeText.Location = new Point(22, 91);
            _stopCodeText.Size = new Size(610, 31);
            card.Controls.Add(_stopCodeText);
            ModernButton send = new ModernButton { Text = "应用终止代码", Location = new Point(22, 154), Size = new Size(142, 40) };
            send.Click += delegate
            {
                string value = ValidateProtocolText(_stopCodeText.Text, false);
                if (TrySendCommand("SP " + value, "终止代码已设置"))
                {
                    _appliedStopCode = value;
                    _stopCodeApplied = true;
                }
            };
            card.Controls.Add(send);
            ModernButton preview = CreatePreviewButton(new Point(send.Right + 20, send.Top));
            preview.Click += delegate
            {
                try
                {
                    PreviewSnapshot snapshot = CreateDefaultPreview();
                    snapshot.StopCode = ValidateProtocolText(_stopCodeText.Text, false);
                    snapshot.Kind = _windows7 ? PreviewKind.Windows7StopCode : PreviewKind.ModernStopCode;
                    ShowPreview(snapshot, "终止代码预览");
                }
                catch (Exception ex)
                {
                    LanguageManager.Show(this, ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            };
            card.Controls.Add(preview);
            page.AddCard(card);

            CardPanel failedCard = new CardPanel { Height = 240 };
            Label failedTitle = Ui.Label("失败的操作", 13F, FontStyle.Bold, Ui.Text);
            failedTitle.Location = new Point(22, 19);
            failedCard.Controls.Add(failedTitle);
            _failedOperationText = Ui.TextBox("CUSTOM_FAILED.sys", false);
            _failedOperationText.Location = new Point(22, 91);
            _failedOperationText.Size = new Size(610, 31);
            failedCard.Controls.Add(_failedOperationText);
            ModernButton failedSend = new ModernButton { Text = "应用失败的操作", Location = new Point(22, 154), Size = new Size(142, 40) };
            failedSend.Click += delegate
            {
                string value = ValidateProtocolText(_failedOperationText.Text, false);
                if (TrySendCommand("WF " + value, "失败的操作已设置"))
                {
                    _appliedFailedOperation = value;
                    _failedOperationApplied = true;
                }
            };
            failedCard.Controls.Add(failedSend);
            ModernButton failedPreview = CreatePreviewButton(new Point(failedSend.Right + 20, failedSend.Top));
            failedPreview.Click += delegate
            {
                try
                {
                    PreviewSnapshot snapshot = CreateDefaultPreview();
                    snapshot.FailedOperation = ValidateProtocolText(_failedOperationText.Text, false);
                    if (_windows7) snapshot.Kind = PreviewKind.Windows7FailedOperation;
                    ShowPreview(snapshot, "失败的操作预览");
                }
                catch (Exception ex)
                {
                    LanguageManager.Show(this, ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            };
            failedCard.Controls.Add(failedPreview);
            page.AddCard(failedCard);
            return page;
        }

        private PageView BuildColorsPage()
        {
            PageView page = new PageView("颜色", _windows7 ? "Windows 7 VGA 蓝屏配色" : "使用调色板或直接输入 8 位 ARGB 十六进制值");
            if (!_windows7)
            {
                CardPanel background = new CardPanel { Height = 184 };
                Label bTitle = Ui.Label("背景颜色", 13F, FontStyle.Bold, Ui.Text);
                bTitle.Location = new Point(22, 18);
                background.Controls.Add(bTitle);
                _backgroundColor = new ColorPickerBox("屏幕背景 ARGB", 0xFF0077D6u) { Location = new Point(22, 57) };
                background.Controls.Add(_backgroundColor);
                ModernButton bgSend = new ModernButton { Text = "应用背景色", Location = new Point(320, 81), Size = new Size(176, 38) };
                bgSend.Click += delegate
                {
                    uint value = _backgroundColor.Value;
                    if (TrySendCommand("CR " + ((ulong)value).ToString(CultureInfo.InvariantCulture), "背景色已设置"))
                    {
                        _appliedBackgroundColor = Color.FromArgb(unchecked((int)value));
                        _backgroundColorApplied = true;
                    }
                };
                background.Controls.Add(bgSend);
                ModernButton bgPreview = CreatePreviewButton(new Point(bgSend.Right + 20, bgSend.Top));
                bgSend.SizeChanged += delegate { bgPreview.Location = new Point(bgSend.Right + 20, bgSend.Top); };
                bgPreview.Click += delegate
                {
                    PreviewSnapshot snapshot = CreateDefaultPreview();
                    snapshot.Background = Color.FromArgb(unchecked((int)_backgroundColor.Value));
                    snapshot.Kind = PreviewKind.ModernBackground;
                    ShowPreview(snapshot, "背景颜色预览");
                };
                background.Controls.Add(bgPreview);
                page.AddCard(background);
                CardPanel textColors = new CardPanel { Height = 200 };
                Label tTitle = Ui.Label("文字颜色", 13F, FontStyle.Bold, Ui.Text);
                tTitle.Location = new Point(22, 18);
                textColors.Controls.Add(tTitle);
                _textBackColor = new ColorPickerBox("文字背景 ARGB", 0x00000000u) { Location = new Point(22, 58) };
                _textForeColor = new ColorPickerBox("文字前景 ARGB", 0xFFFFFFFFu) { Location = new Point(306, 58) };
                textColors.Controls.Add(_textBackColor);
                textColors.Controls.Add(_textForeColor);
                ModernButton textSend = new ModernButton { Text = "应用文字颜色", Location = new Point(610, 82), Size = new Size(142, 38) };
                textSend.Click += delegate
                {
                    uint backgroundValue = _textBackColor.Value;
                    uint foregroundValue = _textForeColor.Value;
                    if (TrySendCommand("CC " + backgroundValue.ToString(CultureInfo.InvariantCulture) + " " + foregroundValue.ToString(CultureInfo.InvariantCulture), "文字颜色已设置"))
                    {
                        _appliedTextBackgroundColor = Color.FromArgb(unchecked((int)backgroundValue));
                        _appliedTextForegroundColor = Color.FromArgb(unchecked((int)foregroundValue));
                        _textColorsApplied = true;
                    }
                };
                textColors.Controls.Add(textSend);
                ModernButton textPreview = CreatePreviewButton(new Point(textSend.Right + 20, textSend.Top));
                textPreview.Click += delegate
                {
                    PreviewSnapshot snapshot = CreateDefaultPreview();
                    snapshot.TextBackground = Color.FromArgb(unchecked((int)_textBackColor.Value));
                    snapshot.Foreground = Color.FromArgb(unchecked((int)_textForeColor.Value));
                    snapshot.Kind = PreviewKind.ModernTextColors;
                    ShowPreview(snapshot, "文字颜色预览");
                };
                textColors.Controls.Add(textPreview);
                EventHandler placeTextButtons = delegate
                {
                    int right = textColors.ClientSize.Width - 22;
                    if (textSend.Left + textSend.Width + 20 + textPreview.Width > right) { textSend.Location = new Point(22, 146); textPreview.Location = new Point(textSend.Right + 20, 146); }
                    else { textSend.Location = new Point(610, 82); textPreview.Location = new Point(textSend.Right + 20, 82); }
                };
                textColors.Resize += placeTextButtons;
                placeTextButtons(null, EventArgs.Empty);
                page.AddCard(textColors);
            }
            else
            {
                CardPanel win7 = new CardPanel { Height = 224 };
                Label wTitle = Ui.Label("Windows 7 修改颜色", 13F, FontStyle.Bold, Ui.Text);
                wTitle.Location = new Point(22, 18);
                win7.Controls.Add(wTitle);
                _windows7ForeColor = new ColorPickerBox("前景色", 0xFFFFFFFFu) { Location = new Point(22, 53) };
                _windows7BackColor = new ColorPickerBox("背景色", 0xFF000080u) { Location = new Point(306, 53) };
                win7.Controls.Add(_windows7ForeColor);
                win7.Controls.Add(_windows7BackColor);
                ModernButton wSend = new ModernButton { Text = "引用 Win7 配色", Location = new Point(610, 78), Size = new Size(150, 38) };
                wSend.Click += delegate
                {
                    if (TrySendCommand("C7 " + _windows7ForeColor.VgaDacValue.ToString(CultureInfo.InvariantCulture) + " " + _windows7BackColor.VgaDacValue.ToString(CultureInfo.InvariantCulture), "Windows 7 配色回调已注册"))
                    {
                        _appliedWindows7ForegroundColor = Color.FromArgb(unchecked((int)_windows7ForeColor.Value));
                        _appliedWindows7BackgroundColor = Color.FromArgb(unchecked((int)_windows7BackColor.Value));
                        _windows7ColorsApplied = true;
                        _rainbowPreviewEnabled = false;
                    }
                };
                win7.Controls.Add(wSend);
                ModernButton wPreview = CreatePreviewButton(new Point(wSend.Right + 20, wSend.Top));
                wPreview.Click += delegate
                {
                    PreviewSnapshot snapshot = CreateDefaultPreview();
                    snapshot.Foreground = Color.FromArgb(unchecked((int)_windows7ForeColor.Value));
                    snapshot.Background = Color.FromArgb(unchecked((int)_windows7BackColor.Value));
                    snapshot.Kind = PreviewKind.Windows7Colors;
                    ShowPreview(snapshot, "Windows 7 配色预览");
                };
                win7.Controls.Add(wPreview);
                page.AddCard(win7);
            }
            return page;
        }

        private PageView BuildEffectsPage()
        {
            PageView page = new PageView("特效与触发", "彩色蓝屏、手动触发和工具");
            if (_windows7)
            {
                CardPanel win7 = new CardPanel { Height = 176 };
                Label title = Ui.Label("Windows 7 彩色蓝屏", 13F, FontStyle.Bold, Ui.Text);
                title.Location = new Point(22, 18);
                win7.Controls.Add(title);
                Label desc = Ui.Label("R7 注册蓝屏回调，让 Windows 7 实现彩色蓝屏", 9F, FontStyle.Regular, Ui.Muted);
                desc.Location = new Point(22, 52);
                win7.Controls.Add(desc);
                ModernButton r7 = new ModernButton { Text = "注册", Location = new Point(22, 102), Size = new Size(118, 38) };
                r7.Click += delegate
                {
                    if (TrySendCommand("R7", "Windows 7 蓝屏回调已注册")) { _rainbowPreviewEnabled = true; _windows7ColorsApplied = false; }
                };
                win7.Controls.Add(r7);
                ModernButton r7Preview = CreatePreviewButton(new Point(r7.Right + 20, r7.Top));
                r7Preview.Click += delegate
                {
                    PreviewSnapshot snapshot = CreateDefaultPreview();
                    snapshot.Rainbow = true;
                    snapshot.Kind = PreviewKind.Windows7Rainbow;
                    ShowPreview(snapshot, "Windows 7 彩色蓝屏预览");
                };
                win7.Controls.Add(r7Preview);
                page.AddCard(win7);
            }
            else
            {
                CardPanel rainbow = new CardPanel { Height = 188, BackColor = Ui.SoftPurple };
                Label rTitle = Ui.Label("彩色蓝屏", 13F, FontStyle.Bold, Ui.Text);
                rTitle.Location = new Point(22, 18);
                rainbow.Controls.Add(rTitle);
                Label rDesc = Ui.Label("驱动将反复调用蓝屏绘制函数来达到彩色蓝屏", 9F, FontStyle.Regular, Ui.Muted);
                rDesc.Location = new Point(22, 52);
                rDesc.MaximumSize = new Size(900, 0);
                rainbow.Controls.Add(rDesc);
                ModernButton rd = new ModernButton { Text = "启动动态彩虹", Location = new Point(22, 119), Size = new Size(148, 40), BaseColor = Color.FromArgb(126, 79, 160) };
                rd.Click += delegate
                {
                    if (TrySendCommand("RD", "如果你看到了这条消息，说明驱动运行失败了", true)) _rainbowPreviewEnabled = true;
                };
                rainbow.Controls.Add(rd);
                ModernButton rdPreview = CreatePreviewButton(new Point(rd.Right + 20, rd.Top));
                rdPreview.Click += delegate
                {
                    PreviewSnapshot snapshot = CreateDefaultPreview();
                    snapshot.Rainbow = true;
                    snapshot.Kind = PreviewKind.ModernRainbow;
                    ShowPreview(snapshot, "彩色蓝屏预览");
                };
                rainbow.Controls.Add(rdPreview);
                page.AddCard(rainbow);
            }

            CardPanel crash = new CardPanel { Height = 210, BackColor = Ui.SoftRed };
            Label cTitle = Ui.Label("主动 BugCheck", 13F, FontStyle.Bold, Ui.Red);
            cTitle.Location = new Point(22, 18);
            crash.Controls.Add(cTitle);
            Label cDesc = Ui.Label("立即触发蓝屏", 9F, FontStyle.Regular, Ui.Text);
            cDesc.Location = new Point(22, 52);
            crash.Controls.Add(cDesc);
            Label warning = Ui.Label("预览效果可能与实际效果不同", 8.8F, FontStyle.Bold, Ui.Amber);
            warning.Location = new Point(22, 82);
            crash.Controls.Add(warning);
            ModernButton bc = new ModernButton { Text = "触发蓝屏", Location = new Point(22, 137), Size = new Size(126, 40), BaseColor = Color.FromArgb(181, 61, 78) };
            bc.Click += delegate { SendCommand("BC", "如果你看到了这条消息，说明驱动运行失败了"); };
            crash.Controls.Add(bc);
            ModernButton allPreview = CreatePreviewButton(new Point(bc.Right + 20, bc.Top));
            allPreview.Text = "预览已修改的所有配置";
            allPreview.Size = new Size(236, 40);
            allPreview.Click += delegate
            {
                try { ShowPreview(CreateFullPreview(), "全部设置预览"); }
                catch (Exception ex) { LanguageManager.Show(this, ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            };
            crash.Controls.Add(allPreview);
            page.AddCard(crash);
            if (_blueScreenStyleSwitchSupported)
            {
                CardPanel styleSwitch = new CardPanel { Height = 176 };
                Label switchTitle = Ui.Label("蓝屏版本效果", 13F, FontStyle.Bold, Ui.Text);
                switchTitle.Location = new Point(22, 18);
                styleSwitch.Controls.Add(switchTitle);
                Label switchDesc = Ui.Label("在当前新版蓝屏和 Windows 10 旧版蓝屏效果之间切换", 9F, FontStyle.Regular, Ui.Muted);
                switchDesc.Location = new Point(22, 52);
                styleSwitch.Controls.Add(switchDesc);
                _blueScreenStyleButton = new ModernButton { Text = "切换为老版本蓝屏效果", Location = new Point(22, 102), Size = new Size(210, 40) };
                _blueScreenStyleButton.Click += delegate { ToggleBlueScreenStyle(); };
                styleSwitch.Controls.Add(_blueScreenStyleButton);
                page.AddCard(styleSwitch);
            }
            CardPanel tools = new CardPanel { Height = 156 };
            Label toolsTitle = Ui.Label("工具", 13F, FontStyle.Bold, Ui.Text);
            toolsTitle.Location = new Point(22, 18);
            tools.Controls.Add(toolsTitle);
            Label toolsDesc = Ui.Label("触发蓝屏前可刷新磁盘写入缓存，降低数据丢失风险", 9F, FontStyle.Regular, Ui.Muted);
            toolsDesc.Location = new Point(22, 52);
            tools.Controls.Add(toolsDesc);
            ModernButton removeHooks = new ModernButton { Text = "卸载所有钩子", Location = new Point(22, 96), Size = new Size(160, 40) };
            removeHooks.Click += delegate { SendCommand("RE", "卸载钩子命令已发送"); };
            tools.Controls.Add(removeHooks);
            ModernButton flushDisks = new ModernButton { Text = "刷新所有磁盘", Location = new Point(removeHooks.Right + 20, removeHooks.Top), Size = new Size(150, 40) };
            flushDisks.Click += delegate { SendCommand("FH", "刷新磁盘命令已发送"); };
            tools.Controls.Add(flushDisks);
            page.AddCard(tools);
            CardPanel unload = new CardPanel { Height = 214 };
            Label unloadTitle = Ui.Label("卸载驱动设置", 13F, FontStyle.Bold, Ui.Text);
            unloadTitle.Location = new Point(22, 18);
            unload.Controls.Add(unloadTitle);
            Label unloadDesc = Ui.Label("开启时关闭窗口自动恢复所有钩子，关闭时不恢复钩子，即使驱动卸载钩子仍能生效", 9F, FontStyle.Regular, Ui.Muted);
            unloadDesc.Location = new Point(22, 51);
            unloadDesc.MaximumSize = new Size(860, 0);
            unload.Controls.Add(unloadDesc);
            CheckBox restoreHooks = Ui.CheckBox("卸载驱动时恢复所有钩子", true);
            restoreHooks.Location = new Point(22, 96);
            unload.Controls.Add(restoreHooks);
            CheckBox keepDriver = Ui.CheckBox("关闭程序后不卸载驱动", false);
            keepDriver.Location = new Point(22, 170);
            unload.Controls.Add(keepDriver);
            ModernButton applyUnload = new ModernButton
            {
                Text = "应用卸载设置",
                Location = new Point(275, 130),
                Size = new Size(144, 40)
            };
            applyUnload.Click += delegate { SendCommand(restoreHooks.Checked ? "UU 1" : "UU 0"); };
            unload.Controls.Add(applyUnload);
            keepDriver.CheckedChanged += delegate
            {
                Program.KeepDriverLoadedAfterExit = keepDriver.Checked;
                if (keepDriver.Checked) { restoreHooks.Enabled = false; applyUnload.Enabled = false; LanguageManager.Show(unload, "已设置关闭程序后不卸载驱动。", "卸载驱动设置", MessageBoxButtons.OK, MessageBoxIcon.Information); }
                else { restoreHooks.Enabled = true; applyUnload.Enabled = true; LanguageManager.Show(unload, "已设置关闭程序后卸载驱动。", "卸载驱动设置", MessageBoxButtons.OK, MessageBoxIcon.Information); }
            };
            page.AddCard(unload);
            return page;
        }

        private void ToggleBlueScreenStyle()
        {
            bool useWindows10Effect = !Program.ForceWindows10BlueScreenEffect;
            string command = useWindows10Effect ? "FR 0" : "FR 1";
            string successMessage = useWindows10Effect ? "已切换为老版本蓝屏效果" : "已切换为新版本蓝屏效果";
            if (!TrySendCommand(command, successMessage)) return;
            Program.ForceWindows10BlueScreenEffect = useWindows10Effect;
            _blueScreenStyleButton.Text = useWindows10Effect ? "切换为新版本蓝屏效果" : "切换为老版本蓝屏效果";
            SetQrNavigationVisible(_qrSupported || useWindows10Effect);
            if (useWindows10Effect && _changeTextPage != null && _changeTextPage.HasPreviewConfiguration) TrySendCommandWithoutPrompt(_changeTextPage.BuildAppliedProtocolCommand(true, _failedOperationApplied));
        }

        private void SetQrNavigationVisible(bool visible)
        {
            ModernButton qrButton;
            if (!_navButtons.TryGetValue("qr", out qrButton)) return;
            qrButton.Visible = visible;
            int y = 102;
            foreach (ModernButton button in _navButtonOrder)
            {
                bool buttonVisible = button != qrButton || visible;
                button.Visible = buttonVisible;
                if (!buttonVisible) continue;
                button.Top = y;
                y += 50;
            }
        }

        private static ModernButton CreatePreviewButton(Point location)
        {
            return new ModernButton
            {
                Text = "预览",
                Location = location,
                Size = new Size(100, 38),
                BaseColor = Ui.CardAlt
            };
        }

        private PreviewSnapshot CreateDefaultPreview()
        {
            return PreviewSnapshot.CreateDefault(_windows7);
        }

        private PreviewSnapshot CreateFullPreview()
        {
            PreviewSnapshot snapshot = CreateDefaultPreview();
            if (_stopCodeApplied) snapshot.StopCode = _appliedStopCode;
            if (_failedOperationApplied) snapshot.FailedOperation = _appliedFailedOperation;
            if (_windows7)
            {
                if (_windows7ColorsApplied)
                {
                    snapshot.Foreground = _appliedWindows7ForegroundColor;
                    snapshot.Background = _appliedWindows7BackgroundColor;
                }
            }
            else
            {
                if (_backgroundColorApplied) snapshot.Background = _appliedBackgroundColor;
                if (_textColorsApplied)
                {
                    snapshot.TextBackground = _appliedTextBackgroundColor;
                    snapshot.Foreground = _appliedTextForegroundColor;
                }
            }
            if (_changeTextPage != null && _changeTextPage.HasPreviewConfiguration)
            {
                snapshot.ReplacementTexts.AddRange(_changeTextPage.GetAppliedPreviewTexts());
                snapshot.SkipPercent = _changeTextPage.SkipPercent;
                snapshot.ChangeTextFillMode = _changeTextPage.FillMode;
            }
            snapshot.Rainbow = _rainbowPreviewEnabled;
            return snapshot;
        }

        private void ShowPreview(PreviewSnapshot snapshot, string title)
        {
            try
            {
                if (_qrEditorPage != null) _qrEditorPage.ApplyToPreview(snapshot);
                using (PreviewForm preview = new PreviewForm(snapshot, title)) preview.ShowDialog(this);
            }
            catch (Exception ex)
            {
                LanguageManager.Show(this, ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
        private PageView BuildManualPage()
        {
            PageView page = new PageView("手动发送命令", "输入原始命令字符串并发送");
            CardPanel card = new CardPanel { Height = 350 };
            TextBox cmdBox = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Vertical,
                Location = new Point(22, 22),
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                Font = new Font("Consolas", 10F),
                BorderStyle = BorderStyle.FixedSingle,
                Text = "SP TEST"
            };
            cmdBox.Size = new Size(card.Width - 44, 220);
            card.Controls.Add(cmdBox);
            ModernButton sendBtn = new ModernButton
            {
                Text = "发送命令",
                Location = new Point(22, 260),
                Size = new Size(140, 40),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            sendBtn.Click += (s, e) =>
            {
                string command = cmdBox.Text;
                if (string.IsNullOrWhiteSpace(command))
                {
                    LanguageManager.Show(page.FindForm(), "请输入命令", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                List<string> commands = new List<string>();
                foreach (string line in command.Split('\n'))
                {
                    string cleaned = line.Replace("\r", "");
                    if (!string.IsNullOrWhiteSpace(cleaned)) commands.Add(cleaned);
                }
                if (commands.Count == 0) return;
                if (!ConfirmCommand(string.Join("\n", commands.ToArray()))) return;
                try { foreach (string decoded in commands) _client.Send(decoded); } catch (Exception ex) { LanguageManager.Show(this, BuildDeviceError(ex), "命令发送失败", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            };
            card.Controls.Add(sendBtn);
            EventHandler resizeCommandBox = delegate
            {
                int width = Math.Max(1, card.ClientSize.Width - cmdBox.Left - card.Padding.Right);
                int height = Math.Max(1, sendBtn.Top - cmdBox.Top - card.Padding.Top + 4);
                cmdBox.Size = new Size(width, height);
            };
            card.Resize += resizeCommandBox;
            sendBtn.LocationChanged += resizeCommandBox;
            page.AddCard(card, true);
            return page;
        }

        private void ShowPage(string key)
        {
            PageView page;
            if (!_pages.TryGetValue(key, out page) || page == _visiblePage) return;
            _content.SuspendLayout();
            try
            {
                if (_visiblePage != null) _visiblePage.Hide();
                _visiblePage = page;
                _visiblePage.Show();
            }
            finally
            {
                _content.ResumeLayout();
            }
            if (LanguageManager.IsEnglish && IsHandleCreated) BeginInvoke(new MethodInvoker(delegate { LanguageManager.Refresh(page); }));
            foreach (KeyValuePair<string, ModernButton> item in _navButtons) item.Value.SelectedState = item.Key == key;
        }

        private void ProbeDevice(bool showMessage)
        {
            try
            {
                if (_qrEditorPage != null) _qrEditorPage.LoadRectangleDescription();
                else _client.Probe();
                SetDeviceStatus(true, "驱动已连接");
                if (showMessage) LanguageManager.Show(this, "已成功打开 " + DeviceClient.DevicePath, "设备检测", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                SetDeviceStatus(false, "设备不可用");
                if (showMessage) LanguageManager.Show(this, BuildDeviceError(ex), "无法连接驱动", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void SetDeviceStatus(bool connected, string text)
        {
            _statusDot.BackColor = connected ? Ui.Green : Ui.Red;
            _statusLabel.Text = text;
            _statusLabel.ForeColor = connected ? Ui.Green : Ui.Red;
        }

        private void SendCommand(string command, string successMessage)
        {
            TrySendCommand(command, successMessage);
        }

        private void SendCommand(string command)
        {
            if (ConfirmCommand(command)) TrySendCommandWithoutPrompt(command);
        }

        private bool ConfirmCommand(string command)
        {
            string preview = command;
            if (preview.Length > 600) preview = preview.Substring(0, 600) + "\n……（命令过长，已省略其余 " + (command.Length - 600).ToString(CultureInfo.InvariantCulture) + " 个字符）";
            return LanguageManager.Show(this, $"是否发送此条命令？\n{preview}", "确认", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes;
        }

        private bool TrySendCommand(string command, string successMessage, bool wait = false)
        {
            try
            {
                if (!ConfirmCommand(command)) return false;
                _client.Send(command);
                SetDeviceStatus(true, "驱动已连接");
                if (wait) System.Threading.Thread.Sleep(1000);
                LanguageManager.Show(this, successMessage, "命令已发送", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return true;
            }
            catch (Exception ex)
            {
                SetDeviceStatus(false, "发送失败");
                LanguageManager.Show(this, BuildDeviceError(ex), "命令发送失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
        }

        private bool TrySendCommandWithoutPrompt(string command)
        {
            try
            {
                _client.Send(command);
                SetDeviceStatus(true, "驱动已连接");
                return true;
            }
            catch
            {
                SetDeviceStatus(false, "发送失败");
                return false;
            }
        }

        private bool TrySendLargeCommand(string command, string confirmationMessage, string successMessage)
        {
            try
            {
                if (!ConfirmCommand(command)) return false;
                _client.Send(command);
                SetDeviceStatus(true, "驱动已连接");
                LanguageManager.Show(this, successMessage, "应用成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return true;
            }
            catch (Exception ex)
            {
                SetDeviceStatus(false, "发送失败");
                LanguageManager.Show(this, BuildDeviceError(ex), "应用失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
        }

        internal static string ValidateProtocolText(string value, bool rejectQuote)
        {
            if (value == null) value = string.Empty;
            if (value.IndexOf('\0') >= 0) throw new InvalidOperationException("文本不能包含 NUL 字符");
            if (rejectQuote && value.IndexOf('"') >= 0) throw new InvalidOperationException("驱动协议不支持字符串中的双引号");
            return value.Replace("\r", " ").Replace("\n", " ");
        }

        private static string BuildDeviceError(Exception ex)
        {
            return "无法访问 " + DeviceClient.DevicePath + "\n\n" + ex;
        }
    }

    internal sealed class BugCheckCallbackPage : PageView
    {
        private enum StepKind { StopCode, FailedOperation, Background, TextColors, Qr, Rainbow, ChangeText, DisplayString }

        private static readonly string[] StepNames = { "终止代码", "失败的操作", "屏幕背景色", "文字配色", "二维码图像", "彩虹蓝屏", "替换文本", "显示字符串/图片" };
        private readonly bool _windows7;
        private readonly QrEditorPage _qrEditor;
        private readonly Action<string> _send;
        private readonly PreviewRequestHandler _preview;
        private readonly Func<bool> _failedOperationSet;
        private readonly RectDescriptionRequestHandler _readRectDescription;
        private readonly ListBox _steps;
        private readonly CallbackActionComboBox _action;
        private readonly Label _inputLabel;
        private readonly TextBox _text;
        private readonly ColorPickerBox _background;
        private readonly ColorPickerBox _textBackground;
        private readonly ColorPickerBox _foreground;
        private readonly Label _qrStatus;
        private readonly QrEditorPage _qrEditorFull;
        private readonly ChangeTextEditor _changeTextEditor;
        private readonly TableLayoutPanel _editorFields;
        private readonly Panel _editorHost;
        private readonly Panel _displayStringHost;
        private readonly DisplayStringsPage _displayStringEditor;
        private readonly LargeCommandRequestHandler _sendLargeDisplayString;
        private readonly Label _rainbowStatus;
        private readonly ModernButton _add;
        private readonly ModernButton _replace;
        private readonly ModernButton _up;
        private readonly ModernButton _down;
        private readonly ModernButton _remove;
        private readonly ModernButton _previewButton;
        private readonly ModernButton _register;
        private QrConfiguration _qr;

        public BugCheckCallbackPage(bool windows7, QrEditorPage qrEditor, Action<string> send, PreviewRequestHandler preview, Func<bool> failedOperationSet, RectDescriptionRequestHandler readRectDescription, LargeCommandRequestHandler sendLarge) : base("蓝屏回调", "选择蓝屏出现时要应用的外观设置，步骤将从上到下执行。")
        {
            _windows7 = windows7;
            _qrEditor = qrEditor;
            _send = send;
            _preview = preview;
            _failedOperationSet = failedOperationSet;
            _readRectDescription = readRectDescription;
            _sendLargeDisplayString = sendLarge;
            CardPanel card = new CardPanel
            {
                Size = new Size(800, 600),
                MinimumSize = new Size(800, 600)
            };
            TableLayoutPanel layout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 2,
                RowCount = 5,
                Margin = Padding.Empty
            };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 320F));
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            card.Controls.Add(layout);
            Label stepsTitle = Ui.Label("执行顺序", 13F, FontStyle.Bold, Ui.Text);
            stepsTitle.Margin = new Padding(0, 0, 24, 12);
            layout.Controls.Add(stepsTitle, 0, 0);
            _steps = new ListBox
            {
                Dock = DockStyle.Fill,
                Margin = new Padding(0, 0, 24, 12),
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                IntegralHeight = false
            };
            layout.Controls.Add(_steps, 0, 1);
            layout.SetRowSpan(_steps, 3);
            FlowLayoutPanel orderButtons = CreateButtonRow(new Padding(0, 0, 14, 0));
            orderButtons.WrapContents = false;
            orderButtons.AutoSize = false;
            orderButtons.Height = 40;
            orderButtons.MinimumSize = new Size(300, 40);
            _up = AddButton(orderButtons, "上移", 88, () => MoveStep(-1));
            _down = AddButton(orderButtons, "下移", 88, () => MoveStep(1));
            _remove = AddButton(orderButtons, "删除", 88, RemoveStep);
            layout.Controls.Add(orderButtons, 0, 4);
            Label editTitle = Ui.Label("步骤设置", 13F, FontStyle.Bold, Ui.Text);
            editTitle.Margin = new Padding(0, 0, 0, 12);
            layout.Controls.Add(editTitle, 1, 0);
            _action = new CallbackActionComboBox
            {
                Dock = DockStyle.Fill,
                Margin = new Padding(0, 0, 0, 12),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                FormattingEnabled = true
            };
            _action.Format += delegate (object sender, ListControlConvertEventArgs e)
            {
                e.Value = LanguageManager.T(StepNames[(int)(StepKind)e.ListItem]);
            };
            _action.Items.Add(StepKind.StopCode);
            _action.Items.Add(StepKind.FailedOperation);
            if (!windows7)
            {
                _action.Items.Add(StepKind.Background);
                _action.Items.Add(StepKind.TextColors);
                _action.Items.Add(StepKind.ChangeText);
                _action.Items.Add(StepKind.DisplayString);
                if (qrEditor != null) _action.Items.Add(StepKind.Qr);
                _action.Items.Add(StepKind.Rainbow);
            }
            layout.Controls.Add(_action, 1, 1);

            TableLayoutPanel editor = _editorFields = new TableLayoutPanel
            {
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Dock = DockStyle.Top,
                ColumnCount = 1,
                Margin = Padding.Empty
            };
            editor.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            _inputLabel = Ui.Label(string.Empty, 9F, FontStyle.Regular, Ui.Muted);
            _text = Ui.TextBox(string.Empty, false);
            _text.Dock = DockStyle.Fill;
            _background = new ColorPickerBox("屏幕背景 ARGB", 0xFF0077D6u);
            _textBackground = new ColorPickerBox("文字背景 ARGB", 0u);
            _foreground = new ColorPickerBox("文字前景 ARGB", 0xFFFFFFFFu);
            _qrStatus = Ui.Label(string.Empty, 9F, FontStyle.Regular, Ui.Muted);
            _rainbowStatus = Ui.Label(string.Empty, 9F, FontStyle.Regular, Ui.Muted);
            _rainbowStatus.Dock = DockStyle.Fill;
            foreach (Control field in new Control[] { _inputLabel, _text, _background, _textBackground, _foreground, _qrStatus, _rainbowStatus })
            {
                field.Margin = new Padding(0, 0, 0, 8);
                editor.Controls.Add(field, 0, editor.RowCount++);
                editor.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            }
            _qrEditorFull = windows7 || qrEditor == null ? null : new QrEditorPage(sendLarge, readRectDescription, false);
            _changeTextEditor = new ChangeTextEditor { IsFailedOperationSet = failedOperationSet, Dock = DockStyle.Fill, Visible = false };
            _editorHost = new Panel { Dock = DockStyle.Fill, Margin = Padding.Empty, BackColor = Color.Transparent };
            if (_qrEditorFull != null)
            {
                _qrEditorFull.Visible = false;
                _editorHost.Controls.Add(_qrEditorFull);
            }
            _editorHost.Controls.Add(editor);
            _editorHost.Controls.Add(_changeTextEditor);
            _displayStringHost = new Panel { Dock = DockStyle.Fill, AutoScroll = true, AutoScrollMinSize = new Size(980, 640), BackColor = Color.Transparent, Visible = false };
            _displayStringEditor = new DisplayStringsPage(null, null, preview, true);
            _displayStringHost.Controls.Add(_displayStringEditor);
            _editorHost.Controls.Add(_displayStringHost);
            layout.Controls.Add(_editorHost, 1, 2);
            FlowLayoutPanel editButtons = CreateButtonRow(new Padding(0, 0, 0, 12));
            _add = AddButton(editButtons, "添加步骤", 104, () => SaveStep(false));
            _replace = AddButton(editButtons, "更新选中步骤", 140, () => SaveStep(true));
            layout.Controls.Add(editButtons, 1, 3);
            FlowLayoutPanel submitButtons = CreateButtonRow(Padding.Empty);
            _previewButton = AddButton(submitButtons, "预览外观", 104, () => RunAction(Preview));
            _register = AddButton(submitButtons, "注册回调", 140, () => RunAction(Register));
            _register.BaseColor = Ui.Accent;
            layout.Controls.Add(submitButtons, 1, 4);
            _steps.SelectedIndexChanged += delegate { LoadSelectedStep(); };
            _action.SelectedIndexChanged += delegate
            {
                if (_action.SelectedIndex < 0) return;
                UpdateEditor();
                UpdateButtons();
            };
            _action.SelectedIndex = 0;
            AddCard(card, true);
        }

        private sealed class CallbackActionComboBox : NoWheelComboBox
        {
            public void RefreshLabels() { RefreshItems(); }
        }

        public void RefreshActionLabels() { _action.RefreshLabels(); }

        private static FlowLayoutPanel CreateButtonRow(Padding margin)
        {
            return new FlowLayoutPanel
            {
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Dock = DockStyle.Fill,
                Margin = margin
            };
        }

        private static ModernButton AddButton(FlowLayoutPanel parent, string text, int width, Action click)
        {
            ModernButton button = new ModernButton
            {
                Text = text,
                Size = new Size(width, 38),
                Margin = new Padding(0, 0, 10, 0),
                BaseColor = Ui.CardAlt
            };
            button.Click += delegate { click(); };
            parent.Controls.Add(button);
            return button;
        }

        private void UpdateEditor()
        {
            StepKind kind = (StepKind)_action.SelectedItem;
            bool isText = kind == StepKind.StopCode || kind == StepKind.FailedOperation;
            _editorFields.Visible = kind != StepKind.ChangeText && kind != StepKind.DisplayString;
            _displayStringHost.Visible = kind == StepKind.DisplayString;
            _changeTextEditor.Visible = kind == StepKind.ChangeText;
            _text.Visible = _inputLabel.Visible = isText;
            _inputLabel.Text = kind == StepKind.StopCode ? "要显示的终止代码" : "要显示的文件名或说明";
            _background.Visible = kind == StepKind.Background;
            _textBackground.Visible = _foreground.Visible = kind == StepKind.TextColors;
            _qrStatus.Visible = kind == StepKind.Qr;
            if (_qrEditorFull != null)
            {
                _qrEditorFull.Visible = kind == StepKind.Qr;
                if (kind == StepKind.Qr)
                {
                    try { _qrEditorFull.LoadRectangleDescription(); }
                    catch { }
                }
            }
            _qrStatus.Text = _qr == null ? "在下方画板绘制，添加步骤时将自动使用当前画板内容。" : "已记录 " + _qr.Dimensions + "，添加步骤时将自动使用当前画板内容。";
        }

        private void UpdateButtons()
        {
            int index = _steps.SelectedIndex;
            StepKind kind = (StepKind)_action.SelectedItem;
            int lastIndex = _steps.Items.Count - 1;
            bool hasFinalStep = IsFinalStep(lastIndex);
            _add.Enabled = !hasFinalStep;
            _add.BaseColor = hasFinalStep ? SystemColors.Control : Ui.Accent;
            _up.Enabled = CanMoveStep(index, index - 1);
            _down.Enabled = CanMoveStep(index, index + 1);
            _remove.Enabled = index >= 0;
            _replace.Enabled = CanReplaceStep(index, kind);
            _previewButton.Enabled = _register.Enabled = _steps.Items.Count > 0;
            bool hasDisplayString = lastIndex >= 0 && ((CallbackStep)_steps.Items[lastIndex]).Kind == StepKind.DisplayString;
            _rainbowStatus.Text = hasDisplayString ? "请先删除显示字符串/图片步骤，再添加新步骤。" : hasFinalStep ? "请先删除彩虹蓝屏，再添加步骤。" : "彩虹蓝屏固定为最后一步。";
            _rainbowStatus.Visible = hasFinalStep || kind == StepKind.Rainbow;
        }

        private static bool RequiresLastPosition(StepKind kind)
        {
            return kind == StepKind.Rainbow || kind == StepKind.DisplayString;
        }

        private bool IsFinalStep(int index)
        {
            return index >= 0 && index < _steps.Items.Count && RequiresLastPosition(((CallbackStep)_steps.Items[index]).Kind);
        }

        private bool CanMoveStep(int index, int target)
        {
            return index >= 0 && target >= 0 && target < _steps.Items.Count && !IsFinalStep(index) && !IsFinalStep(target);
        }

        private bool CanReplaceStep(int index, StepKind kind)
        {
            if (index < 0 || index >= _steps.Items.Count) return false;
            if (IsFinalStep(index)) return index == _steps.Items.Count - 1 && kind == StepKind.DisplayString && ((CallbackStep)_steps.Items[index]).Kind == kind;
            return !RequiresLastPosition(kind) || index == _steps.Items.Count - 1;
        }

        private void LoadSelectedStep()
        {
            CallbackStep step = _steps.SelectedItem as CallbackStep;
            if (step != null)
            {
                _action.SelectedItem = step.Kind;
                _text.Text = step.Text ?? string.Empty;
                _qr = step.Qr;
                if (step.Kind == StepKind.Background) _background.Value = step.FirstColor;
                if (step.Kind == StepKind.TextColors)
                {
                    _textBackground.Value = step.FirstColor;
                    _foreground.Value = step.SecondColor;
                }
                if (step.Kind == StepKind.ChangeText) _changeTextEditor.LoadTexts(step.ChangeTextTexts, step.ChangeTextMode, step.ChangeTextTargetCount);
                if (step.Kind == StepKind.DisplayString) _displayStringEditor.LoadConfiguration(step.DisplayStringConfig);
                UpdateEditor();
            }
            UpdateButtons();
        }

        private void EnsureQrAvailable()
        {
            if (_qrEditor == null || (!Program.IsQrCustomizationSupported() && !Program.ForceWindows10BlueScreenEffect)) throw new InvalidOperationException("请先在「特效与触发」切换到支持二维码的蓝屏样式。");
        }

        private void CaptureQr()
        {
            QrConfiguration configuration = _qrEditorFull.CaptureSilently();
            if (configuration == null) return;
            _qr = configuration;
        }

        private void SaveStep(bool replace)
        {
            RunAction(delegate
            {
                int index = _steps.SelectedIndex;
                StepKind kind = (StepKind)_action.SelectedItem;
                if (replace ? !CanReplaceStep(index, kind) : IsFinalStep(_steps.Items.Count - 1)) return;
                CallbackStep step = new CallbackStep { Kind = kind };
                switch (step.Kind)
                {
                    case StepKind.StopCode:
                    case StepKind.FailedOperation:
                        step.Text = MainForm.ValidateProtocolText(_text.Text, true).Trim();
                        if (step.Text.Length == 0) throw new InvalidOperationException("请填写要显示的文本。");
                        byte[] encoded = Encoding.Default.GetBytes(step.Text);
                        if (Array.IndexOf(encoded, (byte)'"') >= 0 || Array.IndexOf(encoded, (byte)0) >= 0) throw new InvalidOperationException("文本转为驱动编码后包含双引号或空字符。");
                        break;
                    case StepKind.Background:
                        step.FirstColor = _background.Value;
                        break;
                    case StepKind.TextColors:
                        step.FirstColor = _textBackground.Value;
                        step.SecondColor = _foreground.Value;
                        break;
                    case StepKind.Qr:
                        EnsureQrAvailable();
                        CaptureQr();
                        if (_qr == null) throw new InvalidOperationException("二维码画板无效或尚未读取到驱动尺寸。");
                        step.Qr = _qr;
                        break;
                    case StepKind.DisplayString:
                        step.DisplayStringConfig = _displayStringEditor.CaptureConfiguration();
                        break;
                    case StepKind.ChangeText:
                        step.ChangeTextTexts = _changeTextEditor.GetPreviewTexts();
                        step.ChangeTextMode = _changeTextEditor.SelectedMode;
                        step.ChangeTextTargetCount = _changeTextEditor.RenderCount;
                        step.ChangeTextCommand = ChangeTextPage.BuildProtocolCommand(step.ChangeTextTexts, step.ChangeTextMode, Program.ForceWindows10BlueScreenEffect, _failedOperationSet(), step.ChangeTextTargetCount);
                        break;
                }
                if (replace) _steps.Items[index] = step;
                else index = _steps.Items.Add(step);
                _steps.SelectedIndex = index;
                UpdateButtons();
            });
        }

        private void MoveStep(int offset)
        {
            int index = _steps.SelectedIndex;
            int target = index + offset;
            if (!CanMoveStep(index, target)) return;
            object step = _steps.Items[index];
            _steps.Items.RemoveAt(index);
            _steps.Items.Insert(target, step);
            _steps.SelectedIndex = target;
            UpdateButtons();
        }

        private void RemoveStep()
        {
            int index = _steps.SelectedIndex;
            if (index < 0) return;
            _steps.Items.RemoveAt(index);
            _steps.SelectedIndex = Math.Min(index, _steps.Items.Count - 1);
            UpdateButtons();
        }

        private void Preview()
        {
            PreviewSnapshot snapshot = PreviewSnapshot.CreateDefault(_windows7);
            foreach (CallbackStep step in _steps.Items) step.ApplyToPreview(snapshot);
            _preview(snapshot, "蓝屏回调外观预览");
        }

        private static string EscapeRcCommand(string value)
        {
            return value.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }

        private void Register()
        {
            if (_steps.Items.Count == 0) return;
            StringBuilder command = new StringBuilder("RC");
            bool hasImages = false;
            foreach (CallbackStep step in _steps.Items)
            {
                if (step.Kind == StepKind.Qr)
                {
                    EnsureQrAvailable();
                    if (!_qrEditor.MatchesCurrentDimensions(step.Qr) && (_qrEditorFull == null || !_qrEditorFull.MatchesCurrentDimensions(step.Qr))) throw new InvalidOperationException("二维码尺寸已变更。请重新读取画板图像并更新相应步骤。");
                }
                if (step.Kind == StepKind.DisplayString && step.DisplayStringConfig.HasImages) hasImages = true;
                command.Append(" \"").Append(EscapeRcCommand(step.BuildCommand())).Append('"');
            }
            if (hasImages && _sendLargeDisplayString != null)
                _sendLargeDisplayString(command.ToString(), "是否注册当前回调？", "回调已注册");
            else _send(command.ToString());
        }

        private void RunAction(Action action)
        {
            try { action(); }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "蓝屏回调设置", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private sealed class CallbackStep
        {
            public StepKind Kind;
            public string Text;
            public uint FirstColor;
            public uint SecondColor;
            public QrConfiguration Qr;
            public List<string> ChangeTextTexts;
            public int ChangeTextMode;
            public int ChangeTextTargetCount;
            public string ChangeTextCommand;
            public DisplayStringsPage.Configuration DisplayStringConfig;

            public string BuildCommand()
            {
                switch (Kind)
                {
                    case StepKind.StopCode: return "SP " + Text;
                    case StepKind.FailedOperation: return "WF " + Text;
                    case StepKind.Background: return "CR " + FirstColor.ToString(CultureInfo.InvariantCulture);
                    case StepKind.TextColors: return "CC " + FirstColor.ToString(CultureInfo.InvariantCulture) + " " + SecondColor.ToString(CultureInfo.InvariantCulture);
                    case StepKind.Qr: return Qr.BuildCommand();
                    case StepKind.Rainbow: return "RD";
                    case StepKind.ChangeText: return ChangeTextCommand;
                    case StepKind.DisplayString: return DisplayStringConfig.Command;
                    default: throw new InvalidOperationException("未知的蓝屏回调步骤。");
                }
            }

            public void ApplyToPreview(PreviewSnapshot snapshot)
            {
                switch (Kind)
                {
                    case StepKind.StopCode: snapshot.StopCode = Text; break;
                    case StepKind.FailedOperation: snapshot.FailedOperation = Text; break;
                    case StepKind.Background: snapshot.Background = Color.FromArgb(unchecked((int)FirstColor)); break;
                    case StepKind.TextColors: snapshot.TextBackground = Color.FromArgb(unchecked((int)FirstColor)); snapshot.Foreground = Color.FromArgb(unchecked((int)SecondColor)); break;
                    case StepKind.Qr: Qr.ApplyToPreview(snapshot); break;
                    case StepKind.Rainbow: snapshot.Rainbow = true; break;
                    case StepKind.DisplayString:
                        DisplayStringConfig.ApplyToPreview(snapshot);
                        break;
                    case StepKind.ChangeText:
                        if (ChangeTextTexts != null)
                        {
                            snapshot.ReplacementTexts.AddRange(ChangeTextTexts);
                            snapshot.SkipPercent = (ChangeTextMode & 1) != 0;
                            snapshot.ChangeTextFillMode = ((ChangeTextMode & 6) == 6) ? 0 : (ChangeTextMode & 6);
                        }
                        break;
                }
            }

            public override string ToString()
            {
                string detail;
                switch (Kind)
                {
                    case StepKind.Background: detail = FirstColor.ToString("X8", CultureInfo.InvariantCulture); break;
                    case StepKind.TextColors: detail = FirstColor.ToString("X8", CultureInfo.InvariantCulture) + " / " + SecondColor.ToString("X8", CultureInfo.InvariantCulture); break;
                    case StepKind.Qr: detail = Qr.Dimensions; break;
                    case StepKind.Rainbow: return LanguageManager.T(StepNames[(int)Kind]);
                    case StepKind.ChangeText: detail = (ChangeTextTexts == null ? 0 : ChangeTextTexts.Count).ToString(CultureInfo.InvariantCulture) + LanguageManager.T(" 条文本"); break;
                    case StepKind.DisplayString: detail = DisplayStringConfig.Items.Count.ToString(CultureInfo.InvariantCulture); break;
                    default: detail = Text; break;
                }
                return LanguageManager.T(StepNames[(int)Kind]) + "  " + detail;
            }
        }
    }

    internal enum PreviewKind
    {
        Full,
        Windows7StopCode,
        Windows7FailedOperation,
        Windows7Colors,
        Windows7DisplayString,
        Windows7Rainbow,
        ModernStopCode,
        ModernBackground,
        ModernTextColors,
        ModernChangeText,
        ModernDisplayStrings,
        ModernRainbow
    }

    internal static class BsodQrPattern
    {
        private static readonly string[] Rows =
        {
            "#######.##.#.#.##.#######",
            "#.....#.###.....#.#.....#",
            "#.###.#.##....#...#.###.#",
            "#.###.#.#..#.##.#.#.###.#",
            "#.###.#....#.#.##.#.###.#",
            "#.....#.#.#.#.#...#.....#",
            "#######.#.#.#.#.#.#######",
            ".........###..##.........",
            "##..###..##...#....#.####",
            "...#.#..#..#..####..##.#.",
            "#.########.######..####..",
            "##...#.###..#.....##..##.",
            "#.#..##....##..#.##..####",
            "##.#...##..#.#####..#..#.",
            "......#.####.#.#...####..",
            "..###...#.###.###.###.##.",
            "##...####.#....########..",
            "........##.#..#.#...#....",
            "#######..#.####.#.#.#....",
            "#.....#.###...#.#...####.",
            "#.###.#.##......#######.#",
            "#.###.#...##..###.##..#..",
            "#.###.#...###.#.###..#.#.",
            "#.....#.#...#.#...######.",
            "#######.##.##.##......###"
        };

        public static readonly Color CodeColor = Color.FromArgb(0, 120, 215);

        public static void Draw(Graphics graphics, RectangleF bounds)
        {
            Draw(graphics, bounds, CodeColor);
        }

        public static void Draw(Graphics graphics, RectangleF bounds, Color codeColor)
        {
            float side = Math.Min(bounds.Width, bounds.Height);
            float left = bounds.Left + (bounds.Width - side) / 2F;
            float top = bounds.Top + (bounds.Height - side) / 2F;
            using (Brush white = new SolidBrush(Color.White)) graphics.FillRectangle(white, left, top, side, side);
            float quiet = side * (24F / 284F);
            float codeSize = side - (quiet * 2F);
            float module = codeSize / 25F;
            using (Brush code = new SolidBrush(Color.FromArgb(255, codeColor.R, codeColor.G, codeColor.B)))
            {
                for (int row = 0; row < Rows.Length; row++)
                {
                    for (int column = 0; column < Rows[row].Length; column++)
                    {
                        if (Rows[row][column] != '#') continue;
                        float x0 = left + quiet + (column * module);
                        float y0 = top + quiet + (row * module);
                        float x1 = left + quiet + ((column + 1) * module);
                        float y1 = top + quiet + ((row + 1) * module);
                        graphics.FillRectangle(code, x0, y0, Math.Max(1F, x1 - x0), Math.Max(1F, y1 - y0));
                    }
                }
            }
        }
    }

    internal sealed class PreviewSnapshot
    {
        public PreviewKind Kind;
        public bool Windows7;
        public bool Windows8;
        public bool Windows11New;
        public bool SkipPercent;
        public int ChangeTextFillMode;
        public Color Background;
        public Color Foreground;
        public Color TextBackground;
        public string StopCode;
        public string FailedOperation;
        public bool Rainbow;
        public int QrWidth;
        public int QrLength;
        public uint[] QrPixels;
        public readonly List<string> ReplacementTexts = new List<string>();
        public readonly List<PreviewTextItem> DisplayItems = new List<PreviewTextItem>();
        public readonly List<object> CallbackDisplayItems = new List<object>();
        public readonly List<PreviewImageItem> DisplayImages = new List<PreviewImageItem>();

        public static PreviewSnapshot CreateDefault(bool windows7)
        {
            bool windows8 = !windows7 && Program.IsWindows8();
            Color modernBlue = windows8 ? Color.FromArgb(32, 103, 178) : Color.FromArgb(0, 120, 212);
            bool windows11New = !windows7 && Program.IsWindows11NewBlueScreen() && !Program.ForceWindows10BlueScreenEffect;
            return new PreviewSnapshot
            {
                Kind = PreviewKind.Full,
                Windows7 = windows7,
                Windows8 = windows8,
                Windows11New = windows11New,
                Background = windows7 ? Color.FromArgb(0, 0, 128) : (windows11New ? Color.Black : modernBlue),
                Foreground = Color.White,
                TextBackground = windows7 ? Color.Transparent : (windows11New ? Color.Black : modernBlue),
                StopCode = null
            };
        }
    }

    internal sealed class PreviewTextItem
    {
        public string Text;
        public uint TextSize;
        public Color TextBackground;
        public Color TextForeground;
        public Color ScreenBackground;
        public uint X;
        public uint Y;
        public bool ClearScreen;
        public RectangleF ClearRect;
        public bool Monospace;
        public bool VgaText;
        public bool Vga80x25;
        public int VgaBackground;
        public int VgaForeground;
        public bool Blink;
        public bool Rainbow;
    }

    internal sealed class PreviewImageItem
    {
        public uint[] Pixels;
        public int Width;
        public int Height;
        public uint X;
        public uint Y;
        public Color ScreenBackground;
        public bool ClearScreen;
    }

    internal sealed class PreviewForm : Form
    {
        public PreviewForm(PreviewSnapshot snapshot, string title)
        {
            Text = title + " — 预览效果可能与实际效果不同 (按下Esc 退出)";
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            ClientSize = new Size(640, 480);
            BackColor = Color.Black;
            WindowState = FormWindowState.Maximized;
            MinimizeBox = false;
            KeyPreview = true;
            KeyDown += delegate (object sender, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Escape) Close();
            };
            Controls.Add(new PreviewCanvas(snapshot) { Dock = DockStyle.Fill });
            LanguageManager.Attach(this);
        }
    }

    internal sealed class PreviewCanvas : Control
    {
        private static readonly Color ModernBlue = Color.FromArgb(0, 120, 212);
        private static readonly Color Windows8Blue = Color.FromArgb(32, 103, 178);
        private readonly PreviewSnapshot _snapshot;
        private readonly Bitmap _qrBitmap;
        private readonly Timer _timer;
        private readonly Stopwatch _animationClock;
        private double _hue;
        private int _frame;

        public PreviewCanvas(PreviewSnapshot snapshot)
        {
            _snapshot = snapshot;
            _qrBitmap = BuildQrBitmap(snapshot);
            DoubleBuffered = true;
            BackColor = snapshot.Background;
            if (snapshot.Rainbow || IsRainbowKind(snapshot.Kind) || HasAnimatedText(snapshot.DisplayItems))
            {
                _animationClock = Stopwatch.StartNew();
                _timer = new Timer { Interval = 16 };
                _timer.Tick += delegate
                {
                    double elapsedSeconds = _animationClock.Elapsed.TotalSeconds;
                    _hue = (elapsedSeconds * 100.0) % 360.0;
                    _frame = (int)(elapsedSeconds * (1000.0 / 120.0));
                    Invalidate();
                };
                _timer.Start();
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_timer != null) _timer.Dispose();
                if (_qrBitmap != null) _qrBitmap.Dispose();
            }
            base.Dispose(disposing);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.SmoothingMode = SmoothingMode.None;
            e.Graphics.TextRenderingHint = System.Drawing.Text.TextRenderingHint.SingleBitPerPixelGridFit;
            if (_snapshot.Windows7) DrawWindows7(e.Graphics);
            else
            {
                DrawModern(e.Graphics);
                if (_snapshot.Kind == PreviewKind.Full && _snapshot.CallbackDisplayItems.Count > 0) DrawModernDisplayStrings(e.Graphics, _snapshot.CallbackDisplayItems);
            }
        }

        private void DrawWindows7(Graphics graphics)
        {
            bool displayOnly = _snapshot.Kind == PreviewKind.Windows7DisplayString || (_snapshot.Kind == PreviewKind.Full && _snapshot.DisplayItems.Count > 0);
            if (displayOnly)
            {
                DrawWindows7DisplayString(graphics);
                return;
            }
            if (_snapshot.Kind == PreviewKind.Windows7FailedOperation)
            {
                Fill(graphics, Color.FromArgb(0, 0, 128));
                DrawWindows7FailedOperation(graphics, Opaque(_snapshot.Foreground));
                return;
            }
            bool rainbow = _snapshot.Kind == PreviewKind.Windows7Rainbow || _snapshot.Rainbow;
            Color background = rainbow ? FromHsv(_hue, 1.0, 1.0) : Opaque(_snapshot.Background);
            Color foreground = rainbow ? FromHsv((_hue + 180.0) % 360.0, 1.0, 0.15) : Opaque(_snapshot.Foreground);
            Fill(graphics, background);
            DrawWindows7CrashText(graphics, foreground);
        }

        private int _windows7TextIndex;

        private void DrawWindows7CrashText(Graphics graphics, Color foreground)
        {
            _windows7TextIndex = 0;
            float sx = ClientSize.Width / 800F;
            float sy = ClientSize.Height / 600F;
            GraphicsState state = graphics.Save();
            graphics.ScaleTransform(sx, sy);
            using (Font font = new Font("Lucida Console", 13F, FontStyle.Regular, GraphicsUnit.Pixel))
            using (Brush brush = new SolidBrush(foreground))
            {
                DrawWindows7Introduction(graphics, font, brush, 18F, 16F);
                DrawWindows7Troubleshooting(graphics, font, brush, 96F, 16F);
                bool customStop = _snapshot.Kind == PreviewKind.Windows7StopCode || (_snapshot.Kind == PreviewKind.Full && !string.IsNullOrEmpty(_snapshot.StopCode));
                if (customStop)
                {
                    DrawClassicLine(graphics, font, brush, _snapshot.StopCode ?? "CUSTOM_STOP_CODE", 320);
                    if (!string.IsNullOrEmpty(_snapshot.FailedOperation)) DrawClassicLine(graphics, font, brush, _snapshot.FailedOperation, 336);
                    DrawClassicLine(graphics, font, brush, "Collecting data for crash dump ...", 352);
                    DrawClassicLine(graphics, font, brush, "Initializing disk for crash dump ...", 368);
                }
                else
                {
                    DrawClassicLine(graphics, font, brush, "Technical information:", 320);
                    DrawClassicLine(graphics, font, brush, "*** STOP: 0x00000001 (0x0000000000000000,0x0000000000000000,", 352);
                    DrawClassicLine(graphics, font, brush, "0x0000000000000000,0x0000000000000000)", 368);
                    if (!string.IsNullOrEmpty(_snapshot.FailedOperation)) DrawClassicLine(graphics, font, brush, _snapshot.FailedOperation, 400);
                    DrawClassicLine(graphics, font, brush, "Collecting data for crash dump ...", 432);
                    DrawClassicLine(graphics, font, brush, "Initializing disk for crash dump ...", 448);
                }
            }
            graphics.Restore(state);
        }

        private void DrawWindows7FailedOperation(Graphics graphics, Color foreground)
        {
            const int columns = 80;
            const string stopLine = "*** STOP: 0x00000001 (0x0000000000000000,0x0000000000000000,0x0000000000000000,0x0000000000000000)";
            GraphicsState state = graphics.Save();
            graphics.TextRenderingHint = System.Drawing.Text.TextRenderingHint.SingleBitPerPixelGridFit;
            graphics.ScaleTransform(ClientSize.Width / 800F, ClientSize.Height / 600F);
            using (Font font = new Font("Lucida Console", 13F, FontStyle.Regular, GraphicsUnit.Pixel))
            using (Brush brush = new SolidBrush(foreground))
            using (StringFormat filenameFormat = StringFormat.GenericTypographic)
            {
                float textWidth = graphics.MeasureString(new string('0', columns), font, PointF.Empty, filenameFormat).Width;
                float cellWidth = textWidth / columns;
                float textHeight = font.GetHeight(graphics);
                filenameFormat.FormatFlags = (filenameFormat.FormatFlags | StringFormatFlags.NoWrap) & ~StringFormatFlags.LineLimit;
                filenameFormat.Trimming = StringTrimming.EllipsisCharacter;
                DrawWindows7Introduction(graphics, font, brush, 18F, 16F);
                DrawWindows7Troubleshooting(graphics, font, brush, 96F, 16F);
                DrawClassicLine(graphics, font, brush, "Technical information:", 320F);
                DrawClassicLine(graphics, font, brush, stopLine.Substring(0, columns), 352F);
                DrawClassicLine(graphics, font, brush, stopLine.Substring(columns), 368F);
                DrawClassicLine(graphics, font, brush, "Collecting data for crash dump ...", 432F);
                DrawClassicLine(graphics, font, brush, "Initializing disk for crash dump ...", 448F);
                string filename = _snapshot.FailedOperation;
                if (!string.IsNullOrEmpty(filename))
                {
                    graphics.DrawString(filename, font, brush, new RectangleF(cellWidth, 54F, textWidth - cellWidth, textHeight), filenameFormat);
                    graphics.DrawString(filename, font, brush, new RectangleF(0F, 400F, textWidth, textHeight), filenameFormat);
                }
            }
            graphics.Restore(state);
        }

        private void DrawWindows7Introduction(Graphics graphics, Font font, Brush brush, float top, float lineHeight)
        {
            DrawClassicLine(graphics, font, brush, "A problem has been detected and Windows has been shut down to prevent damage", top);
            DrawClassicLine(graphics, font, brush, "to your computer.", top + lineHeight);
        }

        private void DrawWindows7Troubleshooting(Graphics graphics, Font font, Brush brush, float top, float lineHeight)
        {
            DrawClassicLine(graphics, font, brush, "If this is the first time you've seen this Stop error screen,", top);
            DrawClassicLine(graphics, font, brush, "restart your computer. If this screen appears again, follow", top + lineHeight);
            DrawClassicLine(graphics, font, brush, "these steps:", top + 2F * lineHeight);
            DrawClassicLine(graphics, font, brush, "Check to make sure any new hardware or software is properly installed.", top + 4F * lineHeight);
            DrawClassicLine(graphics, font, brush, "If this is a new installation, ask your hardware or software manufacturer", top + 5F * lineHeight);
            DrawClassicLine(graphics, font, brush, "for any Windows updates you might need.", top + 6F * lineHeight);
            DrawClassicLine(graphics, font, brush, "If problems continue, disable or remove any newly installed hardware", top + 8F * lineHeight);
            DrawClassicLine(graphics, font, brush, "or software. Disable BIOS memory options such as caching or shadowing.", top + 9F * lineHeight);
            DrawClassicLine(graphics, font, brush, "If you need to use Safe Mode to remove or disable components, restart", top + 10F * lineHeight);
            DrawClassicLine(graphics, font, brush, "your computer, press F8 to select Advanced Startup Options, and then", top + 11F * lineHeight);
            DrawClassicLine(graphics, font, brush, "select Safe Mode.", top + 12F * lineHeight);
        }

        private void DrawClassicLine(Graphics graphics, Font font, Brush brush, string text, float y)
        {
            int count = _snapshot.ReplacementTexts.Count;
            if (count > 0)
            {
                int index = _windows7TextIndex++;
                if (_snapshot.ChangeTextFillMode == 2) index = Math.Min(index, count - 1);
                else if (_snapshot.ChangeTextFillMode == 4) index %= count;
                if (index < count) text = _snapshot.ReplacementTexts[index];
            }
            graphics.DrawString(text, font, brush, 0F, y, StringFormat.GenericTypographic);
        }

        private void DrawWindows7DisplayString(Graphics graphics)
        {
            PreviewTextItem item = _snapshot.DisplayItems.Count > 0 ? _snapshot.DisplayItems[0] : new PreviewTextItem
            {
                Text = "Your costom text",
                Vga80x25 = true,
                VgaBackground = 0x7,
                VgaForeground = 0x0
            };
            int backgroundIndex = item.Blink ? item.VgaBackground & 0x07 : item.VgaBackground;
            Color background = item.Rainbow ? VgaColor((_frame / 2) & 0x0F) : VgaColor(backgroundIndex);
            Color foreground = item.Rainbow ? VgaColor(0x0F - ((_frame / 2) & 0x0F)) : VgaColor(item.VgaForeground);
            Fill(graphics, background);
            if (item.Blink && ((_frame / 4) & 1) != 0) return;
            int rows = item.Vga80x25 ? 25 : 50;
            float cellHeight = Math.Max(8F, ClientSize.Height / (float)rows);
            using (Font font = new Font("Terminal", cellHeight, FontStyle.Bold, GraphicsUnit.Pixel))
            using (Brush brush = new SolidBrush(foreground))
            {
                graphics.DrawString(item.Text ?? string.Empty, font, brush, 0F, 0F, StringFormat.GenericTypographic);
            }
        }

        private void DrawModern(Graphics graphics)
        {
            if (_snapshot.Kind == PreviewKind.ModernDisplayStrings)
            {
                Fill(graphics, Color.Black);
                DrawModernDisplayStrings(graphics);
                return;
            }
            if (_snapshot.Windows8)
            {
                DrawWindows8(graphics);
                return;
            }
            if (_snapshot.Windows11New)
            {
                DrawWindows11(graphics);
                return;
            }
            if (_snapshot.Kind == PreviewKind.ModernChangeText)
            {
                Fill(graphics, ModernBlue);
                DrawModernChangeText(graphics);
                return;
            }
            bool rainbow = _snapshot.Kind == PreviewKind.ModernRainbow || _snapshot.Rainbow;
            Color background = rainbow ? FromHsv(_hue, 1.0, 1.0) : Opaque(_snapshot.Background);
            Color foreground = rainbow ? Color.White : Opaque(_snapshot.Foreground);
            Color glyphBackground;
            if (_snapshot.Kind == PreviewKind.ModernBackground || _snapshot.Kind == PreviewKind.ModernStopCode) glyphBackground = ModernBlue;
            else if (rainbow) glyphBackground = background;
            else glyphBackground = Opaque(_snapshot.TextBackground);
            Fill(graphics, background);
            if (_snapshot.Kind == PreviewKind.Full && _snapshot.ReplacementTexts.Count > 0) DrawModernChangeText(graphics, foreground, glyphBackground);
            else DrawModernCrashText(graphics, foreground, glyphBackground, rainbow);
        }

        private void DrawWindows8(Graphics graphics)
        {
            bool rainbow = _snapshot.Kind == PreviewKind.ModernRainbow || _snapshot.Rainbow;
            Color background = rainbow ? FromHsv(_hue, 1.0, 1.0) : Opaque(_snapshot.Background);
            Color foreground = rainbow ? Color.White : Opaque(_snapshot.Foreground);
            Color glyphBackground;
            if (_snapshot.Kind == PreviewKind.ModernBackground || _snapshot.Kind == PreviewKind.ModernStopCode) glyphBackground = Windows8Blue;
            else if (rainbow) glyphBackground = background;
            else glyphBackground = Opaque(_snapshot.TextBackground);
            Fill(graphics, background);
            if ((_snapshot.Kind == PreviewKind.ModernChangeText || _snapshot.Kind == PreviewKind.Full) && _snapshot.ReplacementTexts.Count > 0) DrawWindows8ChangeText(graphics, foreground, glyphBackground);
            else DrawWindows8CrashText(graphics, foreground, glyphBackground, rainbow);
        }

        private void DrawWindows8CrashText(Graphics graphics, Color foreground, Color glyphBackground, bool rainbow)
        {
            float sx = ClientSize.Width / 2048F;
            float sy = ClientSize.Height / 1249F;
            float faceX = 347F * sx;
            float textX = 366F * sx;
            using (Font face = new Font("Segoe UI Light", Math.Max(72F, 238F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font body = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(25F, 52F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font small = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(14F, 27F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            {
                DrawTextBlock(graphics, ":(", face, foreground, glyphBackground, faceX, 198F * sy);
                DrawTextBlock(graphics, "你的电脑遇到问题，需要重新启动", body, foreground, glyphBackground, textX, 533F * sy);
                DrawTextBlock(graphics, "我们只收集某些错误信息，然后为你重新启动" + (rainbow ? "" : "（完成 0%）"), body, foreground, glyphBackground, textX, 600F * sy);
                if (rainbow) return;
                string stopCode = string.IsNullOrEmpty(_snapshot.StopCode) ? "APC_INDEX_MISMATCH" : _snapshot.StopCode;
                DrawTextBlock(graphics, "如果你想了解更多信息，则可以稍后在线搜索此错误: " + stopCode, small, foreground, glyphBackground, textX, 755F * sy);
                if (!string.IsNullOrEmpty(_snapshot.FailedOperation)) DrawTextBlock(graphics, "失败的操作: " + _snapshot.FailedOperation, small, foreground, glyphBackground, textX, 795F * sy);
            }
        }

        private void DrawWindows8ChangeText(Graphics graphics, Color foreground, Color glyphBackground)
        {
            List<string> values = PadPreviewValues(_snapshot.ReplacementTexts, 8);
            string faceText = ValueAtOrRepeatLast(values, 0, ":(");
            string firstBodyText = ValueAtOrRepeatLast(values, 1, "你的电脑遇到问题，需要重新启动。");
            string secondBodyText = ValueAtOrRepeatLast(values, 2, "我们只收集某些错误信息，然后为你重新启动。");
            string progressText = ValueAtOrRepeatLast(values, 5, "(完成 ") + ValueAtOrRepeatLast(values, 6, "0") + ValueAtOrRepeatLast(values, 7, "% )");
            string stopCode = string.IsNullOrEmpty(_snapshot.StopCode) ? "APC_INDEX_MISMATCH" : _snapshot.StopCode;
            string smallText = ValueAtOrRepeatLast(values, 3, "如果你想了解更多信息，则可以稍后在线搜索此错误:") + ValueAtOrRepeatLast(values, 4, stopCode);
            float sx = ClientSize.Width / 2048F;
            float sy = ClientSize.Height / 1249F;
            using (Font face = new Font("Segoe UI Light", Math.Max(72F, 238F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font body = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(25F, 52F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font small = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(14F, 27F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            {
                DrawTextBlock(graphics, faceText, face, foreground, glyphBackground, 347F * sx, 198F * sy);
                DrawTextBlock(graphics, firstBodyText, body, foreground, glyphBackground, 366F * sx, 533F * sy);
                DrawTextBlock(graphics, secondBodyText + " " + progressText, body, foreground, glyphBackground, 366F * sx, 600F * sy);
                DrawTextBlock(graphics, smallText, small, foreground, glyphBackground, 366F * sx, 675F * sy);
                if (!string.IsNullOrEmpty(_snapshot.FailedOperation)) DrawTextBlock(graphics, "失败的操作: " + _snapshot.FailedOperation, small, foreground, glyphBackground, 366F * sx, 755F * sy);
            }
        }

        private void DrawModernCrashText(Graphics graphics, Color foreground, Color glyphBackground, bool rainbow)
        {
            float sx = ClientSize.Width / 2048F;
            float sy = ClientSize.Height / 1536F;
            float x = 260F * sx;
            using (Font face = new Font("Segoe UI Light", Math.Max(72F, 238F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font body = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(25F, 52F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font progress = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(24F, 48F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font small = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(14F, 27F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            {
                DrawTextBlock(graphics, ":(", face, foreground, glyphBackground, x, 210F * sy);
                DrawTextBlock(graphics, "你的设备遇到问题，需要重启。", body, foreground, glyphBackground, x, 505F * sy);
                DrawTextBlock(graphics, rainbow ? "我们只收集某些错误信息，然后你可以重新启动。" : "我们只收集某些错误信息，然后为你重新启动。", body, foreground, glyphBackground, x, 580F * sy);
                if (rainbow) return;
                DrawTextBlock(graphics, "0% 完成", progress, foreground, glyphBackground, x, 705F * sy);
                float qrX = x;
                float qrY = 820F * sy;
                float qrSize = Math.Max(120F, 205F * sy);
                DrawQrCode(graphics, qrX, qrY, qrSize);
                float infoX = qrX + qrSize + 30F * sx;
                DrawTextBlock(graphics, "有关此问题的详细信息和可能的解决方法，请访问 https://www.windows.com/stopcode", small, foreground, glyphBackground, infoX, 820F * sy);
                DrawTextBlock(graphics, "如果致电支持人员，请向他们提供以下信息:", small, foreground, glyphBackground, infoX, 910F * sy);
                DrawTextBlock(graphics, "终止代码: " + (string.IsNullOrEmpty(_snapshot.StopCode) ? "APC_INDEX_MISMATCH" : _snapshot.StopCode), small, foreground, glyphBackground, infoX, 955F * sy);
                if (!string.IsNullOrEmpty(_snapshot.FailedOperation)) DrawTextBlock(graphics, "失败的操作: " + _snapshot.FailedOperation, small, foreground, glyphBackground, infoX, 1000F * sy);
            }
        }

        private void DrawModernChangeText(Graphics graphics)
        {
            DrawModernChangeText(graphics, Color.White, ModernBlue);
        }

        private void DrawModernChangeText(Graphics graphics, Color foreground, Color glyphBackground)
        {
            List<string> values = PadPreviewValues(_snapshot.ReplacementTexts, 8);
            string faceText = ValueAtOrRepeatLast(values, 0, ":(");
            string firstBodyText = ValueAtOrRepeatLast(values, 1, "你的设备遇到问题，需要重启。");
            string secondBodyText = ValueAtOrRepeatLast(values, 2, "我们只收集某些错误信息，然后为你重新启动。");
            string stopCode = string.IsNullOrEmpty(_snapshot.StopCode) ? "APC_INDEX_MISMATCH" : _snapshot.StopCode;
            float sx = ClientSize.Width / 2048F;
            float sy = ClientSize.Height / 1536F;
            float x = 260F * sx;
            using (Font face = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(72F, 238F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font body = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(25F, 52F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font progress = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(24F, 48F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font small = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(14F, 27F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            {
                DrawTextBlock(graphics, faceText, face, foreground, glyphBackground, x, 210F * sy);
                DrawTextBlock(graphics, firstBodyText, body, foreground, glyphBackground, x, 505F * sy);
                DrawTextBlock(graphics, secondBodyText, body, foreground, glyphBackground, x, 580F * sy);
                DrawTextBlock(graphics, "0% 完成", progress, foreground, glyphBackground, x, 705F * sy);
                float qrX = x;
                float qrY = 820F * sy;
                float qrSize = Math.Max(120F, 205F * sy);
                DrawQrCode(graphics, qrX, qrY, qrSize);
                float infoX = qrX + qrSize + 30F * sx;
                string visitText = ValueAtOrRepeatLast(values, 3, "有关此问题的详细信息和可能的解决方法，请访问:") + ValueAtOrRepeatLast(values, 4, "https://www.windows.com/stopcode");
                DrawTextBlock(graphics, visitText, small, foreground, glyphBackground, infoX, 820F * sy);
                DrawTextBlock(graphics, ValueAtOrRepeatLast(values, 5, "如果致电支持人员，请向他们提供以下信息:"), small, foreground, glyphBackground, infoX, 910F * sy);
                DrawTextBlock(graphics, ValueAtOrRepeatLast(values, 6, "终止代码:") + " " + ValueAtOrRepeatLast(values, 7, stopCode), small, foreground, glyphBackground, infoX, 955F * sy);
                if (!string.IsNullOrEmpty(_snapshot.FailedOperation)) DrawTextBlock(graphics, "失败的操作: " + _snapshot.FailedOperation, small, foreground, glyphBackground, infoX, 1000F * sy);
            }
        }

        private void DrawWindows11(Graphics graphics)
        {
            bool rainbow = _snapshot.Kind == PreviewKind.ModernRainbow || _snapshot.Rainbow;
            Color background = rainbow ? FromHsv(_hue, 1.0, 0.92) : Opaque(_snapshot.Background);
            Fill(graphics, background);
            float sx = ClientSize.Width / 2048F;
            float sy = ClientSize.Height / 1536F;
            using (Font body = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(25F, 52F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font progress = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(24F, 48F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            using (Font small = new Font(LanguageManager.IsEnglish ? "Segoe UI" : "Microsoft YaHei UI", Math.Max(14F, 27F * sy), FontStyle.Regular, GraphicsUnit.Pixel))
            {
                if (rainbow)
                {
                    DrawCenteredTextBlock(graphics, "你的设备遇到问题，需要重启。", body, Color.White, background, ClientSize.Width / 2F, 635F * sy);
                    DrawCenteredTextBlock(graphics, "我们只收集某些错误信息，然后你可以重新启动。", body, Color.White, background, ClientSize.Width / 2F, 705F * sy);
                    return;
                }
                Color foreground = Opaque(_snapshot.Foreground);
                Color glyphBackground = (_snapshot.Kind == PreviewKind.ModernBackground || _snapshot.Kind == PreviewKind.ModernStopCode) ? Color.Black : Opaque(_snapshot.TextBackground);
                if ((_snapshot.Kind == PreviewKind.ModernChangeText || _snapshot.Kind == PreviewKind.Full) && _snapshot.ReplacementTexts.Count > 0)
                {
                    DrawWindows11ChangeText(graphics, body, progress, small, foreground, glyphBackground, sy);
                    return;
                }
                DrawCenteredTextBlock(graphics, "你的设备遇到问题，需要重启。", body, foreground, glyphBackground, ClientSize.Width / 2F, 635F * sy);
                using (Brush band = new SolidBrush(glyphBackground)) graphics.FillRectangle(band, 22F * sx, 733F * sy, 1446F * sx, Math.Max(40F * sy, 1F));
                DrawCenteredTextBlock(graphics, "0% 完成", progress, foreground, glyphBackground, ClientSize.Width / 2F, 755F * sy);
                string stopCode = string.IsNullOrEmpty(_snapshot.StopCode) ? "APC_INDEX_MISMATCH" : _snapshot.StopCode;
                DrawCenteredTextBlock(graphics, "终止代码: " + stopCode + " (0x1)", small, foreground, glyphBackground, ClientSize.Width / 2F, (string.IsNullOrEmpty(_snapshot.FailedOperation) ? 1460F : 1415F) * sy);
                if (!string.IsNullOrEmpty(_snapshot.FailedOperation)) DrawCenteredTextBlock(graphics, "失败的操作: " + _snapshot.FailedOperation, small, foreground, glyphBackground, ClientSize.Width / 2F, 1460F * sy);
            }
        }

        private void DrawWindows11ChangeText(Graphics graphics, Font body, Font progress, Font small, Color foreground, Color glyphBackground, float sy)
        {
            List<string> values = PadPreviewValues(_snapshot.ReplacementTexts, 4);
            string mainText = ValueAtOrRepeatLast(values, 0, "你的设备遇到问题，需要重启。");
            string stopCode = string.IsNullOrEmpty(_snapshot.StopCode) ? "APC_INDEX_MISMATCH" : _snapshot.StopCode;
            string bottomText = ValueAtOrRepeatLast(values, 1, "终止代码: " + stopCode + " (0x1)");
            bool failed = !string.IsNullOrEmpty(_snapshot.FailedOperation);
            string progressText = failed ? ValueAtOrRepeatLast(values, 3, "0% 完成") : ValueAtOrRepeatLast(values, 2, "0% 完成");
            DrawCenteredTextBlock(graphics, mainText, body, foreground, glyphBackground, ClientSize.Width / 2F, 635F * sy);
            DrawCenteredTextBlock(graphics, progressText, progress, foreground, glyphBackground, ClientSize.Width / 2F, 755F * sy);
            DrawCenteredTextBlock(graphics, bottomText, small, foreground, glyphBackground, ClientSize.Width / 2F, (failed ? 1415F : 1460F) * sy);
            if (failed) DrawCenteredTextBlock(graphics, ValueAtOrRepeatLast(values, 2, "失败的操作: " + _snapshot.FailedOperation), small, foreground, glyphBackground, ClientSize.Width / 2F, 1460F * sy);
        }

        private void DrawModernDisplayStrings(Graphics graphics, IEnumerable<object> ordered = null)
        {
            float scaleX = ClientSize.Width / 1152F;
            float scaleY = ClientSize.Height / 864F;
            float fontScale = Math.Min(scaleX, scaleY);
            IEnumerable<object> items = ordered;
            if (items == null)
            {
                List<object> combined = new List<object>();
                combined.AddRange(_snapshot.DisplayItems);
                combined.AddRange(_snapshot.DisplayImages);
                items = combined;
            }
            foreach (object value in items)
            {
                PreviewTextItem item = value as PreviewTextItem;
                if (item != null)
                {
                    if (item.ClearScreen)
                    {
                        Fill(graphics, Color.Black);
                        if (item.ClearRect.Width > 0F && item.ClearRect.Height > 0F)
                        {
                            using (Brush clearBrush = new SolidBrush(Opaque(item.ScreenBackground))) graphics.FillRectangle(clearBrush, item.ClearRect.X * scaleX, item.ClearRect.Y * scaleY, item.ClearRect.Width * scaleX, item.ClearRect.Height * scaleY);
                        }
                        else Fill(graphics, Opaque(item.ScreenBackground));
                    }
                    float fontSize = Math.Max(8F, item.TextSize * fontScale);
                    float x = item.X * scaleX;
                    float y = item.Y * scaleY;
                    Color foreground = item.Rainbow ? Color.White : Opaque(item.TextForeground);
                    Color background = item.Rainbow ? FromHsv(_hue, 1.0, 1.0) : item.TextBackground;
                    using (Font font = new Font(item.Monospace ? "Lucida Console" : "Segoe UI", fontSize, FontStyle.Regular, GraphicsUnit.Pixel))
                    {

                        DrawTextBlock(graphics, item.Text ?? string.Empty, font, foreground, background, x, y, false);
                    }
                    continue;
                }
                PreviewImageItem image = (PreviewImageItem)value;
                if (image.ClearScreen) Fill(graphics, Opaque(image.ScreenBackground));
                if (image.Pixels == null || image.Width <= 0 || image.Height <= 0 || (long)image.Width * image.Height != image.Pixels.Length) continue;
                using (Bitmap bitmap = new Bitmap(image.Width, image.Height))
                {
                    int pixelIndex = 0;
                    for (int y = 0; y < image.Height; y++) for (int x = 0; x < image.Width; x++) bitmap.SetPixel(x, y, Color.FromArgb(unchecked((int)image.Pixels[pixelIndex++])));
                    InterpolationMode previous = graphics.InterpolationMode;
                    PixelOffsetMode previousOffset = graphics.PixelOffsetMode;
                    graphics.InterpolationMode = InterpolationMode.NearestNeighbor;
                    graphics.PixelOffsetMode = PixelOffsetMode.Half;
                    graphics.DrawImage(bitmap, new RectangleF(image.X * scaleX, image.Y * scaleY, Math.Max(1F, image.Width * scaleX), Math.Max(1F, image.Height * scaleY)), new RectangleF(0, 0, image.Width, image.Height), GraphicsUnit.Pixel);
                    graphics.InterpolationMode = previous;
                    graphics.PixelOffsetMode = previousOffset;
                }
            }
        }

        private void DrawQrCode(Graphics graphics, float x, float y, float size)
        {
            RectangleF area = new RectangleF(x, y, size, size);
            if (_qrBitmap == null)
            {
                BsodQrPattern.Draw(graphics, area);
                return;
            }
            using (Brush white = new SolidBrush(Color.White)) graphics.FillRectangle(white, area);
            float scale = Math.Min(size / _qrBitmap.Width, size / _qrBitmap.Height);
            float width = Math.Max(1F, _qrBitmap.Width * scale);
            float height = Math.Max(1F, _qrBitmap.Height * scale);
            RectangleF destination = new RectangleF(x + (size - width) / 2F, y + (size - height) / 2F, width, height);
            InterpolationMode previous = graphics.InterpolationMode;
            PixelOffsetMode previousOffset = graphics.PixelOffsetMode;
            graphics.InterpolationMode = InterpolationMode.NearestNeighbor;
            graphics.PixelOffsetMode = PixelOffsetMode.Half;
            graphics.DrawImage(_qrBitmap, destination, new RectangleF(0, 0, _qrBitmap.Width, _qrBitmap.Height), GraphicsUnit.Pixel);
            graphics.InterpolationMode = previous;
            graphics.PixelOffsetMode = previousOffset;
        }

        private static Bitmap BuildQrBitmap(PreviewSnapshot snapshot)
        {
            if (snapshot == null || snapshot.QrPixels == null || snapshot.QrWidth <= 0 || snapshot.QrLength <= 0) return null;
            if ((long)snapshot.QrWidth * snapshot.QrLength != snapshot.QrPixels.Length) return null;
            Bitmap bitmap = new Bitmap(snapshot.QrLength, snapshot.QrWidth);
            int index = 0;
            for (int row = 0; row < snapshot.QrWidth; row++) for (int column = 0; column < snapshot.QrLength; column++) bitmap.SetPixel(column, row, Color.FromArgb(unchecked((int)snapshot.QrPixels[index++])));
            return bitmap;
        }

        private static Font FitPreviewFont(Graphics graphics, string text, Font original, float availableWidth)
        {
            if (!LanguageManager.IsEnglish || availableWidth <= 0) return original;
            SizeF measured = graphics.MeasureString(text, original, PointF.Empty, StringFormat.GenericTypographic);
            if (measured.Width <= availableWidth) return original;
            float size = Math.Max(8F, original.Size * availableWidth / Math.Max(1F, measured.Width));
            return new Font(original.FontFamily, size, original.Style, original.Unit);
        }

        private static void DrawTextBlock(Graphics graphics, string text, Font font, Color foreground, Color background, float x, float y, bool localize = true)
        {
            string shown = localize ? LanguageManager.T(text ?? string.Empty) : (text ?? string.Empty);
            float available = graphics.VisibleClipBounds.Right - x - 12F;
            Font displayedFont = localize ? FitPreviewFont(graphics, shown, font, available) : font;
            try
            {
                SizeF measured = graphics.MeasureString(shown, displayedFont, PointF.Empty, StringFormat.GenericTypographic);
                if (background.A != 0) using (Brush backBrush = new SolidBrush(Opaque(background))) graphics.FillRectangle(backBrush, x, y, Math.Max(1F, measured.Width), Math.Max(1F, measured.Height));
                using (Brush textBrush = new SolidBrush(Opaque(foreground))) graphics.DrawString(shown, displayedFont, textBrush, x, y, StringFormat.GenericTypographic);
            }
            finally { if (!ReferenceEquals(displayedFont, font)) displayedFont.Dispose(); }
        }

        private static void DrawCenteredTextBlock(Graphics graphics, string text, Font font, Color foreground, Color background, float centerX, float y)
        {
            string shown = LanguageManager.T(text ?? string.Empty);
            float symmetricWidth = Math.Max(32F, 2F * Math.Min(centerX - graphics.VisibleClipBounds.Left, graphics.VisibleClipBounds.Right - centerX) - 24F);
            Font displayedFont = FitPreviewFont(graphics, shown, font, symmetricWidth);
            try
            {
                SizeF measured = graphics.MeasureString(shown, displayedFont, PointF.Empty, StringFormat.GenericTypographic);
                DrawTextBlock(graphics, shown, displayedFont, foreground, background, centerX - measured.Width / 2F, y);
            }
            finally { if (!ReferenceEquals(displayedFont, font)) displayedFont.Dispose(); }
        }

        private void Fill(Graphics graphics, Color color)
        {
            using (Brush brush = new SolidBrush(Opaque(color))) graphics.FillRectangle(brush, ClientRectangle);
        }

        private static string ValueAtOrRepeatLast(List<string> values, int index, string fallback)
        {
            if (values == null || values.Count == 0 || index < 0) return fallback;
            return index < values.Count ? values[index] : fallback;
        }

        private List<string> PadPreviewValues(List<string> values, int minimumCount)
        {
            List<string> padded = values == null ? new List<string>() : new List<string>(values);
            int count = padded.Count;
            if (count > 0 && _snapshot.ChangeTextFillMode != 0)
            {
                while (padded.Count < minimumCount)
                {
                    int index = _snapshot.ChangeTextFillMode == 4 ? padded.Count % count : count - 1;
                    padded.Add(padded[index]);
                }
            }
            return padded;
        }

        private static bool HasAnimatedText(List<PreviewTextItem> items)
        {
            foreach (PreviewTextItem item in items) if (item.Rainbow || item.Blink) return true;
            return false;
        }

        private static bool IsRainbowKind(PreviewKind kind)
        {
            return kind == PreviewKind.Windows7Rainbow || kind == PreviewKind.ModernRainbow;
        }

        private static Color VgaColor(int value)
        {
            Color[] colors =
            {
                Color.FromArgb(0, 0, 0), Color.FromArgb(0, 0, 170), Color.FromArgb(0, 170, 0), Color.FromArgb(0, 170, 170),
                Color.FromArgb(170, 0, 0), Color.FromArgb(170, 0, 170), Color.FromArgb(170, 85, 0), Color.FromArgb(192, 192, 192),
                Color.FromArgb(128, 128, 128), Color.FromArgb(85, 85, 255), Color.FromArgb(85, 255, 85), Color.FromArgb(85, 255, 255),
                Color.FromArgb(255, 85, 85), Color.FromArgb(255, 85, 255), Color.FromArgb(255, 255, 85), Color.FromArgb(255, 255, 255)
            };
            return colors[value & 0x0F];
        }

        private static Color Opaque(Color color)
        {
            return Color.FromArgb(255, color.R, color.G, color.B);
        }

        private static Color FromHsv(double hue, double saturation, double value)
        {
            double chroma = value * saturation;
            double h = hue / 60.0;
            double x = chroma * (1.0 - Math.Abs((h % 2.0) - 1.0));
            double r = 0, g = 0, b = 0;
            if (h < 1) { r = chroma; g = x; }
            else if (h < 2) { r = x; g = chroma; }
            else if (h < 3) { g = chroma; b = x; }
            else if (h < 4) { g = x; b = chroma; }
            else if (h < 5) { r = x; b = chroma; }
            else { r = chroma; b = x; }
            double m = value - chroma;
            return Color.FromArgb(255, (int)Math.Round((r + m) * 255), (int)Math.Round((g + m) * 255), (int)Math.Round((b + m) * 255));
        }
    }

    internal sealed class ChangeTextEditor : UserControl
    {
        private readonly bool _windows7 = Program.IsWindowsVistaOr7();
        private readonly FlowLayoutPanel _rows;
        private readonly Label _count;
        private readonly CheckBox _skipPercent;
        private readonly ComboBox _fillMode;
        private readonly Label _fixedWarning;
        private readonly TrackBar _renderSpeed;
        private readonly Label _renderSpeedLabel;
        private readonly List<ChangeTextRow> _items = new List<ChangeTextRow>();
        private int _renderSpeedDragStart;
        public Func<bool> IsFailedOperationSet;

        public ChangeTextEditor()
        {
            Size = new Size(656, 352);
            Label fillModeLabel = Ui.Label("填充方式", 9F, FontStyle.Regular, Ui.Muted);
            fillModeLabel.Location = new Point(0, 2);
            Controls.Add(fillModeLabel);
            _fillMode = new NoWheelComboBox
            {
                Location = new Point(0, 32),
                Size = new Size(280, 30),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                Font = new Font("Segoe UI", 9.5F),
                DropDownWidth = 700
            };
            _fillMode.Items.AddRange(new object[] { "顺序替换 (不足则保留原文)", "重复最后一条 (不足则重复最后一条)", "循环使用全部 (不足则循环使用字符串列表)", _windows7 ? "固定位置 (一条原始文本固定对应一条字符串)" : "固定位置 (一条原始文本固定对应一条字符串) (彩虹蓝屏专用)" });
            _fillMode.SelectedIndex = 0;
            _fillMode.SelectedIndexChanged += delegate { OnChanged(); };
            Controls.Add(_fillMode);
            _skipPercent = Ui.CheckBox("跳过包含 % 的原始字符串", false);
            _skipPercent.Location = new Point(_fillMode.Right + 16, 33);
            _skipPercent.CheckedChanged += delegate { OnChanged(); };
            Controls.Add(_skipPercent);
            _skipPercent.Visible = !_windows7;
            _renderSpeedLabel = Ui.Label(string.Empty, 8.5F, FontStyle.Regular, Ui.Muted);
            Controls.Add(_renderSpeedLabel);
            _renderSpeed = new TrackBar
            {
                Minimum = 1,
                Maximum = 100,
                TickStyle = TickStyle.None,
                SmallChange = 1,
                LargeChange = 1,
                AutoSize = false,
                Height = 40,
                BackColor = Ui.Card
            };
            _renderSpeed.ValueChanged += delegate { SnapRenderSpeed(); UpdateRenderSpeedLabel(); };
            _renderSpeed.MouseDown += delegate { _renderSpeedDragStart = _renderSpeed.Value; };
            _renderSpeed.MouseUp += delegate
            {
                if (_renderSpeed.Value > _renderSpeedDragStart && _skipPercent.Checked) LanguageManager.Show(FindForm(), "勾选「跳过包含 % 的原始字符串」会导致渲染速度变得很慢，增加渲染数量也无法提升速度。\n如果需要更快的渲染速度，请取消勾选该选项。", "渲染速度提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            };
            Controls.Add(_renderSpeed);
            Layout += delegate { LayoutRenderSpeed(); };
            _fixedWarning = Ui.Label("固定位置模式下，预览文本可能与真实替换的文本不一致。", 8.5F, FontStyle.Regular, Ui.Amber);
            _fixedWarning.Location = new Point(0, 66);
            _fixedWarning.Visible = false;
            Controls.Add(_fixedWarning);
            _rows = new FlowLayoutPanel
            {
                Location = new Point(0, 90),
                Size = new Size(656, 208),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                AutoScroll = true,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                BackColor = Ui.Window,
                Padding = new Padding(8)
            };
            Controls.Add(_rows);
            ModernButton minus = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "−", Location = new Point(0, 306), Size = new Size(42, 38), BaseColor = Ui.CardAlt, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            minus.Click += delegate { RemoveLast(); OnChanged(); };
            Controls.Add(minus);
            ModernButton plus = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "+", Location = new Point(minus.Right + 8, minus.Top), Size = new Size(42, 38), BaseColor = Ui.CardAlt, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            plus.Click += delegate { AddRow(null); OnChanged(); };
            Controls.Add(plus);
            _count = Ui.Label("0 / 100", 9F, FontStyle.Bold, Ui.Muted);
            _count.Location = new Point(142, 316);
            _count.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            Controls.Add(_count);
            _rows.SizeChanged += delegate { Ui.ResizeRows(_rows, 1); };
            VisibleChanged += delegate { if (Visible) LanguageManager.Refresh(this); };
            Resize += delegate { if (Visible) LanguageManager.Refresh(this); };
            for (int i = 0; i < 5; i++) AddRow((_windows7 ? "Custom text " : "自定义文本 ") + (i + 1).ToString(CultureInfo.InvariantCulture));
            LayoutRenderSpeed();
        }

        public bool FixedSelected { get { return _fillMode.SelectedIndex == 3; } }
        public int SelectedMode { get { return _windows7 ? _fillMode.SelectedIndex : ((_skipPercent.Checked ? 1 : 0) | (_fillMode.SelectedIndex << 1)); } }
        public int RenderCount { get { return _windows7 || _fillMode.SelectedIndex == 0 ? _items.Count : Math.Max(_items.Count, Math.Min(100, _renderSpeed.Value)); } }

        public List<string> GetPreviewTexts()
        {
            List<string> values = new List<string>();
            foreach (ChangeTextRow row in _items) values.Add(_windows7 ? ChangeTextPage.ValidateWindows7Text(row.Value) : (FixedSelected ? row.Value : MainForm.ValidateProtocolText(row.Value, true)));
            return values;
        }

        public void LoadTexts(IList<string> texts, int mode, int renderCount = 0)
        {
            foreach (ChangeTextRow row in _items)
            {
                _rows.Controls.Remove(row);
                row.Dispose();
            }
            _items.Clear();
            if (texts == null || texts.Count == 0) AddRow(string.Empty);
            else foreach (string text in texts) AddRow(text);
            _skipPercent.Checked = !_windows7 && (mode & 1) != 0;
            int fillMode = Math.Max(0, Math.Min(3, _windows7 ? mode : (mode & 6) >> 1));
            if (_fillMode.SelectedIndex != fillMode) _fillMode.SelectedIndex = fillMode;
            RefreshRows();
            _renderSpeed.Value = renderCount > 0 ? Math.Max(_renderSpeed.Minimum, Math.Min(100, renderCount)) : _renderSpeed.Minimum;
            UpdateRenderSpeedLabel();
        }

        private void AddRow(string text)
        {
            if (_items.Count >= 100) return;
            ChangeTextRow row = new ChangeTextRow(text ?? string.Empty);
            row.RemoveRequested += delegate { RemoveRow(row); };
            row.ValueEdited += delegate { OnChanged(); };
            _items.Add(row);
            _rows.Controls.Add(row);
            RefreshRows();
        }

        private void RemoveLast()
        {
            if (_items.Count > 1) RemoveRow(_items[_items.Count - 1]);
        }

        private void RemoveRow(ChangeTextRow row)
        {
            if (_items.Count <= 1) return;
            _items.Remove(row);
            _rows.Controls.Remove(row);
            row.Dispose();
            RefreshRows();
        }

        private void RefreshRows()
        {
            for (int i = 0; i < _items.Count; i++)
            {
                _items[i].Index = i + 1;
                if (!_windows7) _items[i].Hint = BuildRowHint(i);
                _items[i].HintVisible = !_windows7 && FixedSelected;
            }
            _count.Text = _items.Count.ToString(CultureInfo.InvariantCulture) + " / 100";
            Ui.ResizeRows(_rows, 1);
            RefreshRenderSpeed();
        }

        private void RefreshRenderSpeed()
        {
            int count = _items.Count;
            int step = RenderSpeedStep;
            _renderSpeed.Maximum = 100;
            _renderSpeed.Minimum = count > 100 ? 100 : count;
            _renderSpeed.SmallChange = step;
            _renderSpeed.LargeChange = step;
            if (_renderSpeed.Value < _renderSpeed.Minimum) _renderSpeed.Value = _renderSpeed.Minimum;
            else if (_renderSpeed.Value > 100) _renderSpeed.Value = 100;
            SnapRenderSpeed();
            _renderSpeed.Enabled = count < 100 && (!FixedSelected || count >= FixedMinCount);
            if (!_renderSpeed.Enabled) _renderSpeed.Value = _renderSpeed.Minimum;
            UpdateRenderSpeedLabel();
        }

        private int RenderSpeedStep
        {
            get
            {
                int count = _items.Count;
                return _fillMode.SelectedIndex == 2 && count > 0 ? count : 1;
            }
        }

        private void SnapRenderSpeed()
        {
            int step = RenderSpeedStep;
            if (step <= 1) return;
            int value = _renderSpeed.Value;
            int min = _renderSpeed.Minimum;
            int max = _renderSpeed.Maximum;
            int lower = min + (value - min) / step * step;
            if (lower > max) lower = max;
            int upper = lower + step;
            if (upper > max) upper = max;
            int snapped = value - lower <= upper - value ? lower : upper;
            if (snapped != value) _renderSpeed.Value = snapped;
        }

        private static readonly int FixedMinCount = GetFixedMinCount();
        private static readonly string FixedMinText = GetFixedMinText();

        private static int GetFixedMinCount()
        {
            if (Program.IsWindowsVistaOr7()) return 1;
            int[] version = Program.GetSystemVersion();
            if (version[0] == 6 && (version[1] == 2 || version[1] == 3)) return 8;
            if (version[0] >= 10 && Program.IsWindows11NewBlueScreen()) return 4;
            return 10;
        }

        private static string GetFixedMinText()
        {
            int[] version = Program.GetSystemVersion();
            if (version[0] == 6 && (version[1] == 2 || version[1] == 3)) return "Windows 8 至少需要 8 条文本才能使用渲染速度";
            if (version[0] >= 10 && Program.IsWindows11NewBlueScreen()) return "Windows 11 新版至少需要 4 条文本才能使用渲染速度";
            if (version[0] >= 10 && version[2] >= 22000) return "Windows 11 至少需要 10 条文本才能使用渲染速度";
            return "Windows 10 至少需要 10 条文本才能使用渲染速度";
        }

        private void UpdateRenderSpeedLabel()
        {
            if (_items.Count >= 100) _renderSpeedLabel.Text = "已达到最快渲染速度";
            else if (FixedSelected && _items.Count < FixedMinCount) _renderSpeedLabel.Text = FixedMinText;
            else _renderSpeedLabel.Text = "渲染速度: " + _renderSpeed.Value.ToString(CultureInfo.InvariantCulture);
        }

        private void LayoutRenderSpeed()
        {
            int left = _windows7 ? _fillMode.Right + 16 : _skipPercent.Left + _skipPercent.PreferredSize.Width + 18;
            int width = ClientSize.Width - left - 10;
            bool visible = !_windows7 && _fillMode.SelectedIndex != 0 && width >= 90;
            _renderSpeed.Visible = visible;
            _renderSpeedLabel.Visible = visible;
            if (!visible) return;
            _renderSpeedLabel.Location = new Point(left, 2);
            _renderSpeedLabel.BringToFront();
            _renderSpeed.Location = new Point(left, 32);
            _renderSpeed.Size = new Size(width, 30);
        }

        private void OnChanged()
        {
            _fixedWarning.Visible = !_windows7 && FixedSelected;
            foreach (ChangeTextRow row in _items) row.HintVisible = !_windows7 && FixedSelected;
            RefreshRenderSpeed();
            LayoutRenderSpeed();
        }

        private string BuildRowHint(int index)
        {
            bool windows11New = !Program.ForceWindows10BlueScreenEffect && Program.IsWindows11NewBlueScreen();
            bool failedOperation = IsFailedOperationSet != null && IsFailedOperationSet();
            if (windows11New)
            {
                if (index == 0) return "你的设备遇到问题，需要重启。";
                if (index == 1) return "(终止代码整行)";
                if (index == 2) return failedOperation ? "(失败的操作整行)" : "0% 完成";
                if (index == 3 && failedOperation) return "0% 完成";
                return "(对应百分比)";
            }
            if (Program.IsWindows8())
            {
                switch (index)
                {
                    case 0: return ":(";
                    case 1: return "你的电脑遇到问题，需要重新启动。";
                    case 2: return "我们只收集某些错误信息，然后为你重新启动。";
                    case 3: return "如果你想了解更多信息，则可以稍后在线搜索此错误:";
                    case 4: return "(对应蓝屏终止代码)";
                    case 5: return "(完成";
                    case 6: return "(对应百分比)";
                    case 7: return "% )";
                    default: return "(对应百分比)";
                }
            }
            switch (index)
            {
                case 0: return ":(";
                case 1: return "你的电脑遇到问题，需要重启。";
                case 2: return "我们只收集某些错误信息，然后为你重新启动。";
                case 3: return "有关此问题的详细信息和可能的解决方法，请访问:";
                case 4: return "https://www.windows.com/stopcode";
                case 5: return "如果致电支持人员，请向他们提供以下信息:";
                case 6: return "终止代码:";
                case 7: return "(对应蓝屏终止代码)";
                case 8: return failedOperation ? "失败的操作:" : "(对应百分比)";
                case 9: return failedOperation ? "(对应失败的操作的驱动)" : "% 完成";
                case 10: return "(对应百分比)";
                case 11: return failedOperation ? "% 完成" : "(对于百分比)";
                default: return "(对应百分比)";
            }
        }
    }

    internal sealed class ChangeTextPage : PageView
    {
        private readonly ChangeTextEditor _editor;
        private readonly CommandRequestHandler _send;
        private readonly PreviewRequestHandler _preview;
        private readonly Func<bool> _failedOperationSet;
        private readonly List<string> _appliedPreviewTexts = new List<string>();
        private int _appliedMode;
        private int _appliedTargetCount;
        public bool HasPreviewConfiguration { get; private set; }
        public bool SkipPercent { get { return !Program.IsWindowsVistaOr7() && (_appliedMode & 1) != 0; } }
        public int FillMode { get { int mode = Program.IsWindowsVistaOr7() ? _appliedMode << 1 : _appliedMode & 6; return mode == 6 ? 0 : mode; } }

        public ChangeTextPage(CommandRequestHandler send, PreviewRequestHandler preview, Func<bool> failedOperationSet) : base("替换文本", "配置蓝屏显示文本；可设置 1–100 条")
        {
            _send = send;
            _preview = preview;
            _failedOperationSet = failedOperationSet;
            CardPanel card = new CardPanel { Size = new Size(700, 486) };
            Label title = Ui.Label("ChangeText 替换蓝屏文本", 13F, FontStyle.Bold, Ui.Text);
            title.Location = new Point(22, 18);
            card.Controls.Add(title);
            _editor = new ChangeTextEditor { IsFailedOperationSet = failedOperationSet, Location = new Point(22, 52), Size = new Size(656, 352) };
            _editor.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            card.Controls.Add(_editor);
            ModernButton apply = new ModernButton { Text = "应用全部替换文本", Size = new Size(168, 42), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            apply.Location = new Point(card.ClientSize.Width - apply.Width - 22, 414);
            apply.Click += delegate { Apply(); };
            card.Controls.Add(apply);
            ModernButton previewButton = new ModernButton { Text = "预览", Size = new Size(100, 42), BaseColor = Ui.CardAlt, Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            previewButton.Location = new Point(apply.Left - previewButton.Width - 12, apply.Top);
            previewButton.Click += delegate
            {
                try
                {
                    PreviewSnapshot snapshot = PreviewSnapshot.CreateDefault(Program.IsWindowsVistaOr7());
                    FillChangeTextSnapshot(snapshot);
                    snapshot.Kind = PreviewKind.ModernChangeText;
                    _preview(snapshot, "替换文本预览");
                }
                catch (Exception ex)
                {
                    LanguageManager.Show(FindForm(), ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            };
            card.Controls.Add(previewButton);
            AddCard(card, true);
        }

        private void FillChangeTextSnapshot(PreviewSnapshot snapshot)
        {
            snapshot.ReplacementTexts.AddRange(_editor.GetPreviewTexts());
            snapshot.SkipPercent = !snapshot.Windows7 && (_editor.SelectedMode & 1) != 0;
            snapshot.ChangeTextFillMode = _editor.FixedSelected ? 0 : (snapshot.Windows7 ? _editor.SelectedMode << 1 : _editor.SelectedMode & 6);
        }

        public List<string> GetAppliedPreviewTexts()
        {
            return new List<string>(_appliedPreviewTexts);
        }

        public string BuildAppliedProtocolCommand(bool forceWindows10Layout, bool failedOperationSet)
        {
            if (!HasPreviewConfiguration) return null;
            return BuildProtocolCommand(_appliedPreviewTexts, _appliedMode, forceWindows10Layout, failedOperationSet, _appliedTargetCount);
        }

        private static void AppendHexUtf16(StringBuilder command, string value)
        {
            foreach (char ch in value) command.Append(((int)ch).ToString("X4", CultureInfo.InvariantCulture));
        }

        internal static string ValidateWindows7Text(string value)
        {
            value = value ?? string.Empty;
            if (value.Length > 32760 || value.Any(ch => ch == '\0' || ch > 0x7F)) throw new ArgumentException("Windows 7 仅支持不含 NUL 的 ASCII 文本，单条文本不能超过 32760 个字符。");
            return value;
        }

        internal static string BuildProtocolCommand(IList<string> values, int mode, bool forceWindows10Layout, bool failedOperationSet, int renderCount)
        {
            bool windows7 = Program.IsWindowsVistaOr7();
            int fillMode = windows7 ? mode : (mode & 6) >> 1;
            int target = fillMode == 0 ? values.Count : Math.Max(values.Count, Math.Min(100, renderCount));
            List<string> padded = new List<string>(values);
            if (fillMode == 1 && values.Count > 0)
            {
                string last = values[values.Count - 1];
                while (padded.Count < target) padded.Add(last);
            }
            else if (fillMode == 2 && values.Count > 0)
            {
                while (padded.Count < target) padded.AddRange(values);
            }
            else if (fillMode == 3)
            {
                while (padded.Count < target) padded.Add(string.Empty);
            }
            if (windows7)
            {
                if (mode < 0 || mode > 3) throw new ArgumentOutOfRangeException("mode");
                StringBuilder ansiCommand = new StringBuilder("CT ");
                ansiCommand.Append(mode.ToString(CultureInfo.InvariantCulture));
                foreach (string value in padded)
                {
                    ansiCommand.Append(" \"");
                    ansiCommand.Append(ValidateWindows7Text(value).Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t"));
                    ansiCommand.Append('"');
                }
                return ansiCommand.ToString();
            }
            bool skipPercent = (mode & 1) != 0;
            int[] version = Program.GetSystemVersion();
            bool windows10Layout = forceWindows10Layout || (version[2] < 26100 && version[0] <= 10);
            if ((mode & 6) == 6)
            {
                StringBuilder fixedCommand = new StringBuilder("CT ");
                fixedCommand.Append(mode.ToString(CultureInfo.InvariantCulture));
                if (windows10Layout)
                {
                    int placeholderCount = skipPercent ? (Program.IsWindows8() ? 202 : 101) : (Program.IsWindows8() ? 303 : 202);
                    fixedCommand.Append(" \"\u001fCT:3:");
                    fixedCommand.Append(placeholderCount.ToString(CultureInfo.InvariantCulture));
                    fixedCommand.Append('"');
                }
                else fixedCommand.Append(" \"\u001fCT:1:").Append(failedOperationSet ? "2" : "1").Append('"');
                foreach (string value in padded)
                {
                    if (value.IndexOf('\0') >= 0 || value.Length * 4 + 5 > 32760) throw new ArgumentException("固定位置模式的文本不能含 NUL，单条文本不能超过 8188 个 UTF-16 字符。");
                    fixedCommand.Append(" \"\u001fU16:");
                    AppendHexUtf16(fixedCommand, value);
                    fixedCommand.Append('"');
                }
                return fixedCommand.ToString();
            }
            StringBuilder command = new StringBuilder();
            command.Append("CT ");
            command.Append(mode.ToString(CultureInfo.InvariantCulture));
            if (windows10Layout)
            {
                int placeholderCount = skipPercent ? (Program.IsWindows8() ? 202 : 101) : (Program.IsWindows8() ? 303 : 202);
                command.Append(" \"\u001fCT:3:");
                command.Append(placeholderCount.ToString(CultureInfo.InvariantCulture));
                command.Append('"');
            }
            else command.Append(" \"\u001fCT:1:").Append(failedOperationSet ? "2" : "1").Append('"');
            for (int i = 0; i < padded.Count; i++)
            {
                command.Append(" \"");
                command.Append(padded[i]);
                command.Append('"');
            }
            return command.ToString();
        }

        private void Apply()
        {
            try
            {
                List<string> values = _editor.GetPreviewTexts();
                int mode = _editor.SelectedMode;
                int renderCount = _editor.RenderCount;
                string command = BuildProtocolCommand(values, mode, Program.ForceWindows10BlueScreenEffect, _failedOperationSet != null && _failedOperationSet(), renderCount);
                if (_send(command, "替换文本配置已设置\n"))
                {
                    _appliedPreviewTexts.Clear();
                    _appliedPreviewTexts.AddRange(values);
                    _appliedMode = mode;
                    _appliedTargetCount = renderCount;
                    HasPreviewConfiguration = true;
                }
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "文本格式无效", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }

    internal sealed class ChangeTextRow : UserControl
    {
        private readonly Label _index;
        private readonly Label _hint;
        private readonly TextBox _text;
        private readonly ModernButton _remove;
        public event EventHandler RemoveRequested;
        public event EventHandler ValueEdited;

        public ChangeTextRow(string value)
        {
            BackColor = Ui.CardAlt;
            Margin = new Padding(0, 0, 0, 8);
            Resize += delegate { Ui.RoundRegion(this, 7); };
            _hint = Ui.Label(string.Empty, 8.25F, FontStyle.Regular, Ui.Muted);
            _hint.AutoSize = false;
            _hint.AutoEllipsis = true;
            _hint.Location = new Point(50, 10);
            _hint.Size = new Size(Math.Max(60, ClientSize.Width - 60), 24);
            _hint.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _hint.Visible = false;
            Controls.Add(_hint);
            _index = Ui.Label("01", 9F, FontStyle.Bold, Ui.Accent);
            Controls.Add(_index);
            _remove = new ModernButton
            {
                AutoEllipsis = true,
                Padding = Padding.Empty,
                Text = "×",
                Size = new Size(38, 32),
                BaseColor = Ui.SoftRed,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            _remove.Click += delegate { if (RemoveRequested != null) RemoveRequested(this, EventArgs.Empty); };
            _remove.Location = new Point(ClientSize.Width - _remove.Width - 8, 17);

            _text = Ui.TextBox(value, false);
            _text.Location = new Point(50, 17);
            _text.Size = new Size(_remove.Left - _text.Left - 10, 30);
            _text.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _text.TextChanged += delegate { if (ValueEdited != null) ValueEdited(this, EventArgs.Empty); };
            Controls.Add(_text);
            Controls.Add(_remove);
            Relayout();
        }
        private void Relayout()
        {
            int boxTop = _hint.Visible ? 44 : 17;
            Height = _hint.Visible ? 90 : 64;
            _text.Location = new Point(50, boxTop);
            _index.Location = new Point(13, boxTop + 6);
            _remove.Location = new Point(ClientSize.Width - _remove.Width - 8, boxTop);
            _hint.BringToFront();
        }
        public int Index { set { _index.Text = value.ToString("00", CultureInfo.InvariantCulture); } }
        public string Value { get { return _text.Text; } }
        public string Hint { set { _hint.Text = value; } }
        public bool HintVisible { set { _hint.Visible = value; Relayout(); } }
    }

    internal enum QrPaintTool
    {
        Select,
        Brush,
        Eraser,
        Fill,
        Line,
        Rectangle,
        Ellipse,
        Text
    }

    internal sealed class QrConfiguration
    {
        private readonly int _width;
        private readonly int _length;
        private readonly uint[] _pixels;

        public QrConfiguration(int width, int length, uint[] pixels)
        {
            _width = width;
            _length = length;
            _pixels = pixels;
        }

        public long PixelCount { get { return _pixels.LongLength; } }
        public string Dimensions { get { return _width.ToString(CultureInfo.InvariantCulture) + " × " + _length.ToString(CultureInfo.InvariantCulture); } }

        public string BuildCommand()
        {
            StringBuilder command = new StringBuilder(32 + (_pixels.Length * 9));
            command.Append("QR ");
            command.Append(_width.ToString("X", CultureInfo.InvariantCulture));
            command.Append(' ');
            command.Append(_length.ToString("X", CultureInfo.InvariantCulture));
            command.Append(" {");
            for (int i = 0; i < _pixels.Length; i++)
            {
                if (i > 0) command.Append(',');
                command.Append(_pixels[i].ToString("X8", CultureInfo.InvariantCulture));
            }
            command.Append('}');
            return command.ToString();
        }

        public void ApplyToPreview(PreviewSnapshot snapshot)
        {
            snapshot.QrWidth = _width;
            snapshot.QrLength = _length;
            snapshot.QrPixels = (uint[])_pixels.Clone();
        }
    }

    internal sealed class QrEditorPage : PageView
    {
        private readonly LargeCommandRequestHandler _send;
        private readonly RectDescriptionRequestHandler _readRectDescription;
        private readonly NumericUpDown _width;
        private readonly NumericUpDown _length;
        private readonly NumericUpDown _thickness;
        private readonly NumericUpDown _fontSize;
        private readonly NumericUpDown _zoom;
        private readonly Label _dimensionStatus;
        private readonly Label _toolStatus;
        private readonly Panel _colorPreview;
        private readonly QrCanvasControl _canvas;
        private readonly Dictionary<QrPaintTool, ModernButton> _toolButtons = new Dictionary<QrPaintTool, ModernButton>();
        private QrConfiguration _appliedConfiguration;
        private long _requiredPixelCount;
        private uint _driverHeight;
        private uint _driverWidth;
        private bool _dimensionsLoaded;
        public bool HasAppliedConfiguration { get { return _appliedConfiguration != null; } }

        public QrEditorPage(LargeCommandRequestHandler send, RectDescriptionRequestHandler readRectDescription, bool showApply = true) : base("修改二维码", "将二维码改成自定义的图像")
        {
            _send = send;
            _readRectDescription = readRectDescription;
            CardPanel card = new CardPanel { Height = 615 };
            TableLayoutPanel layout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Margin = Padding.Empty,
                Padding = Padding.Empty,
                ColumnCount = 1,
                RowCount = 5,
                BackColor = Color.Transparent
            };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 36F));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 112F));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 92F));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 154F));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            card.Controls.Add(layout);
            Label title = Ui.Label("二维码画板", 13F, FontStyle.Bold, Ui.Text);
            title.Dock = DockStyle.Fill;
            title.TextAlign = ContentAlignment.MiddleLeft;
            layout.Controls.Add(title, 0, 0);
            FlowLayoutPanel statusBar = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                Margin = new Padding(0, 2, 0, 6),
                Padding = new Padding(8, 5, 8, 5),
                WrapContents = true,
                AutoScroll = true,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = Ui.CardAlt
            };
            layout.Controls.Add(statusBar, 0, 1);
            _width = CreateDimensionField(1);
            statusBar.Controls.Add(CreateFieldPanel("宽（行数）", _width, 104));
            Label multiply = Ui.Label("×", 12F, FontStyle.Bold, Ui.Muted);
            multiply.Margin = new Padding(2, 29, 2, 0);
            statusBar.Controls.Add(multiply);
            _length = CreateDimensionField(1);
            statusBar.Controls.Add(CreateFieldPanel("长（列数）", _length, 104));
            _dimensionStatus = Ui.Label(string.Empty, 9F, FontStyle.Bold, Ui.Green);
            _dimensionStatus.Margin = new Padding(10, 27, 8, 0);
            statusBar.Controls.Add(_dimensionStatus);
            ModernButton rebuild = CreateToolbarButton("重建画布", 112);
            rebuild.Margin = new Padding(8, 17, 2, 0);
            rebuild.Click += delegate { RebuildCanvas(); };
            statusBar.Controls.Add(rebuild);
            ModernButton apply = CreateToolbarButton("应用二维码", 124);
            apply.Margin = new Padding(8, 17, 2, 0);
            apply.BaseColor = Ui.Accent;
            apply.Click += delegate { Apply(); };
            if (showApply) statusBar.Controls.Add(apply);
            _toolStatus = Ui.Label("当前工具：画笔", 8.8F, FontStyle.Regular, Ui.Muted);
            _toolStatus.Margin = new Padding(12, 27, 8, 0);
            statusBar.Controls.Add(_toolStatus);
            FlowLayoutPanel tools = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                Margin = new Padding(0, 0, 0, 6),
                Padding = new Padding(6, 5, 6, 5),
                WrapContents = true,
                AutoScroll = true,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = Ui.CardAlt
            };
            layout.Controls.Add(tools, 0, 2);
            AddToolButton(tools, QrPaintTool.Select, "选择");
            AddToolButton(tools, QrPaintTool.Brush, "画笔");
            AddToolButton(tools, QrPaintTool.Eraser, "橡皮");
            AddToolButton(tools, QrPaintTool.Fill, "填充");
            AddToolButton(tools, QrPaintTool.Line, "直线");
            AddToolButton(tools, QrPaintTool.Rectangle, "矩形");
            AddToolButton(tools, QrPaintTool.Ellipse, "椭圆");
            AddToolButton(tools, QrPaintTool.Text, "文字");
            ModernButton import = CreateToolbarButton("导入图像", 92);
            import.Click += delegate { ImportImage(); };
            tools.Controls.Add(import);
            ModernButton undo = CreateToolbarButton("撤销", 66);
            undo.Click += delegate { _canvas.Undo(); };
            tools.Controls.Add(undo);
            ModernButton redo = CreateToolbarButton("重做", 66);
            redo.Click += delegate { _canvas.Redo(); };
            tools.Controls.Add(redo);
            ModernButton clear = CreateToolbarButton("清空", 66);
            clear.Click += delegate { _canvas.Clear(Color.White); };
            tools.Controls.Add(clear);
            ModernButton copy = CreateToolbarButton("复制", 66);
            copy.Click += delegate { _canvas.CopySelection(); };
            tools.Controls.Add(copy);
            ModernButton paste = CreateToolbarButton("粘贴", 66);
            paste.Click += delegate { _canvas.PasteClipboard(); };
            tools.Controls.Add(paste);
            FlowLayoutPanel options = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                Margin = new Padding(0, 0, 0, 6),
                Padding = new Padding(4, 3, 4, 3),
                WrapContents = true,
                AutoScroll = true,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = Color.Transparent
            };
            layout.Controls.Add(options, 0, 3);
            _thickness = CreateNumberField(2, 1, 64, 72);
            options.Controls.Add(CreateFieldPanel("粗细", _thickness, 78));
            _fontSize = CreateNumberField(18, 4, 128, 72);
            options.Controls.Add(CreateFieldPanel("字号", _fontSize, 78));
            _zoom = CreateNumberField(3, 1, 16, 72);
            options.Controls.Add(CreateFieldPanel("缩放倍数", _zoom, 86));
            _colorPreview = new Panel
            {
                Size = new Size(42, 29),
                BackColor = Color.Black,
                BorderStyle = BorderStyle.FixedSingle,
                Cursor = Cursors.Hand
            };
            _colorPreview.Click += delegate { PickCustomColor(); };
            options.Controls.Add(CreateFieldPanel("颜色", _colorPreview, 50));
            FlowLayoutPanel palette = new FlowLayoutPanel
            {
                Width = 600,
                Height = 70,
                Margin = new Padding(4, 1, 4, 1),
                Padding = new Padding(0),
                WrapContents = true,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = Color.Transparent
            };
            options.Controls.Add(palette);
            Color[] colors =
            {
                Color.Black, Color.White, Color.Gray, Color.Silver,
                Color.Red, Color.Maroon, Color.Orange, Color.Yellow,
                Color.Lime, Color.Green, Color.Cyan, Color.Teal,
                Color.Blue, Color.Navy, Color.Magenta, Color.Purple
            };
            foreach (Color color in colors) AddPaletteColor(palette, color);
            Button customColor = new Button
            {
                Text = "+",
                Size = new Size(30, 30),
                Margin = new Padding(2),
                FlatStyle = FlatStyle.Flat,
                BackColor = Ui.CardAlt,
                ForeColor = Ui.Text,
                Cursor = Cursors.Hand
            };
            customColor.Click += delegate { PickCustomColor(); };
            palette.Controls.Add(customColor);

            TableLayoutPanel canvasLayout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Margin = Padding.Empty,
                Padding = Padding.Empty,
                ColumnCount = 1,
                RowCount = 2,
                BackColor = Color.Transparent
            };
            canvasLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            canvasLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 27F));
            canvasLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            layout.Controls.Add(canvasLayout, 0, 4);
            Panel canvasHost = new Panel
            {
                Dock = DockStyle.Fill,
                Margin = Padding.Empty,
                AutoScroll = true,
                BackColor = Color.FromArgb(222, 229, 239),
                BorderStyle = BorderStyle.FixedSingle
            };
            canvasLayout.Controls.Add(canvasHost, 0, 1);
            _canvas = new QrCanvasControl(1, 1)
            {
                Location = new Point(8, 8),
                PrimaryColor = Color.Black,
                BrushSize = 2,
                TextSize = 18,
                Zoom = 3
            };
            canvasHost.Controls.Add(_canvas);
            _canvas.SizeChanged += delegate { canvasHost.AutoScrollMinSize = new Size(_canvas.Width + 16, _canvas.Height + 16); };
            canvasHost.AutoScrollMinSize = new Size(_canvas.Width + 16, _canvas.Height + 16);
            _width.ValueChanged += delegate { UpdateDimensionStatus(); };
            _length.ValueChanged += delegate { UpdateDimensionStatus(); };
            _thickness.ValueChanged += delegate { _canvas.BrushSize = decimal.ToInt32(_thickness.Value); };
            _fontSize.ValueChanged += delegate { _canvas.TextSize = decimal.ToInt32(_fontSize.Value); };
            _zoom.ValueChanged += delegate
            {
                _canvas.Zoom = decimal.ToInt32(_zoom.Value);
                if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom;
            };
            _canvas.ZoomChanged += delegate { if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom; };
            AddCard(card, true);
            SelectTool(QrPaintTool.Brush, "画笔");
            UpdateDimensionStatus();
        }

        public void LoadRectangleDescription()
        {
            try
            {
                DeviceClient.GP_RECT_DESC description = _readRectDescription();
                if (description.H == 0 || description.W == 0) throw new InvalidOperationException("驱动返回了错误的 H 和 W (H 或 W 不大于 0)");
                if (description.H > int.MaxValue || description.W > int.MaxValue) throw new InvalidOperationException($"驱动返回的 H({description.H}) 或 W({description.W}) 超出画布支持范围");
                long requiredPixelCount = checked((long)description.H * description.W);
                if (requiredPixelCount > int.MaxValue) throw new InvalidOperationException("驱动返回的 H × W 超出画布支持范围");
                if (_dimensionsLoaded && _requiredPixelCount != requiredPixelCount) _appliedConfiguration = null;
                _driverHeight = description.H;
                _driverWidth = description.W;
                _requiredPixelCount = requiredPixelCount;
                int maximumDimension = checked((int)requiredPixelCount);
                _width.Maximum = maximumDimension;
                _length.Maximum = maximumDimension;
                _width.Value = description.H;
                _length.Value = description.W;
                _canvas.ResizeCanvas(checked((int)description.H), checked((int)description.W));
                if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom;
                _dimensionsLoaded = true;
                UpdateDimensionStatus();
            }
            catch
            {
                _dimensionsLoaded = false;
                _appliedConfiguration = null;
                _dimensionStatus.Text = "未能从驱动读取有效的画布尺寸";
                _dimensionStatus.ForeColor = Ui.Red;
                throw;
            }
        }

        private static NumericUpDown CreateDimensionField(int value)
        {
            return CreateNumberField(value, 1, int.MaxValue, 96);
        }

        private static NumericUpDown CreateNumberField(int value, int minimum, int maximum, int width)
        {
            return new NumericUpDown
            {
                Size = new Size(width, 29),
                Minimum = minimum,
                Maximum = maximum,
                Value = value,
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 9.5F),
                ThousandsSeparator = false
            };
        }

        private static Panel CreateFieldPanel(string label, Control input, int width)
        {
            Panel panel = new Panel
            {
                Width = width,
                Height = Math.Max(60, input.Height + 28),
                Margin = new Padding(4, 1, 4, 1),
                BackColor = Color.Transparent
            };
            Label caption = Ui.Label(label, 8.3F, FontStyle.Regular, Ui.Muted);
            caption.Location = new Point(0, 0);
            input.Location = new Point(0, 24);
            panel.Controls.Add(caption);
            panel.Controls.Add(input);
            return panel;
        }

        private static ModernButton CreateToolbarButton(string text, int width)
        {
            return new ModernButton
            {
                Text = text,
                Size = new Size(width, 34),
                Margin = new Padding(3),
                BaseColor = Ui.CardAlt
            };
        }

        private void AddToolButton(FlowLayoutPanel tools, QrPaintTool tool, string text)
        {
            ModernButton button = CreateToolbarButton(text, 66);
            button.Click += delegate { SelectTool(tool, text); };
            _toolButtons.Add(tool, button);
            tools.Controls.Add(button);
        }

        private void SelectTool(QrPaintTool tool, string text)
        {
            _canvas.Tool = tool;
            foreach (KeyValuePair<QrPaintTool, ModernButton> item in _toolButtons) item.Value.SelectedState = item.Key == tool;
            _toolStatus.Text = "当前工具：" + text;
        }

        private void AddPaletteColor(FlowLayoutPanel palette, Color color)
        {
            Button swatch = new Button
            {
                Size = new Size(30, 30),
                Margin = new Padding(2),
                BackColor = color,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand,
                Tag = color
            };
            swatch.FlatAppearance.BorderColor = color == Color.Black ? Color.DimGray : Ui.Border;
            swatch.Click += delegate (object sender, EventArgs e) { SetColor((Color)((Control)sender).Tag); };
            palette.Controls.Add(swatch);
        }

        private void PickCustomColor()
        {
            using (ColorDialog dialog = new ColorDialog())
            {
                dialog.FullOpen = true;
                dialog.AnyColor = true;
                dialog.Color = _canvas.PrimaryColor;
                if (dialog.ShowDialog(FindForm()) == DialogResult.OK) SetColor(Color.FromArgb(255, dialog.Color.R, dialog.Color.G, dialog.Color.B));
            }
        }

        private void SetColor(Color color)
        {
            _canvas.PrimaryColor = color;
            _colorPreview.BackColor = color;
        }

        private void UpdateDimensionStatus()
        {
            if (!_dimensionsLoaded)
            {
                _dimensionStatus.Text = "等待从驱动读取 H × W";
                _dimensionStatus.ForeColor = Ui.Amber;
                return;
            }
            long width = decimal.ToInt64(_width.Value);
            long length = decimal.ToInt64(_length.Value);
            long product = width * length;
            bool valid = product == _requiredPixelCount;
            _dimensionStatus.Text = valid ? "有效：" + product.ToString(CultureInfo.InvariantCulture) + "(0x" + width.ToString("X", CultureInfo.InvariantCulture) + " × 0x" + length.ToString("X", CultureInfo.InvariantCulture) + ")" : "无效：" + product.ToString(CultureInfo.InvariantCulture) + " / " + _requiredPixelCount.ToString(CultureInfo.InvariantCulture);
            _dimensionStatus.ForeColor = valid ? Ui.Green : Ui.Red;
        }

        private bool TryGetValidDimensions(out int width, out int length)
        {
            width = decimal.ToInt32(_width.Value);
            length = decimal.ToInt32(_length.Value);
            if (!_dimensionsLoaded)
            {
                LanguageManager.Show(FindForm(), "尚未从驱动读取 GP_RECT_DESC，无法确定二维码画布像素数", "尺寸不可用", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
            if ((long)width * length == _requiredPixelCount) return true;
            LanguageManager.Show(FindForm(), "宽 × 长必须等于驱动返回的 H × W\n\nH × W：" + _driverHeight.ToString(CultureInfo.InvariantCulture) + " × " + _driverWidth.ToString(CultureInfo.InvariantCulture) + "\n要求像素数：" + _requiredPixelCount.ToString(CultureInfo.InvariantCulture), "尺寸无效", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }

        private void RebuildCanvas()
        {
            int width, length;
            if (!TryGetValidDimensions(out width, out length)) return;
            _canvas.ResizeCanvas(width, length);
            if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom;
            UpdateDimensionStatus();
        }

        private void ImportImage()
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Title = LanguageManager.T("导入图像到二维码画板");
                dialog.Filter = LanguageManager.T("图像文件|*.png;*.jpg;*.jpeg;*.bmp;*.gif|所有文件|*.*");
                if (dialog.ShowDialog(FindForm()) != DialogResult.OK) return;
                try { _canvas.ImportImage(dialog.FileName); }
                catch (Exception ex) { LanguageManager.Show(FindForm(), ex.Message, "无法导入图像", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            }
        }

        public QrConfiguration CaptureConfiguration()
        {
            int width, length;
            if (!TryGetValidDimensions(out width, out length)) return null;
            if (_canvas.ProtocolWidth != width || _canvas.ProtocolLength != length) _canvas.ResizeCanvas(width, length);
            if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom;
            uint[] pixels = _canvas.GetArgbPixels();
            if (pixels.LongLength != _requiredPixelCount) throw new InvalidOperationException("画布数据项数量不等于驱动返回的 H × W");
            return new QrConfiguration(width, length, pixels);
        }

        public QrConfiguration CaptureSilently()
        {
            if (!_dimensionsLoaded) return null;
            int width = decimal.ToInt32(_width.Value);
            int length = decimal.ToInt32(_length.Value);
            if ((long)width * length != _requiredPixelCount) return null;
            if (_canvas.ProtocolWidth != width || _canvas.ProtocolLength != length) _canvas.ResizeCanvas(width, length);
            uint[] pixels = _canvas.GetArgbPixels();
            if (pixels.LongLength != _requiredPixelCount) return null;
            return new QrConfiguration(width, length, pixels);
        }

        public bool MatchesCurrentDimensions(QrConfiguration configuration)
        {
            return _dimensionsLoaded && configuration.PixelCount == _requiredPixelCount;
        }

        private void Apply()
        {
            try
            {
                QrConfiguration configuration = CaptureConfiguration();
                if (configuration == null) return;
                string confirmation = "是否应用当前二维码图像？\n\n宽 × 长：" + configuration.Dimensions + "\nARGB 像素数：" + configuration.PixelCount.ToString(CultureInfo.InvariantCulture);
                if (_send(configuration.BuildCommand(), confirmation, "二维码图像已应用")) _appliedConfiguration = configuration;
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "无法应用二维码", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        public void ApplyToPreview(PreviewSnapshot snapshot)
        {
            if (_appliedConfiguration != null && snapshot != null) _appliedConfiguration.ApplyToPreview(snapshot);
        }
    }

    internal sealed class QrCanvasControl : Control
    {
        private enum SelectionHandle
        {
            None,
            TopLeft,
            Top,
            TopRight,
            Right,
            BottomRight,
            Bottom,
            BottomLeft,
            Left
        }

        private struct InlineTextHistoryState
        {
            public readonly string Text;
            public readonly int Caret;
            public readonly int Anchor;

            public InlineTextHistoryState(string text, int caret, int anchor)
            {
                Text = text;
                Caret = caret;
                Anchor = anchor;
            }
        }

        private const TextFormatFlags NaturalTextFlags = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.PreserveGraphicsClipping;
        private const int CanvasMargin = 12;
        private readonly bool _useProportionalText;
        private Bitmap _image;
        private Rectangle _imageBounds;
        private bool _drawing;
        private Point _startPoint;
        private Point _lastPoint;
        private Point _currentPoint;
        private int _zoom = 3;
        private QrPaintTool _tool;
        private Color _primaryColor = Color.Black;
        private int _brushSize = 2;
        private string _textValue = string.Empty;
        private int _textSize = 18;
        private Point _textOrigin;
        private bool _isEditingText;
        private string _editingTextValue = string.Empty;
        private int _textCaretIndex;
        private int _textSelectionAnchor;
        private bool _selectingText;
        private bool _caretVisible;
        private readonly Timer _caretTimer;
        private readonly List<InlineTextHistoryState> _textUndo = new List<InlineTextHistoryState>();
        private readonly List<InlineTextHistoryState> _textRedo = new List<InlineTextHistoryState>();
        private Rectangle _selection = Rectangle.Empty;
        private bool _selecting;
        private bool _movingSelection;
        private bool _resizingSelection;
        private Bitmap _floatingSelection;
        private Rectangle _floatingSourceSelection;
        private Point _selectionOffset;
        private Rectangle _resizeStartSelection;
        private SelectionHandle _activeSelectionHandle;
        private bool _selectionIsText;
        private int _selectionTextSize = 18;
        private readonly List<Bitmap> _undo = new List<Bitmap>();
        private readonly List<Bitmap> _redo = new List<Bitmap>();
        public event EventHandler ZoomChanged;
        public event EventHandler TextValueChanged;

        public QrCanvasControl(int protocolWidth, int protocolLength, bool useProportionalText = false)
        {
            _useProportionalText = useProportionalText;
            DoubleBuffered = true;
            BackColor = Color.White;
            Cursor = Cursors.Cross;
            TabStop = true;
            ImeMode = _useProportionalText ? ImeMode.NoControl : ImeMode.On;
            SetStyle(ControlStyles.Selectable, true);
            _caretTimer = new Timer { Interval = 500 };
            _caretTimer.Tick += delegate
            {
                _caretVisible = _isEditingText && ContainsFocus && !_caretVisible;
                if (_isEditingText) Invalidate();
            };
            _image = CreateBlankBitmap(protocolLength, protocolWidth, Color.White);
            using (Graphics graphics = Graphics.FromImage(_image)) BsodQrPattern.Draw(graphics, new RectangleF(0, 0, _image.Width, _image.Height));
            Tool = QrPaintTool.Brush;
            PrimaryColor = Color.Black;
            BrushSize = 2;
            TextValue = string.Empty;
            TextSize = 18;
            UpdateCanvasSize();
        }

        public QrPaintTool Tool
        {
            get { return _tool; }
            set
            {
                if (_tool == value) return;
                if (_tool == QrPaintTool.Text) CommitTextEditor();
                _tool = value;
                Cursor = value == QrPaintTool.Text ? Cursors.IBeam : Cursors.Cross;
                Invalidate();
            }
        }
        public Color PrimaryColor
        {
            get { return _primaryColor; }
            set
            {
                Color next = Color.FromArgb(255, value.R, value.G, value.B);
                if (_primaryColor.ToArgb() == next.ToArgb()) return;
                _primaryColor = next;
                if (!_isEditingText && _selectionIsText && !_selection.IsEmpty && !_drawing) RecolorSelection(next);
                Invalidate();
            }
        }
        public int BrushSize
        {
            get { return _brushSize; }
            set { _brushSize = Math.Max(1, value); }
        }
        public string TextValue
        {
            get { return _textValue ?? string.Empty; }
            set
            {
                _textValue = value ?? string.Empty;
                if (_isEditingText)
                {
                    _editingTextValue = _textValue;
                    _textCaretIndex = _editingTextValue.Length;
                    _textSelectionAnchor = _textCaretIndex;
                    ResetCaretBlink();
                }
            }
        }
        public int TextSize
        {
            get { return _textSize; }
            set
            {
                int next = Math.Max(4, value);
                if (_textSize == next) return;
                _textSize = next;
                if (!_isEditingText && _selectionIsText && !_selection.IsEmpty && !_drawing && _selectionTextSize > 0)
                {
                    ScaleSelection((float)next / _selectionTextSize);
                    _selectionTextSize = next;
                }
                Invalidate();
            }
        }
        public int ProtocolWidth { get { return _image.Height; } }
        public int ProtocolLength { get { return _image.Width; } }
        public int Zoom
        {
            get { return _zoom; }
            set
            {
                int next = Math.Max(1, Math.Min(16, value));
                int largest = Math.Max(_image.Width, _image.Height);
                while (next > 1 && ((long)largest * next) > 30000L) next--;
                if (_zoom == next) return;
                _zoom = next;
                UpdateCanvasSize();
                Invalidate();
                if (ZoomChanged != null) ZoomChanged(this, EventArgs.Empty);
            }
        }

        public void ResizeCanvas(int protocolWidth, int protocolLength)
        {
            CommitTextEditor();
            CommitFloatingSelection();
            if (protocolWidth <= 0 || protocolLength <= 0) throw new ArgumentOutOfRangeException("protocolWidth", "画布尺寸必须大于 0");
            if (_image.Height == protocolWidth && _image.Width == protocolLength) return;
            Bitmap resized = CreateBlankBitmap(protocolLength, protocolWidth, Color.White);
            using (Graphics graphics = Graphics.FromImage(resized))
            {
                graphics.InterpolationMode = InterpolationMode.NearestNeighbor;
                graphics.PixelOffsetMode = PixelOffsetMode.Half;
                graphics.DrawImage(_image, new Rectangle(0, 0, protocolLength, protocolWidth), new Rectangle(0, 0, _image.Width, _image.Height), GraphicsUnit.Pixel);
            }
            _image.Dispose();
            _image = resized;
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            ClearHistory();
            Zoom = _zoom;
            UpdateCanvasSize();
            Invalidate();
        }

        public void ImportImage(string path)
        {
            CommitTextEditor();
            CommitFloatingSelection();
            using (Image source = Image.FromFile(path))
            {
                PushUndo();
                using (Graphics graphics = Graphics.FromImage(_image))
                {
                    graphics.Clear(Color.White);
                    graphics.InterpolationMode = InterpolationMode.HighQualityBicubic;
                    graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
                    graphics.DrawImage(source, new Rectangle(0, 0, _image.Width, _image.Height));
                }
            }
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            Invalidate();
        }

        public void Clear(Color color)
        {
            CommitTextEditor();
            CommitFloatingSelection();
            PushUndo();
            using (Graphics graphics = Graphics.FromImage(_image)) graphics.Clear(color);
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            Invalidate();
        }

        public void Undo()
        {
            if (_isEditingText)
            {
                UndoInlineText();
                return;
            }
            CommitTextEditor();
            CommitFloatingSelection();
            if (_undo.Count == 0) return;
            _redo.Add(CloneBitmap(_image));
            int index = _undo.Count - 1;
            Bitmap previous = _undo[index];
            _undo.RemoveAt(index);
            _image.Dispose();
            _image = previous;
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            Invalidate();
        }

        public void Redo()
        {
            if (_isEditingText)
            {
                RedoInlineText();
                return;
            }
            CommitTextEditor();
            CommitFloatingSelection();
            if (_redo.Count == 0) return;
            _undo.Add(CloneBitmap(_image));
            int index = _redo.Count - 1;
            Bitmap next = _redo[index];
            _redo.RemoveAt(index);
            _image.Dispose();
            _image = next;
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            Invalidate();
        }

        public void SelectAllPixels()
        {
            CommitTextEditor();
            CommitFloatingSelection();
            _selection = new Rectangle(0, 0, _image.Width, _image.Height);
            _selectionIsText = false;
            Invalidate();
        }

        public void CopySelection()
        {
            CommitTextEditor();
            CommitFloatingSelection();
            Rectangle source = _selection.IsEmpty ? new Rectangle(0, 0, _image.Width, _image.Height) : _selection;
            try
            {
                using (Bitmap copy = ExtractBitmap(source)) Clipboard.SetDataObject(copy, true);
            }
            catch (ExternalException ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "无法复制图像", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        public void CutSelection()
        {
            if (_selection.IsEmpty) return;
            CopySelection();
            DeleteSelection();
        }

        public void PasteClipboard()
        {
            CommitTextEditor();
            CommitFloatingSelection();
            try
            {
                if (!Clipboard.ContainsImage()) return;
                using (Image pasted = Clipboard.GetImage())
                {
                    if (pasted == null) return;
                    int width = Math.Max(1, Math.Min(_image.Width, pasted.Width));
                    int height = Math.Max(1, Math.Min(_image.Height, pasted.Height));
                    int left = _selection.IsEmpty ? 0 : Math.Min(_image.Width - width, _selection.Left + 1);
                    int top = _selection.IsEmpty ? 0 : Math.Min(_image.Height - height, _selection.Top + 1);
                    Rectangle target = new Rectangle(Math.Max(0, left), Math.Max(0, top), width, height);
                    PushUndo();
                    using (Graphics graphics = Graphics.FromImage(_image))
                    {
                        graphics.InterpolationMode = InterpolationMode.NearestNeighbor;
                        graphics.PixelOffsetMode = PixelOffsetMode.Half;
                        graphics.DrawImage(pasted, target);
                    }
                    _selection = target;
                    _selectionIsText = false;
                }
                Invalidate();
            }
            catch (ExternalException ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "无法粘贴图像", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        public void DeleteSelection()
        {
            CommitTextEditor();
            CommitFloatingSelection();
            if (_selection.IsEmpty) return;
            PushUndo();
            ClearImageRectangle(_selection);
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            Invalidate();
        }

        public void DuplicateSelection()
        {
            CommitTextEditor();
            CommitFloatingSelection();
            if (_selection.IsEmpty) return;
            using (Bitmap copy = ExtractBitmap(_selection))
            {
                int left = Math.Min(_image.Width - _selection.Width, _selection.Left + 1);
                int top = Math.Min(_image.Height - _selection.Height, _selection.Top + 1);
                Rectangle target = new Rectangle(Math.Max(0, left), Math.Max(0, top), _selection.Width, _selection.Height);
                PushUndo();
                DrawBitmap(copy, target);
                _selection = target;
            }
            Invalidate();
        }

        public void ScaleSelection(float factor)
        {
            CommitTextEditor();
            CommitFloatingSelection();
            if (_selection.IsEmpty || factor <= 0F) return;
            int width = Math.Max(1, Math.Min(_image.Width - _selection.Left, (int)Math.Round(_selection.Width * factor)));
            int height = Math.Max(1, Math.Min(_image.Height - _selection.Top, (int)Math.Round(_selection.Height * factor)));
            Rectangle target = new Rectangle(_selection.Left, _selection.Top, width, height);
            if (target == _selection) return;
            using (Bitmap source = ExtractBitmap(_selection))
            {
                PushUndo();
                ClearImageRectangle(_selection);
                DrawBitmap(source, target);
            }
            _selection = target;
            Invalidate();
        }

        public void MoveSelection(int dx, int dy)
        {
            CommitTextEditor();
            CommitFloatingSelection();
            if (_selection.IsEmpty) return;
            int left = Math.Max(0, Math.Min(_image.Width - _selection.Width, _selection.Left + dx));
            int top = Math.Max(0, Math.Min(_image.Height - _selection.Height, _selection.Top + dy));
            if (left == _selection.Left && top == _selection.Top) return;
            using (Bitmap source = ExtractBitmap(_selection))
            {
                PushUndo();
                ClearImageRectangle(_selection);
                _selection = new Rectangle(left, top, _selection.Width, _selection.Height);
                DrawBitmap(source, _selection);
            }
            Invalidate();
        }

        public void LoadDisplayPixels(int width, int height, uint[] pixels)
        {
            ResizeCanvas(height, width);
            CancelTextEditor();
            CommitFloatingSelection();
            int index = 0;
            for (int y = 0; y < height; y++) for (int x = 0; x < width; x++) _image.SetPixel(x, y, Color.FromArgb(unchecked((int)pixels[index++])));
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            ClearHistory();
            Invalidate();
        }

        public uint[] GetArgbPixels()
        {
            CommitTextEditor();
            CommitFloatingSelection();
            uint[] pixels = new uint[_image.Width * _image.Height];
            int index = 0;
            for (int y = 0; y < _image.Height; y++) for (int x = 0; x < _image.Width; x++) pixels[index++] = unchecked((uint)_image.GetPixel(x, y).ToArgb());
            return pixels;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            _imageBounds = new Rectangle(CanvasMargin, CanvasMargin, _image.Width * _zoom, _image.Height * _zoom);
            using (HatchBrush checker = new HatchBrush(HatchStyle.LargeCheckerBoard, Color.FromArgb(238, 242, 247), Color.White)) e.Graphics.FillRectangle(checker, _imageBounds);
            e.Graphics.InterpolationMode = InterpolationMode.NearestNeighbor;
            e.Graphics.PixelOffsetMode = PixelOffsetMode.Half;
            e.Graphics.DrawImage(_image, _imageBounds, new Rectangle(0, 0, _image.Width, _image.Height), GraphicsUnit.Pixel);
            using (Pen border = new Pen(Color.FromArgb(110, 124, 145))) e.Graphics.DrawRectangle(border, _imageBounds);
            if (_zoom >= 6) DrawPixelGrid(e.Graphics);
            if (_drawing && IsPreviewTool(Tool)) DrawPreview(e.Graphics, _currentPoint);
            if (_floatingSelection != null && !_selection.IsEmpty) DrawFloatingSelection(e.Graphics);
            if (!_selection.IsEmpty) DrawSelectionFrame(e.Graphics);
            if (_isEditingText) DrawInlineTextEditor(e.Graphics);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left) return;
            Focus();
            Point point;
            if (Tool == QrPaintTool.Select)
            {
                SelectionHandle handle = HitTestSelectionHandle(e.Location);
                if (!TryMapPoint(e.Location, out point) && handle == SelectionHandle.None) return;
                if (handle != SelectionHandle.None) point = MapPointClamped(e.Location);
                BeginSelection(point, handle);
                return;
            }
            if (Tool == QrPaintTool.Text)
            {
                if (_isEditingText && HitTestInlineText(e.Location))
                {
                    BeginInlineTextSelection(e.Location, (ModifierKeys & Keys.Shift) == Keys.Shift);
                    return;
                }
                if (!TryMapPoint(e.Location, out point)) return;
                BeginTextEditor(point);
                return;
            }
            if (!TryMapPoint(e.Location, out point)) return;
            PushUndo();
            _startPoint = point;
            _lastPoint = point;
            _currentPoint = point;
            _drawing = true;
            Capture = true;
            if (Tool == QrPaintTool.Fill)
            {
                FloodFill(point, PrimaryColor);
                _drawing = false;
                Capture = false;
                Invalidate();
            }
            else if (Tool == QrPaintTool.Brush || Tool == QrPaintTool.Eraser)
            {
                DrawStroke(point, point, Tool == QrPaintTool.Eraser ? Color.White : PrimaryColor);
                Invalidate();
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_selectingText)
            {
                UpdateInlineTextSelection(e.Location);
                return;
            }
            if (!_drawing)
            {
                UpdatePointerCursor(e.Location);
                return;
            }
            Point point;
            if (Tool == QrPaintTool.Select)
            {
                point = MapPointClamped(e.Location);
                UpdateSelection(point);
            }
            else
            {
                if (!TryMapPoint(e.Location, out point)) return;
                if (Tool == QrPaintTool.Brush || Tool == QrPaintTool.Eraser)
                {
                    DrawStroke(_lastPoint, point, Tool == QrPaintTool.Eraser ? Color.White : PrimaryColor);
                    _lastPoint = point;
                }
                else if (IsPreviewTool(Tool)) _currentPoint = ApplyShiftConstraint(_startPoint, point, Tool);
            }
            Invalidate();
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_selectingText && e.Button == MouseButtons.Left)
            {
                _selectingText = false;
                Capture = false;
                ResetCaretBlink();
                return;
            }
            if (!_drawing || e.Button != MouseButtons.Left) return;
            Point point;
            if (Tool == QrPaintTool.Select)
            {
                point = MapPointClamped(e.Location);
                UpdateSelection(point);
                FinishSelectionInteraction();
                UpdatePointerCursor(e.Location);
                return;
            }
            if (!TryMapPoint(e.Location, out point)) point = _currentPoint;
            point = ApplyShiftConstraint(_startPoint, point, Tool);
            if (Tool == QrPaintTool.Line) DrawStroke(_startPoint, point, PrimaryColor);
            else if (Tool == QrPaintTool.Rectangle) DrawShape(_startPoint, point, false);
            else if (Tool == QrPaintTool.Ellipse) DrawShape(_startPoint, point, true);
            _drawing = false;
            Capture = false;
            Invalidate();
        }

        protected override void OnMouseCaptureChanged(EventArgs e)
        {
            base.OnMouseCaptureChanged(e);
            if (!Capture && _selectingText) _selectingText = false;
            if (!Capture && _drawing && MouseButtons == MouseButtons.None)
            {
                if (Tool == QrPaintTool.Select) FinishSelectionInteraction();
                else
                {
                    _drawing = false;
                    Invalidate();
                }
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (!_drawing) Cursor = Tool == QrPaintTool.Text ? Cursors.IBeam : Cursors.Cross;
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            if ((ModifierKeys & Keys.Control) == Keys.Control)
            {
                Zoom += e.Delta > 0 ? 1 : -1;
                return;
            }
            base.OnMouseWheel(e);
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (_useProportionalText && !Focused) return base.ProcessCmdKey(ref msg, keyData);
            Keys key = keyData & Keys.KeyCode;
            bool control = (keyData & Keys.Control) == Keys.Control;
            bool shift = (keyData & Keys.Shift) == Keys.Shift;
            if (_isEditingText && ProcessInlineTextKey(key, control, shift)) return true;
            if (control && shift && key == Keys.Z) { Redo(); return true; }
            if (control && key == Keys.Z) { Undo(); return true; }
            if (control && key == Keys.Y) { Redo(); return true; }
            if (control && key == Keys.C) { CopySelection(); return true; }
            if (control && key == Keys.X) { CutSelection(); return true; }
            if (control && key == Keys.V) { PasteClipboard(); return true; }
            if (control && key == Keys.A) { SelectAllPixels(); return true; }
            if (control && key == Keys.D) { DuplicateSelection(); return true; }
            if (control && (key == Keys.Add || key == Keys.Oemplus))
            {
                if (_selection.IsEmpty) Zoom++;
                else ScaleSelection(1.25F);
                return true;
            }
            if (control && (key == Keys.Subtract || key == Keys.OemMinus))
            {
                if (_selection.IsEmpty) Zoom--;
                else ScaleSelection(0.8F);
                return true;
            }
            if (control && key == Keys.D0) { Zoom = 3; return true; }
            if (control && key == Keys.Insert) { CopySelection(); return true; }
            if (shift && key == Keys.Insert) { PasteClipboard(); return true; }
            if (shift && key == Keys.Delete) { CutSelection(); return true; }
            if (key == Keys.Delete) { DeleteSelection(); return true; }
            if (key == Keys.Escape)
            {
                if (_isEditingText) CancelTextEditor();
                else { CommitFloatingSelection(); _selection = Rectangle.Empty; _selectionIsText = false; Invalidate(); }
                return true;
            }
            int step = shift ? 10 : 1;
            if (key == Keys.Left) { MoveSelection(-step, 0); return true; }
            if (key == Keys.Right) { MoveSelection(step, 0); return true; }
            if (key == Keys.Up) { MoveSelection(0, -step); return true; }
            if (key == Keys.Down) { MoveSelection(0, step); return true; }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        protected override void OnKeyPress(KeyPressEventArgs e)
        {
            if (_isEditingText && (!_useProportionalText || Focused) && !char.IsControl(e.KeyChar))
            {
                InsertInlineText(e.KeyChar.ToString());
                e.Handled = true;
                return;
            }
            base.OnKeyPress(e);
        }

        private void DrawStroke(Point start, Point end, Color color)
        {
            using (Graphics graphics = Graphics.FromImage(_image))
            using (Pen pen = new Pen(color, Math.Max(1, BrushSize)))
            {
                graphics.SmoothingMode = SmoothingMode.None;
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                graphics.DrawLine(pen, start, end);
            }
        }

        private void DrawShape(Point start, Point end, bool ellipse)
        {
            int left = Math.Min(start.X, end.X);
            int top = Math.Min(start.Y, end.Y);
            int width = Math.Max(1, Math.Abs(end.X - start.X));
            int height = Math.Max(1, Math.Abs(end.Y - start.Y));
            using (Graphics graphics = Graphics.FromImage(_image))
            using (Pen pen = new Pen(PrimaryColor, Math.Max(1, BrushSize)))
            {
                graphics.SmoothingMode = SmoothingMode.None;
                if (ellipse) graphics.DrawEllipse(pen, left, top, width, height);
                else graphics.DrawRectangle(pen, left, top, width, height);
            }
        }

        private void DrawText(Point point)
        {
            using (Graphics graphics = Graphics.FromImage(_image))
            using (Font font = CreateNaturalTextFont(Math.Max(4, TextSize)))
            {
                DrawNaturalTextLines(graphics, TextValue, font, point, PrimaryColor);
            }
        }

        private Rectangle MeasureTextBounds(Point point, string text)
        {
            using (Graphics graphics = Graphics.FromImage(_image))
            using (Font font = CreateNaturalTextFont(Math.Max(4, TextSize)))
            {
                string[] lines = text.Split(new[] { '\n' }, StringSplitOptions.None);
                int width = 0;
                foreach (string line in lines) width = Math.Max(width, (int)Math.Ceiling(MeasureNaturalTextWidth(graphics, font, line)));
                int height = Math.Max(1, lines.Length * GetNaturalTextLineHeight(graphics, font));
                Rectangle bounds = new Rectangle(point.X, point.Y, Math.Max(1, width), height);
                return Rectangle.Intersect(new Rectangle(0, 0, _image.Width, _image.Height), bounds);
            }
        }

        private Font CreateNaturalTextFont(int pixelSize)
        {
            if (_useProportionalText) return new Font("Segoe UI", pixelSize, FontStyle.Regular, GraphicsUnit.Pixel);
            return new Font(SystemFonts.MessageBoxFont.FontFamily, Math.Max(1, pixelSize), FontStyle.Regular, GraphicsUnit.Pixel);
        }

        private static StringFormat CreateProportionalTextFormat()
        {
            StringFormat format = StringFormat.GenericTypographic;
            format.FormatFlags |= StringFormatFlags.MeasureTrailingSpaces;
            return format;
        }

        private float MeasureNaturalTextWidth(Graphics graphics, Font font, string text)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            if (_useProportionalText)
            {
                graphics.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                using (StringFormat format = CreateProportionalTextFormat())
                    return graphics.MeasureString(text, font, PointF.Empty, format).Width;
            }
            return TextRenderer.MeasureText(graphics, text, font, new Size(32767, 32767), NaturalTextFlags).Width;
        }

        private int GetNaturalTextLineHeight(Graphics graphics, Font font)
        {
            if (_useProportionalText) return (int)Math.Ceiling(font.GetHeight(graphics));
            return Math.Max(1, TextRenderer.MeasureText(graphics, "Ag", font, new Size(32767, 32767), NaturalTextFlags).Height);
        }

        private void DrawNaturalTextLines(Graphics graphics, string text, Font font, Point origin, Color color)
        {
            string[] lines = (text ?? string.Empty).Split(new[] { '\n' }, StringSplitOptions.None);
            int lineHeight = GetNaturalTextLineHeight(graphics, font);
            if (_useProportionalText)
            {
                graphics.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                using (StringFormat format = CreateProportionalTextFormat())
                using (Brush brush = new SolidBrush(color))
                    for (int i = 0; i < lines.Length; i++)
                        if (lines[i].Length > 0) graphics.DrawString(lines[i], font, brush, new PointF(origin.X, origin.Y + (i * lineHeight)), format);
                return;
            }
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].Length == 0) continue;
                TextRenderer.DrawText(graphics, lines[i], font, new Point(origin.X, origin.Y + (i * lineHeight)), color, NaturalTextFlags);
            }
        }

        private void BeginTextEditor(Point point)
        {
            CommitTextEditor();
            CommitFloatingSelection();
            _selection = Rectangle.Empty;
            _selectionIsText = false;
            _textOrigin = point;
            _textValue = string.Empty;
            _editingTextValue = string.Empty;
            _textCaretIndex = 0;
            _textSelectionAnchor = 0;
            _textUndo.Clear();
            _textRedo.Clear();
            _isEditingText = true;
            _caretTimer.Start();
            ResetCaretBlink();
            Focus();
            Invalidate();
        }

        private void CommitTextEditor()
        {
            if (!_isEditingText) return;
            string text = _editingTextValue;
            _textValue = text;
            StopInlineTextEditor();
            if (!string.IsNullOrEmpty(text))
            {
                PushUndo();
                DrawText(_textOrigin);
                _selection = MeasureTextBounds(_textOrigin, text);
                _selectionIsText = !_selection.IsEmpty;
                _selectionTextSize = TextSize;
            }
            else
            {
                _selection = Rectangle.Empty;
                _selectionIsText = false;
            }
            Invalidate();
            if (TextValueChanged != null) TextValueChanged(this, EventArgs.Empty);
        }

        private void CancelTextEditor()
        {
            if (!_isEditingText) return;
            StopInlineTextEditor();
            _editingTextValue = string.Empty;
            Invalidate();
        }

        private void StopInlineTextEditor()
        {
            _isEditingText = false;
            _selectingText = false;
            _caretVisible = false;
            _caretTimer.Stop();
            _textUndo.Clear();
            _textRedo.Clear();
            if (Capture) Capture = false;
        }

        private void ResetCaretBlink()
        {
            _caretVisible = true;
            _caretTimer.Stop();
            if (_isEditingText) _caretTimer.Start();
            Invalidate();
        }

        private InlineTextHistoryState CaptureInlineTextState()
        {
            return new InlineTextHistoryState(_editingTextValue, _textCaretIndex, _textSelectionAnchor);
        }

        private void RestoreInlineTextState(InlineTextHistoryState state)
        {
            _editingTextValue = state.Text ?? string.Empty;
            _textCaretIndex = Math.Max(0, Math.Min(_editingTextValue.Length, state.Caret));
            _textSelectionAnchor = Math.Max(0, Math.Min(_editingTextValue.Length, state.Anchor));
            ResetCaretBlink();
        }

        private void PushInlineTextUndo()
        {
            _textUndo.Add(CaptureInlineTextState());
            _textRedo.Clear();
        }

        private void UndoInlineText()
        {
            if (_textUndo.Count == 0) return;
            _textRedo.Add(CaptureInlineTextState());
            int index = _textUndo.Count - 1;
            InlineTextHistoryState state = _textUndo[index];
            _textUndo.RemoveAt(index);
            RestoreInlineTextState(state);
        }

        private void RedoInlineText()
        {
            if (_textRedo.Count == 0) return;
            _textUndo.Add(CaptureInlineTextState());
            int index = _textRedo.Count - 1;
            InlineTextHistoryState state = _textRedo[index];
            _textRedo.RemoveAt(index);
            RestoreInlineTextState(state);
        }

        private bool ProcessInlineTextKey(Keys key, bool control, bool shift)
        {
            if (control && key == Keys.Enter)
            {
                CommitTextEditor();
                Focus();
                return true;
            }
            if (key == Keys.Escape)
            {
                CancelTextEditor();
                return true;
            }
            if (control && key == Keys.A)
            {
                _textSelectionAnchor = 0;
                _textCaretIndex = _editingTextValue.Length;
                ResetCaretBlink();
                return true;
            }
            if ((control && key == Keys.C) || (control && key == Keys.Insert))
            {
                CopyInlineTextSelection();
                return true;
            }
            if ((control && key == Keys.X) || (shift && key == Keys.Delete))
            {
                if (InlineTextSelectionLength > 0)
                {
                    CopyInlineTextSelection();
                    PushInlineTextUndo();
                    DeleteInlineTextSelection();
                }
                return true;
            }
            if ((control && key == Keys.V) || (shift && key == Keys.Insert))
            {
                PasteInlineText();
                return true;
            }
            if (control && key == Keys.Z)
            {
                if (shift) RedoInlineText();
                else UndoInlineText();
                return true;
            }
            if (control && key == Keys.Y)
            {
                RedoInlineText();
                return true;
            }
            if (key == Keys.Back)
            {
                if (InlineTextSelectionLength > 0 || _textCaretIndex > 0)
                {
                    PushInlineTextUndo();
                    if (!DeleteInlineTextSelection())
                    {
                        _editingTextValue = _editingTextValue.Remove(_textCaretIndex - 1, 1);
                        MoveInlineTextCaret(_textCaretIndex - 1, false);
                    }
                }
                ResetCaretBlink();
                return true;
            }
            if (key == Keys.Delete)
            {
                if (InlineTextSelectionLength > 0 || _textCaretIndex < _editingTextValue.Length)
                {
                    PushInlineTextUndo();
                    if (!DeleteInlineTextSelection()) _editingTextValue = _editingTextValue.Remove(_textCaretIndex, 1);
                }
                ResetCaretBlink();
                return true;
            }
            if (key == Keys.Left)
            {
                int target = !shift && InlineTextSelectionLength > 0 ? InlineTextSelectionStart : Math.Max(0, _textCaretIndex - 1);
                MoveInlineTextCaret(target, shift);
                return true;
            }
            if (key == Keys.Right)
            {
                int target = !shift && InlineTextSelectionLength > 0 ? InlineTextSelectionStart + InlineTextSelectionLength : Math.Min(_editingTextValue.Length, _textCaretIndex + 1);
                MoveInlineTextCaret(target, shift);
                return true;
            }
            if (key == Keys.Home)
            {
                MoveInlineTextCaret(GetInlineLineStart(_textCaretIndex), shift);
                return true;
            }
            if (key == Keys.End)
            {
                MoveInlineTextCaret(GetInlineLineEnd(GetInlineLineStart(_textCaretIndex)), shift);
                return true;
            }
            if (key == Keys.Up)
            {
                MoveInlineTextCaret(GetVerticalInlineCaretIndex(-1), shift);
                return true;
            }
            if (key == Keys.Down)
            {
                MoveInlineTextCaret(GetVerticalInlineCaretIndex(1), shift);
                return true;
            }
            if (key == Keys.Enter)
            {
                InsertInlineText("\n");
                return true;
            }
            if (key == Keys.Tab)
            {
                InsertInlineText("\t");
                return true;
            }
            return false;
        }

        private int InlineTextSelectionStart
        {
            get { return Math.Min(_textSelectionAnchor, _textCaretIndex); }
        }

        private int InlineTextSelectionLength
        {
            get { return Math.Abs(_textSelectionAnchor - _textCaretIndex); }
        }

        private void MoveInlineTextCaret(int index, bool extendSelection)
        {
            int next = Math.Max(0, Math.Min(_editingTextValue.Length, index));
            if (!extendSelection) _textSelectionAnchor = next;
            _textCaretIndex = next;
            ResetCaretBlink();
        }

        private void InsertInlineText(string value)
        {
            if (string.IsNullOrEmpty(value)) return;
            PushInlineTextUndo();
            DeleteInlineTextSelection();
            string normalized = value.Replace("\r\n", "\n").Replace('\r', '\n');
            _editingTextValue = _editingTextValue.Insert(_textCaretIndex, normalized);
            _textCaretIndex += normalized.Length;
            _textSelectionAnchor = _textCaretIndex;
            ResetCaretBlink();
        }

        private bool DeleteInlineTextSelection()
        {
            int length = InlineTextSelectionLength;
            if (length <= 0) return false;
            int start = InlineTextSelectionStart;
            _editingTextValue = _editingTextValue.Remove(start, length);
            _textCaretIndex = start;
            _textSelectionAnchor = start;
            ResetCaretBlink();
            return true;
        }

        private void CopyInlineTextSelection()
        {
            if (InlineTextSelectionLength <= 0) return;
            try { Clipboard.SetText(_editingTextValue.Substring(InlineTextSelectionStart, InlineTextSelectionLength)); }
            catch (ExternalException) { }
        }

        private void PasteInlineText()
        {
            try
            {
                if (Clipboard.ContainsText()) InsertInlineText(Clipboard.GetText());
            }
            catch (ExternalException) { }
        }

        private int GetInlineLineStart(int index)
        {
            int safe = Math.Max(0, Math.Min(_editingTextValue.Length, index));
            int newline = safe > 0 ? _editingTextValue.LastIndexOf('\n', safe - 1) : -1;
            return newline + 1;
        }

        private int GetInlineLineEnd(int lineStart)
        {
            int newline = _editingTextValue.IndexOf('\n', Math.Max(0, lineStart));
            return newline < 0 ? _editingTextValue.Length : newline;
        }

        private int GetVerticalInlineCaretIndex(int direction)
        {
            int currentStart = GetInlineLineStart(_textCaretIndex);
            int column = _textCaretIndex - currentStart;
            if (direction < 0)
            {
                if (currentStart == 0) return _textCaretIndex;
                int previousEnd = currentStart - 1;
                int previousStart = GetInlineLineStart(previousEnd);
                return Math.Min(previousStart + column, previousEnd);
            }
            int currentEnd = GetInlineLineEnd(currentStart);
            if (currentEnd >= _editingTextValue.Length) return _textCaretIndex;
            int nextStart = currentEnd + 1;
            return Math.Min(nextStart + column, GetInlineLineEnd(nextStart));
        }

        private void BeginInlineTextSelection(Point location, bool extendSelection)
        {
            int index = HitTestInlineTextIndex(location);
            if (!extendSelection) _textSelectionAnchor = index;
            _textCaretIndex = index;
            _selectingText = true;
            Capture = true;
            ResetCaretBlink();
        }

        private void UpdateInlineTextSelection(Point location)
        {
            _textCaretIndex = HitTestInlineTextIndex(location);
            ResetCaretBlink();
        }

        private bool HitTestInlineText(Point location)
        {
            if (!_isEditingText) return false;
            using (Graphics graphics = CreateGraphics()) using (Font font = CreateInlineTextFont()) return GetInlineTextBounds(graphics, font).Contains(location);
        }

        private int HitTestInlineTextIndex(Point location)
        {
            using (Graphics graphics = CreateGraphics())
            using (Font font = CreateInlineTextFont())
            {
                PointF origin = GetInlineTextOrigin();
                float lineHeight = GetNaturalTextLineHeight(graphics, font);
                string[] lines = _editingTextValue.Split(new[] { '\n' }, StringSplitOptions.None);
                int line = Math.Max(0, Math.Min(lines.Length - 1, (int)Math.Floor((location.Y - origin.Y) / lineHeight)));
                int lineStart = 0;
                for (int i = 0; i < line; i++) lineStart += lines[i].Length + 1;
                string lineText = lines[line];
                float relativeX = location.X - origin.X;
                if (relativeX <= 0F) return lineStart;
                float previous = 0F;
                for (int i = 0; i < lineText.Length; i++)
                {
                    float next = MeasureInlineTextWidth(graphics, font, lineText.Substring(0, i + 1));
                    if (relativeX < (previous + next) / 2F) return lineStart + i;
                    previous = next;
                }
                return lineStart + lineText.Length;
            }
        }

        private void DrawInlineTextEditor(Graphics graphics)
        {
            GraphicsState state = graphics.Save();
            try
            {
                graphics.SetClip(_imageBounds);
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                using (Font font = CreateInlineTextFont())
                {
                    PointF origin = GetInlineTextOrigin();
                    DrawInlineTextSelection(graphics, font, origin);
                    if (_editingTextValue.Length > 0) DrawNaturalTextLines(graphics, _editingTextValue, font, Point.Round(origin), PrimaryColor);
                    if (_caretVisible && ContainsFocus)
                    {
                        PointF caret = GetInlineCaretPoint(graphics, font, origin, _textCaretIndex);
                        int brightness = ((PrimaryColor.R * 299) + (PrimaryColor.G * 587) + (PrimaryColor.B * 114)) / 1000;
                        Color caretColor = brightness > 220 ? Color.Black : PrimaryColor;
                        using (Pen pen = new Pen(caretColor, 1.4F)) graphics.DrawLine(pen, caret.X, caret.Y, caret.X, caret.Y + GetNaturalTextLineHeight(graphics, font));
                    }
                }
            }
            finally { graphics.Restore(state); }
        }

        private void DrawInlineTextSelection(Graphics graphics, Font font, PointF origin)
        {
            int selectionLength = InlineTextSelectionLength;
            if (selectionLength <= 0) return;
            int selectionStart = InlineTextSelectionStart;
            int selectionEnd = selectionStart + selectionLength;
            float lineHeight = GetNaturalTextLineHeight(graphics, font);
            int lineStart = 0;
            int lineNumber = 0;
            using (Brush highlight = new SolidBrush(Color.FromArgb(120, SystemColors.Highlight)))
            {
                while (lineStart <= _editingTextValue.Length)
                {
                    int newline = _editingTextValue.IndexOf('\n', lineStart);
                    int lineEnd = newline < 0 ? _editingTextValue.Length : newline;
                    int partStart = Math.Max(selectionStart, lineStart);
                    int partEnd = Math.Min(selectionEnd, lineEnd);
                    if (partStart < partEnd)
                    {
                        string prefix = _editingTextValue.Substring(lineStart, partStart - lineStart);
                        string selected = _editingTextValue.Substring(partStart, partEnd - partStart);
                        float x = origin.X + MeasureInlineTextWidth(graphics, font, prefix);
                        float width = Math.Max(2F, _useProportionalText ? origin.X + MeasureInlineTextWidth(graphics, font, prefix + selected) - x : MeasureInlineTextWidth(graphics, font, selected));
                        graphics.FillRectangle(highlight, x, origin.Y + (lineNumber * lineHeight), width, lineHeight);
                    }
                    if (newline >= 0 && selectionStart <= newline && selectionEnd > newline)
                    {
                        string lineText = _editingTextValue.Substring(lineStart, lineEnd - lineStart);
                        float x = origin.X + MeasureInlineTextWidth(graphics, font, lineText);
                        graphics.FillRectangle(highlight, x, origin.Y + (lineNumber * lineHeight), 4F, lineHeight);
                    }
                    if (newline < 0) break;
                    lineStart = newline + 1;
                    lineNumber++;
                }
            }
        }

        private Font CreateInlineTextFont()
        {
            return CreateNaturalTextFont(Math.Max(_useProportionalText ? 4 : 8, TextSize * _zoom));
        }

        private PointF GetInlineTextOrigin()
        {
            return new PointF(_imageBounds.Left + (_textOrigin.X * _zoom), _imageBounds.Top + (_textOrigin.Y * _zoom));
        }

        private RectangleF GetInlineTextBounds(Graphics graphics, Font font)
        {
            string[] lines = _editingTextValue.Split(new[] { '\n' }, StringSplitOptions.None);
            float width = 0F;
            foreach (string line in lines) width = Math.Max(width, MeasureInlineTextWidth(graphics, font, line));
            PointF origin = GetInlineTextOrigin();
            float height = Math.Max(1F, lines.Length * GetNaturalTextLineHeight(graphics, font));
            return new RectangleF(origin.X - 4F, origin.Y - 3F, Math.Max(12F, width + 8F), height + 6F);
        }

        private PointF GetInlineCaretPoint(Graphics graphics, Font font, PointF origin, int index)
        {
            int safe = Math.Max(0, Math.Min(_editingTextValue.Length, index));
            int lineStart = GetInlineLineStart(safe);
            int lineNumber = 0;
            for (int i = 0; i < lineStart; i++) if (_editingTextValue[i] == '\n') lineNumber++;
            string prefix = _editingTextValue.Substring(lineStart, safe - lineStart);
            return new PointF(origin.X + MeasureInlineTextWidth(graphics, font, prefix), origin.Y + (lineNumber * GetNaturalTextLineHeight(graphics, font)));
        }

        private float MeasureInlineTextWidth(Graphics graphics, Font font, string text)
        {
            if (string.IsNullOrEmpty(text)) return 0F;
            return MeasureNaturalTextWidth(graphics, font, text);
        }

        private void BeginSelection(Point point, SelectionHandle handle)
        {
            CommitTextEditor();
            CommitFloatingSelection();
            _startPoint = point;
            _currentPoint = point;
            _lastPoint = point;
            _drawing = true;
            Capture = true;
            if (!_selection.IsEmpty && handle != SelectionHandle.None)
            {
                PushUndo();
                _floatingSelection = ExtractBitmap(_selection);
                _floatingSourceSelection = _selection;
                _resizeStartSelection = _selection;
                _activeSelectionHandle = handle;
                _resizingSelection = true;
                return;
            }
            if (!_selection.IsEmpty && _selection.Contains(point))
            {
                PushUndo();
                _floatingSelection = ExtractBitmap(_selection);
                _floatingSourceSelection = _selection;
                _selectionOffset = new Point(point.X - _selection.Left, point.Y - _selection.Top);
                _movingSelection = true;
                return;
            }
            _selection = new Rectangle(point.X, point.Y, 1, 1);
            _selectionIsText = false;
            _floatingSourceSelection = Rectangle.Empty;
            _selecting = true;
            Invalidate();
        }

        private void UpdateSelection(Point point)
        {
            _currentPoint = point;
            if (_selecting) _selection = NormalizeSelectionRectangle(_startPoint, point);
            else if (_movingSelection)
            {
                int left = Math.Max(0, Math.Min(_image.Width - _selection.Width, point.X - _selectionOffset.X));
                int top = Math.Max(0, Math.Min(_image.Height - _selection.Height, point.Y - _selectionOffset.Y));
                _selection = new Rectangle(left, top, _selection.Width, _selection.Height);
            }
            else if (_resizingSelection)
            {
                _selection = ResizeSelection(point);
            }
            Invalidate();
        }

        private void FinishSelectionInteraction()
        {
            if (!_drawing) return;
            if (_movingSelection || _resizingSelection) CommitFloatingSelection();
            _drawing = false;
            _selecting = false;
            _movingSelection = false;
            _resizingSelection = false;
            _activeSelectionHandle = SelectionHandle.None;
            Capture = false;
            Invalidate();
        }

        private void CommitFloatingSelection()
        {
            if (_floatingSelection == null) return;
            if (!_floatingSourceSelection.IsEmpty) ClearImageRectangle(_floatingSourceSelection);
            DrawBitmap(_floatingSelection, _selection);
            _floatingSelection.Dispose();
            _floatingSelection = null;
            _floatingSourceSelection = Rectangle.Empty;
            _movingSelection = false;
            _resizingSelection = false;
            _activeSelectionHandle = SelectionHandle.None;
            Invalidate();
        }

        private void DrawFloatingSelection(Graphics graphics)
        {
            Rectangle display = SelectionToDisplay(_selection);
            if (!_floatingSourceSelection.IsEmpty)
            {
                Rectangle sourceDisplay = SelectionToDisplay(_floatingSourceSelection);
                using (Brush background = new SolidBrush(Color.White)) graphics.FillRectangle(background, sourceDisplay);
            }
            InterpolationMode previous = graphics.InterpolationMode;
            PixelOffsetMode previousOffset = graphics.PixelOffsetMode;
            graphics.InterpolationMode = InterpolationMode.NearestNeighbor;
            graphics.PixelOffsetMode = PixelOffsetMode.Half;
            graphics.DrawImage(_floatingSelection, display);
            graphics.InterpolationMode = previous;
            graphics.PixelOffsetMode = previousOffset;
        }

        private void DrawSelectionFrame(Graphics graphics)
        {
            Rectangle display = SelectionToDisplay(_selection);
            using (Pen pen = new Pen(Color.FromArgb(37, 99, 235), 1F))
            {
                pen.DashStyle = DashStyle.Dash;
                graphics.DrawRectangle(pen, display);
            }
            int handle = 7;
            Point[] grips = GetSelectionHandlePoints(display);
            using (Brush white = new SolidBrush(Color.White))
            using (Pen blue = new Pen(Ui.Accent))
            {
                foreach (Point point in grips)
                {
                    Rectangle grip = new Rectangle(point.X - (handle / 2), point.Y - (handle / 2), handle, handle);
                    graphics.FillRectangle(white, grip);
                    graphics.DrawRectangle(blue, grip);
                }
            }
        }

        private static Point[] GetSelectionHandlePoints(Rectangle display)
        {
            int middleX = display.Left + (display.Width / 2);
            int middleY = display.Top + (display.Height / 2);
            return new[]
            {
                new Point(display.Left, display.Top),
                new Point(middleX, display.Top),
                new Point(display.Right, display.Top),
                new Point(display.Right, middleY),
                new Point(display.Right, display.Bottom),
                new Point(middleX, display.Bottom),
                new Point(display.Left, display.Bottom),
                new Point(display.Left, middleY)
            };
        }

        private SelectionHandle HitTestSelectionHandle(Point location)
        {
            if (_selection.IsEmpty) return SelectionHandle.None;
            Rectangle display = SelectionToDisplay(_selection);
            int tolerance = 5;
            bool nearLeft = Math.Abs(location.X - display.Left) <= tolerance;
            bool nearRight = Math.Abs(location.X - display.Right) <= tolerance;
            bool nearTop = Math.Abs(location.Y - display.Top) <= tolerance;
            bool nearBottom = Math.Abs(location.Y - display.Bottom) <= tolerance;
            bool insideX = location.X >= display.Left - tolerance && location.X <= display.Right + tolerance;
            bool insideY = location.Y >= display.Top - tolerance && location.Y <= display.Bottom + tolerance;
            if (nearLeft && nearTop) return SelectionHandle.TopLeft;
            if (nearRight && nearTop) return SelectionHandle.TopRight;
            if (nearRight && nearBottom) return SelectionHandle.BottomRight;
            if (nearLeft && nearBottom) return SelectionHandle.BottomLeft;
            if (nearTop && insideX) return SelectionHandle.Top;
            if (nearRight && insideY) return SelectionHandle.Right;
            if (nearBottom && insideX) return SelectionHandle.Bottom;
            if (nearLeft && insideY) return SelectionHandle.Left;
            return SelectionHandle.None;
        }

        private void UpdatePointerCursor(Point location)
        {
            if (Tool == QrPaintTool.Text)
            {
                Cursor = Cursors.IBeam;
                return;
            }
            if (Tool != QrPaintTool.Select)
            {
                Cursor = Cursors.Cross;
                return;
            }
            SelectionHandle handle = HitTestSelectionHandle(location);
            switch (handle)
            {
                case SelectionHandle.TopLeft:
                case SelectionHandle.BottomRight:
                    Cursor = Cursors.SizeNWSE;
                    return;
                case SelectionHandle.TopRight:
                case SelectionHandle.BottomLeft:
                    Cursor = Cursors.SizeNESW;
                    return;
                case SelectionHandle.Top:
                case SelectionHandle.Bottom:
                    Cursor = Cursors.SizeNS;
                    return;
                case SelectionHandle.Left:
                case SelectionHandle.Right:
                    Cursor = Cursors.SizeWE;
                    return;
            }
            Cursor = !_selection.IsEmpty && SelectionToDisplay(_selection).Contains(location) ? Cursors.SizeAll : Cursors.Cross;
        }

        private Point MapPointClamped(Point location)
        {
            int x = (location.X - _imageBounds.Left) / Math.Max(1, _zoom);
            int y = (location.Y - _imageBounds.Top) / Math.Max(1, _zoom);
            return new Point(Math.Max(0, Math.Min(_image.Width - 1, x)), Math.Max(0, Math.Min(_image.Height - 1, y)));
        }

        private Rectangle ResizeSelection(Point point)
        {
            int left = _resizeStartSelection.Left;
            int top = _resizeStartSelection.Top;
            int right = _resizeStartSelection.Right;
            int bottom = _resizeStartSelection.Bottom;
            if (_activeSelectionHandle == SelectionHandle.TopLeft || _activeSelectionHandle == SelectionHandle.Left || _activeSelectionHandle == SelectionHandle.BottomLeft) left = Math.Max(0, Math.Min(right - 1, point.X));
            if (_activeSelectionHandle == SelectionHandle.TopRight || _activeSelectionHandle == SelectionHandle.Right || _activeSelectionHandle == SelectionHandle.BottomRight) right = Math.Min(_image.Width, Math.Max(left + 1, point.X + 1));
            if (_activeSelectionHandle == SelectionHandle.TopLeft || _activeSelectionHandle == SelectionHandle.Top || _activeSelectionHandle == SelectionHandle.TopRight) top = Math.Max(0, Math.Min(bottom - 1, point.Y));
            if (_activeSelectionHandle == SelectionHandle.BottomLeft || _activeSelectionHandle == SelectionHandle.Bottom || _activeSelectionHandle == SelectionHandle.BottomRight) bottom = Math.Min(_image.Height, Math.Max(top + 1, point.Y + 1));
            return Rectangle.FromLTRB(left, top, right, bottom);
        }

        private Rectangle SelectionToDisplay(Rectangle selection)
        {
            return new Rectangle(_imageBounds.Left + (selection.Left * _zoom), _imageBounds.Top + (selection.Top * _zoom), Math.Max(1, selection.Width * _zoom), Math.Max(1, selection.Height * _zoom));
        }

        private static Rectangle NormalizeSelectionRectangle(Point start, Point end)
        {
            return new Rectangle(Math.Min(start.X, end.X), Math.Min(start.Y, end.Y), Math.Abs(end.X - start.X) + 1, Math.Abs(end.Y - start.Y) + 1);
        }

        private Bitmap ExtractBitmap(Rectangle source)
        {
            Rectangle safe = Rectangle.Intersect(new Rectangle(0, 0, _image.Width, _image.Height), source);
            Bitmap result = new Bitmap(Math.Max(1, safe.Width), Math.Max(1, safe.Height));
            using (Graphics graphics = Graphics.FromImage(result)) graphics.DrawImage(_image, new Rectangle(0, 0, result.Width, result.Height), safe, GraphicsUnit.Pixel);
            return result;
        }

        private void ClearImageRectangle(Rectangle rectangle)
        {
            using (Graphics graphics = Graphics.FromImage(_image)) using (Brush white = new SolidBrush(Color.White)) graphics.FillRectangle(white, rectangle);
        }

        private void DrawBitmap(Image source, Rectangle target)
        {
            using (Graphics graphics = Graphics.FromImage(_image))
            {
                graphics.InterpolationMode = InterpolationMode.NearestNeighbor;
                graphics.PixelOffsetMode = PixelOffsetMode.Half;
                graphics.DrawImage(source, target);
            }
        }

        private void RecolorSelection(Color color)
        {
            if (_selection.IsEmpty) return;
            PushUndo();
            Rectangle safe = Rectangle.Intersect(new Rectangle(0, 0, _image.Width, _image.Height), _selection);
            for (int y = safe.Top; y < safe.Bottom; y++)
            {
                for (int x = safe.Left; x < safe.Right; x++)
                {
                    Color pixel = _image.GetPixel(x, y);
                    int coverage = Math.Max(255 - pixel.R, Math.Max(255 - pixel.G, 255 - pixel.B));
                    if (coverage <= 0) continue;
                    int red = 255 - (((255 - color.R) * coverage) / 255);
                    int green = 255 - (((255 - color.G) * coverage) / 255);
                    int blue = 255 - (((255 - color.B) * coverage) / 255);
                    _image.SetPixel(x, y, Color.FromArgb(pixel.A, red, green, blue));
                }
            }
            Invalidate();
        }

        private void FloodFill(Point start, Color replacement)
        {
            Color target = _image.GetPixel(start.X, start.Y);
            if (target.ToArgb() == replacement.ToArgb()) return;
            bool[] visited = new bool[_image.Width * _image.Height];
            Stack<Point> pending = new Stack<Point>();
            pending.Push(start);
            while (pending.Count > 0)
            {
                Point point = pending.Pop();
                if (point.X < 0 || point.Y < 0 || point.X >= _image.Width || point.Y >= _image.Height) continue;
                int index = (point.Y * _image.Width) + point.X;
                if (visited[index]) continue;
                visited[index] = true;
                if (_image.GetPixel(point.X, point.Y).ToArgb() != target.ToArgb()) continue;
                _image.SetPixel(point.X, point.Y, replacement);
                pending.Push(new Point(point.X - 1, point.Y));
                pending.Push(new Point(point.X + 1, point.Y));
                pending.Push(new Point(point.X, point.Y - 1));
                pending.Push(new Point(point.X, point.Y + 1));
            }
        }

        private bool TryMapPoint(Point location, out Point point)
        {
            point = Point.Empty;
            if (_imageBounds.Width <= 0 || _imageBounds.Height <= 0 || !_imageBounds.Contains(location)) return false;
            int x = (location.X - _imageBounds.Left) / _zoom;
            int y = (location.Y - _imageBounds.Top) / _zoom;
            point = new Point(Math.Max(0, Math.Min(_image.Width - 1, x)), Math.Max(0, Math.Min(_image.Height - 1, y)));
            return true;
        }

        private static bool IsPreviewTool(QrPaintTool tool)
        {
            return tool == QrPaintTool.Line || tool == QrPaintTool.Rectangle || tool == QrPaintTool.Ellipse;
        }

        private Point ApplyShiftConstraint(Point start, Point current, QrPaintTool tool)
        {
            if ((ModifierKeys & Keys.Shift) != Keys.Shift || !IsPreviewTool(tool)) return current;
            int dx = current.X - start.X;
            int dy = current.Y - start.Y;
            int sx = dx < 0 ? -1 : 1;
            int sy = dy < 0 ? -1 : 1;
            int ax = Math.Abs(dx);
            int ay = Math.Abs(dy);
            if (tool == QrPaintTool.Line)
            {
                if (ax > ay * 2) return new Point(current.X, start.Y);
                if (ay > ax * 2) return new Point(start.X, current.Y);
            }
            int size = Math.Max(ax, ay);
            int availableX = sx < 0 ? start.X : (_image.Width - 1 - start.X);
            int availableY = sy < 0 ? start.Y : (_image.Height - 1 - start.Y);
            size = Math.Min(size, Math.Min(availableX, availableY));
            return new Point(start.X + (sx * size), start.Y + (sy * size));
        }

        private void DrawPreview(Graphics graphics, Point end)
        {
            graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using (Pen pen = new Pen(PrimaryColor, Math.Max(1, BrushSize * _zoom)))
            {
                pen.DashStyle = DashStyle.Dash;
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                if (Tool == QrPaintTool.Line)
                {
                    graphics.DrawLine(pen, ToDisplayPoint(_startPoint), ToDisplayPoint(end));
                    return;
                }
                Rectangle pixels = NormalizeRectangle(_startPoint, end);
                Rectangle display = new Rectangle(_imageBounds.Left + (pixels.Left * _zoom), _imageBounds.Top + (pixels.Top * _zoom), Math.Max(_zoom, pixels.Width * _zoom), Math.Max(_zoom, pixels.Height * _zoom));
                if (Tool == QrPaintTool.Ellipse) graphics.DrawEllipse(pen, display);
                else graphics.DrawRectangle(pen, display);
            }
        }

        private Point ToDisplayPoint(Point point)
        {
            return new Point(_imageBounds.Left + (point.X * _zoom) + (_zoom / 2), _imageBounds.Top + (point.Y * _zoom) + (_zoom / 2));
        }

        private static Rectangle NormalizeRectangle(Point start, Point end)
        {
            return new Rectangle(Math.Min(start.X, end.X), Math.Min(start.Y, end.Y), Math.Max(1, Math.Abs(end.X - start.X)), Math.Max(1, Math.Abs(end.Y - start.Y)));
        }

        private void DrawPixelGrid(Graphics graphics)
        {
            using (Pen grid = new Pen(Color.FromArgb(48, 70, 82, 98)))
            {
                for (int x = 1; x < _image.Width; x++)
                {
                    int displayX = _imageBounds.Left + (x * _zoom);
                    graphics.DrawLine(grid, displayX, _imageBounds.Top, displayX, _imageBounds.Bottom);
                }
                for (int y = 1; y < _image.Height; y++)
                {
                    int displayY = _imageBounds.Top + (y * _zoom);
                    graphics.DrawLine(grid, _imageBounds.Left, displayY, _imageBounds.Right, displayY);
                }
            }
        }

        private void UpdateCanvasSize()
        {
            int largest = Math.Max(_image.Width, _image.Height);
            while (_zoom > 1 && ((long)largest * _zoom) > 30000L) _zoom--;
            _imageBounds = new Rectangle(CanvasMargin, CanvasMargin, _image.Width * _zoom, _image.Height * _zoom);
            Size = new Size((_image.Width * _zoom) + (CanvasMargin * 2) + 1, (_image.Height * _zoom) + (CanvasMargin * 2) + 1);
        }

        private void PushUndo()
        {
            _undo.Add(CloneBitmap(_image));
            DisposeBitmaps(_redo);
            _redo.Clear();
        }

        private void ClearHistory()
        {
            DisposeBitmaps(_undo);
            DisposeBitmaps(_redo);
            _undo.Clear();
            _redo.Clear();
        }

        private static Bitmap CreateBlankBitmap(int width, int height, Color color)
        {
            Bitmap bitmap = new Bitmap(width, height);
            using (Graphics graphics = Graphics.FromImage(bitmap)) graphics.Clear(color);
            return bitmap;
        }

        private static Bitmap CloneBitmap(Bitmap source)
        {
            return new Bitmap(source);
        }

        private static void DisposeBitmaps(List<Bitmap> bitmaps)
        {
            foreach (Bitmap bitmap in bitmaps) bitmap.Dispose();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_caretTimer != null) _caretTimer.Dispose();
                if (_floatingSelection != null) _floatingSelection.Dispose();
                if (_image != null) _image.Dispose();
                DisposeBitmaps(_undo);
                DisposeBitmaps(_redo);
            }
            base.Dispose(disposing);
        }
    }

    internal sealed class Windows7DisplayStringRow : UserControl
    {
        private readonly TextBox _text;
        private readonly Panel _options;
        private readonly Win7VgaColorBox _background;
        private readonly Win7VgaColorBox _foreground;
        private readonly CheckBox _blink;
        private readonly ComboBox _mode;
        private readonly CheckBox _color;
        private readonly Label _compatibility;

        public Windows7DisplayStringRow()
        {
            Height = 188;
            BackColor = Ui.CardAlt;
            Margin = new Padding(0, 0, 0, 10);
            Label index = Ui.Label("01", 10F, FontStyle.Bold, Ui.Accent);
            index.Location = new Point(15, 15);
            Controls.Add(index);
            Label textLabel = Ui.Label("文本", 8.5F, FontStyle.Regular, Ui.Muted);
            textLabel.Location = new Point(55, 2);
            Controls.Add(textLabel);
            _text = Ui.TextBox("TEST", true);
            _text.AcceptsReturn = false;
            _text.Location = new Point(55, 36);
            Controls.Add(_text);
            _options = new Panel { Height = 110, BackColor = Color.Transparent };
            Controls.Add(_options);
            _background = new Win7VgaColorBox("背景色（0–F）", 0xF) { Location = new Point(55, 0) };
            _background.IndexChanged += delegate { UpdateCompatibility(); };
            _options.Controls.Add(_background);
            _foreground = new Win7VgaColorBox("前景色（0–F）", 0x0) { Location = new Point(205, 0) };
            _options.Controls.Add(_foreground);
            Label modeLabel = Ui.Label("屏幕模式", 8.5F, FontStyle.Regular, Ui.Muted);
            modeLabel.Location = new Point(355, 0);
            _options.Controls.Add(modeLabel);
            _mode = new NoWheelComboBox
            {
                Location = new Point(355, 27),
                Size = new Size(130, 30),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                Font = new Font("Segoe UI", 9.5F)
            };
            _mode.Items.Add("80 × 25");
            _mode.Items.Add("80 × 50");
            _mode.SelectedIndex = 0;
            _options.Controls.Add(_mode);
            _blink = Ui.CheckBox("启用闪烁", false);
            _blink.Location = new Point(515, 30);
            _blink.CheckedChanged += delegate { UpdateCompatibility(); };
            _options.Controls.Add(_blink);
            _color = Ui.CheckBox("彩色", false);
            _color.Location = new Point(635, 30);
            _options.Controls.Add(_color);
            _compatibility = Ui.Label(string.Empty, 8.5F, FontStyle.Bold, Ui.Amber);
            _compatibility.Location = new Point(55, 73);
            _options.Controls.Add(_compatibility);
            UpdateCompatibility();
            Resize += delegate { Ui.RoundRegion(this, 9); LayoutRow(); };
            LayoutRow();
        }

        public bool HasBlinkBrightBackgroundConflict
        {
            get { return _blink.Checked && _background.Index >= 8; }
        }

        public string BuildProtocolCommand()
        {
            string text = MainForm.ValidateProtocolText(_text.Text, false).Replace("\\", "\\\\").Replace("\"", "\\\"");
            return "V7 { \"" + text + "\" " + _background.Index.ToString("X", CultureInfo.InvariantCulture) + " " + _foreground.Index.ToString("X", CultureInfo.InvariantCulture) + " " + (_blink.Checked ? "1" : "0") + " " + (_mode.Text.Contains("25") ? "1" : "0") + " " + (_color.Checked ? "1" : "0") + " }";
        }

        public PreviewTextItem BuildPreviewItem()
        {
            return new PreviewTextItem
            {
                Text = MainForm.ValidateProtocolText(_text.Text, false),
                TextSize = 16,
                TextBackground = VgaColor((uint)_background.Index),
                TextForeground = VgaColor((uint)_foreground.Index),
                ScreenBackground = VgaColor((uint)_background.Index),
                ClearScreen = false,
                VgaText = true,
                Vga80x25 = _mode.Text.Contains("25"),
                VgaBackground = _background.Index,
                VgaForeground = _foreground.Index,
                Blink = _blink.Checked,
                Rainbow = _color.Checked
            };
        }

        internal static Color VgaColor(uint value)
        {
            return Win7Palette.VgaColors[(int)(value & 0x0F)];
        }

        private void UpdateCompatibility()
        {
            if (HasBlinkBrightBackgroundConflict)
            {
                _compatibility.Text = "警告: 闪烁和 8–F 的 16 色亮背景互不兼容!";
                _compatibility.ForeColor = Ui.Red;
            }
            else
            {
                _compatibility.Text = "";
                _compatibility.ForeColor = Ui.Amber;
            }
        }

        private void LayoutRow()
        {
            _options.Top = Height - _options.Height;
            _options.Width = Width;
            _text.Size = new Size(Math.Max(250, Width - 75), Math.Max(29, _options.Top - _text.Top - 16));
        }
    }

    internal static class Win7Palette
    {
        public static readonly Color[] DisplayColors =
        {
            Color.FromArgb(0, 0, 0), Color.FromArgb(128, 0, 0), Color.FromArgb(0, 128, 0), Color.FromArgb(128, 128, 0),
            Color.FromArgb(0, 0, 128), Color.FromArgb(128, 0, 128), Color.FromArgb(0, 128, 128), Color.FromArgb(128, 128, 128),
            Color.FromArgb(192, 192, 192), Color.FromArgb(255, 0, 0), Color.FromArgb(0, 255, 0), Color.FromArgb(255, 255, 0),
            Color.FromArgb(0, 0, 255), Color.FromArgb(255, 0, 255), Color.FromArgb(0, 255, 255), Color.FromArgb(255, 255, 255)
        };

        public static readonly string[] DisplayNames = { "黑色", "深红色", "深绿色", "棕色", "深蓝色", "深紫色", "深青色", "深灰色", "浅灰色", "红色", "绿色", "黄色", "蓝色", "品红色", "青色", "白色" };

        public static readonly Color[] VgaColors =
        {
            Color.FromArgb(0, 0, 0), Color.FromArgb(0, 0, 170), Color.FromArgb(0, 170, 0), Color.FromArgb(0, 170, 170),
            Color.FromArgb(170, 0, 0), Color.FromArgb(170, 0, 170), Color.FromArgb(170, 85, 0), Color.FromArgb(170, 170, 170),
            Color.FromArgb(85, 85, 85), Color.FromArgb(85, 85, 255), Color.FromArgb(85, 255, 85), Color.FromArgb(85, 255, 255),
            Color.FromArgb(255, 85, 85), Color.FromArgb(255, 85, 255), Color.FromArgb(255, 255, 85), Color.FromArgb(255, 255, 255)
        };

        public static readonly string[] VgaNames = { "黑色", "蓝色", "绿色", "青色", "红色", "品红色", "棕色", "浅灰色", "深灰色", "浅蓝色", "浅绿色", "浅青色", "浅红色", "浅品红色", "黄色", "白色" };

        public static Color DisplayColor(int index) { return DisplayColors[index & 0xF]; }

        public static bool UseDarkText(Color color) { return color.R * 0.299 + color.G * 0.587 + color.B * 0.114 >= 140; }
    }

    internal sealed class Win7ColorSelector : UserControl
    {
        private readonly ComboBox _mode;
        private readonly Panel _swatch;
        private int _index16;
        private bool _syncing;

        public Win7ColorSelector(string label, int defaultIndex16)
        {
            Width = 250;
            Height = 62;
            BackColor = Color.Transparent;
            Label caption = Ui.Label(label, 8.5F, FontStyle.Regular, Ui.Muted);
            caption.Location = new Point(0, 0);
            Controls.Add(caption);
            _mode = new NoWheelComboBox
            {
                Location = new Point(0, 27),
                Size = new Size(110, 30),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                Font = new Font("Segoe UI", 9.5F)
            };
            _mode.Items.Add("任意 RGB");
            _mode.Items.Add("16 色");
            _mode.SelectedIndex = 1;
            _mode.SelectedIndexChanged += delegate { UpdateMode(); };
            Controls.Add(_mode);
            _swatch = new Panel { Location = new Point(118, 28), Size = new Size(72, 28), Cursor = Cursors.Hand, Visible = false };
            _swatch.Paint += PaintSwatch;
            _swatch.Click += delegate { PickPalette(); };
            Controls.Add(_swatch);
            Index16 = defaultIndex16 & 0xF;
            UpdateMode();
        }

        public bool IsRgb { get { return _mode.SelectedIndex == 0; } }
        public bool IsVga { get { return !IsRgb; } }
        public bool RgbAvailable { get; private set; }
        public event EventHandler ModeChanged;
        public int Index16 { get { return _index16; } set { _index16 = value & 0xF; _swatch.Invalidate(); } }
        public string VgaText { get { return Index16.ToString("X", CultureInfo.InvariantCulture); } }
        public Color DisplayColor { get { return Win7Palette.DisplayColor(Index16); } }

        public void SetMode(bool vga)
        {
            int target = vga ? 1 : 0;
            if (_mode.SelectedIndex == target) return;
            _syncing = true;
            _mode.SelectedIndex = target;
            _syncing = false;
            UpdateMode();
        }

        public void SetRgbLocked(bool locked)
        {
            RgbAvailable = !locked;
            if (locked) SetMode(false);
            _mode.Enabled = !locked;
        }

        private void UpdateMode()
        {
            _swatch.Visible = IsVga;
            _swatch.Invalidate();
            if (!_syncing && ModeChanged != null) ModeChanged(this, EventArgs.Empty);
        }

        private void PickPalette()
        {
            using (Win7PaletteDialog dialog = new Win7PaletteDialog(Win7Palette.DisplayColors, Win7Palette.DisplayNames, "Win7 16 色调色板", _index16))
            {
                if (dialog.ShowDialog(FindForm()) == DialogResult.OK) Index16 = dialog.SelectedIndex;
            }
        }

        private void PaintSwatch(object sender, PaintEventArgs e)
        {
            Color color = Win7Palette.DisplayColor(_index16);
            using (Brush brush = new SolidBrush(color)) e.Graphics.FillRectangle(brush, 0, 0, _swatch.Width - 1, _swatch.Height - 1);
            using (Font font = new Font("Segoe UI", 9F, FontStyle.Bold))
            using (Brush textBrush = new SolidBrush(Win7Palette.UseDarkText(color) ? Color.FromArgb(30, 30, 30) : Color.White))
            {
                string hex = _index16.ToString("X", CultureInfo.InvariantCulture);
                SizeF size = e.Graphics.MeasureString(hex, font);
                e.Graphics.DrawString(hex, font, textBrush, (_swatch.Width - size.Width) / 2F, (_swatch.Height - size.Height) / 2F);
            }
            using (Pen pen = new Pen(Ui.Border)) e.Graphics.DrawRectangle(pen, 0, 0, _swatch.Width - 1, _swatch.Height - 1);
        }
    }

    internal sealed class Win7PaletteDialog : Form
    {
        public int SelectedIndex { get; private set; }

        public Win7PaletteDialog(Color[] colors, string[] names, string title, int selected)
        {
            SelectedIndex = selected;
            Text = LanguageManager.T(title);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            BackColor = Ui.Card;
            Font = new Font("Segoe UI", 9F);
            ClientSize = new Size(520, 46 + colors.Length * 28 + 52);
            Label indexHeader = Ui.Label("索引", 8.5F, FontStyle.Regular, Ui.Muted);
            indexHeader.Location = new Point(36, 12);
            Controls.Add(indexHeader);
            Label nameHeader = Ui.Label("颜色", 8.5F, FontStyle.Regular, Ui.Muted);
            nameHeader.Location = new Point(86, 12);
            Controls.Add(nameHeader);
            Label argbHeader = Ui.Label("ARGB", 8.5F, FontStyle.Regular, Ui.Muted);
            argbHeader.Location = new Point(200, 12);
            Controls.Add(argbHeader);
            Label rgbHeader = Ui.Label("RGB", 8.5F, FontStyle.Regular, Ui.Muted);
            rgbHeader.Location = new Point(340, 12);
            Controls.Add(rgbHeader);
            for (int i = 0; i < colors.Length; i++)
            {
                int index = i;
                int y = 30 + i * 28;
                Panel row = new Panel { Location = new Point(8, y), Size = new Size(504, 27), BackColor = index == selected ? Ui.CardAlt : Ui.Card, Cursor = Cursors.Hand };
                Panel block = new Panel { Location = new Point(0, 3), Size = new Size(22, 22), BackColor = colors[i], Cursor = Cursors.Hand };
                block.Paint += delegate (object sender, PaintEventArgs e)
                {
                    using (Pen pen = new Pen(Ui.Border)) e.Graphics.DrawRectangle(pen, 0, 0, block.Width - 1, block.Height - 1);
                };
                block.Click += delegate { Choose(index); };
                row.Controls.Add(block);
                Label indexLabel = Ui.Label("0x" + index.ToString("X", CultureInfo.InvariantCulture), 9F, FontStyle.Regular, Ui.Text);
                indexLabel.Location = new Point(28, 5);
                indexLabel.Cursor = Cursors.Hand;
                indexLabel.Click += delegate { Choose(index); };
                row.Controls.Add(indexLabel);
                Label nameLabel = Ui.Label(names[index], 9F, FontStyle.Regular, Ui.Text);
                nameLabel.Location = new Point(78, 5);
                nameLabel.Cursor = Cursors.Hand;
                nameLabel.Click += delegate { Choose(index); };
                row.Controls.Add(nameLabel);
                uint argb = 0xFF000000u | ((uint)colors[index].R << 16) | ((uint)colors[index].G << 8) | colors[index].B;
                Label argbLabel = Ui.Label("0x" + argb.ToString("X8", CultureInfo.InvariantCulture), 9F, FontStyle.Regular, Ui.Muted);
                argbLabel.Location = new Point(192, 5);
                argbLabel.Cursor = Cursors.Hand;
                argbLabel.Click += delegate { Choose(index); };
                row.Controls.Add(argbLabel);
                Label rgbLabel = Ui.Label(colors[index].R + ", " + colors[index].G + ", " + colors[index].B, 9F, FontStyle.Regular, Ui.Muted);
                rgbLabel.Location = new Point(332, 5);
                rgbLabel.Cursor = Cursors.Hand;
                rgbLabel.Click += delegate { Choose(index); };
                row.Controls.Add(rgbLabel);
                row.Click += delegate { Choose(index); };
                Controls.Add(row);
            }
            ModernButton cancel = new ModernButton { Text = "取消", Size = new Size(96, 36), BaseColor = Ui.CardAlt };
            cancel.Location = new Point(ClientSize.Width - cancel.Width - 16, ClientSize.Height - 46);
            cancel.Click += delegate { DialogResult = DialogResult.Cancel; Close(); };
            Controls.Add(cancel);
        }

        private void Choose(int index)
        {
            SelectedIndex = index;
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    internal sealed class Win7VgaColorBox : UserControl
    {
        private readonly Panel _swatch;
        private int _index;

        public Win7VgaColorBox(string label, int defaultIndex)
        {
            Width = 128;
            Height = 62;
            BackColor = Color.Transparent;
            Label caption = Ui.Label(label, 8.5F, FontStyle.Regular, Ui.Muted);
            caption.Location = new Point(0, 0);
            Controls.Add(caption);
            _swatch = new Panel { Location = new Point(0, 27), Size = new Size(128, 30), Cursor = Cursors.Hand };
            _swatch.Paint += PaintSwatch;
            _swatch.Click += delegate { PickPalette(); };
            Controls.Add(_swatch);
            Index = defaultIndex;
        }

        public int Index { get { return _index; } set { _index = value & 0xF; _swatch.Invalidate(); if (IndexChanged != null) IndexChanged(this, EventArgs.Empty); } }
        public event EventHandler IndexChanged;

        private void PickPalette()
        {
            using (Win7PaletteDialog dialog = new Win7PaletteDialog(Win7Palette.VgaColors, Win7Palette.VgaNames, "VGA 调色板", _index))
            {
                if (dialog.ShowDialog(FindForm()) == DialogResult.OK) Index = dialog.SelectedIndex;
            }
        }

        private void PaintSwatch(object sender, PaintEventArgs e)
        {
            Color color = Win7Palette.VgaColors[_index];
            using (Brush brush = new SolidBrush(color)) e.Graphics.FillRectangle(brush, 0, 0, _swatch.Width - 1, _swatch.Height - 1);
            using (Font font = new Font("Segoe UI", 9.5F, FontStyle.Bold))
            using (Brush textBrush = new SolidBrush(Win7Palette.UseDarkText(color) ? Color.FromArgb(30, 30, 30) : Color.White))
            {
                string text = _index.ToString("X", CultureInfo.InvariantCulture) + "  " + Win7Palette.VgaNames[_index];
                SizeF size = e.Graphics.MeasureString(text, font);
                e.Graphics.DrawString(text, font, textBrush, (_swatch.Width - size.Width) / 2F, (_swatch.Height - size.Height) / 2F);
            }
            using (Pen pen = new Pen(Ui.Border)) e.Graphics.DrawRectangle(pen, 0, 0, _swatch.Width - 1, _swatch.Height - 1);
        }
    }

    internal sealed class Win7DisplayRow : UserControl
    {
        private readonly Label _index;
        private readonly ComboBox _kind;
        private readonly Label _textLabel;
        private readonly TextBox _text;
        private readonly NumericField _x;
        private readonly NumericField _y;
        private readonly NumericField _sr1;
        private readonly NumericField _sr2;
        private readonly NumericField _sr3;
        private readonly NumericField _sr4;
        private readonly Win7ColorSelector _color;
        private readonly Win7ColorSelector _bgColor;
        private readonly NumericField _bg1;
        private readonly NumericField _bg2;
        private readonly NumericField _bg3;
        private readonly NumericField _bg4;
        private readonly Label _delayHint;
        private readonly TextBox _delayText;
        private readonly ModernButton _remove;
        private readonly CheckBox _clear;
        private bool _lockedWasRgb;
        public event EventHandler RemoveRequested;

        public Win7DisplayRow()
        {
            Height = 348;
            BackColor = Ui.CardAlt;
            Margin = new Padding(0, 0, 0, 10);
            Resize += delegate { Ui.RoundRegion(this, 9); LayoutRow(); };
            _index = Ui.Label("01", 10F, FontStyle.Bold, Ui.Accent);
            _index.Location = new Point(15, 28);
            Controls.Add(_index);
            _kind = new NoWheelComboBox
            {
                Location = new Point(55, 26),
                Size = new Size(110, 30),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                Font = new Font("Segoe UI", 9.5F)
            };
            _kind.Items.Add("文字");
            _kind.Items.Add("延迟");
            _kind.SelectedIndex = 0;
            _kind.SelectedIndexChanged += delegate { UpdateMode(); };
            Controls.Add(_kind);
            _remove = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "×", Size = new Size(38, 32), BaseColor = Ui.SoftRed };
            _remove.Click += delegate { if (RemoveRequested != null) RemoveRequested(this, EventArgs.Empty); };
            Controls.Add(_remove);
            _textLabel = Ui.Label("文本", 8.5F, FontStyle.Regular, Ui.Muted);
            _textLabel.Location = new Point(185, 0);
            Controls.Add(_textLabel);
            _text = Ui.TextBox("TEST", false);
            _text.Location = new Point(185, 26);
            Controls.Add(_text);
            _x = new NumericField("X 坐标", 0, 639) { Location = new Point(55, 72) };
            _y = new NumericField("Y 坐标", 0, 479) { Location = new Point(195, 72) };
            _color = new Win7ColorSelector("文字颜色", 0xF) { Location = new Point(335, 72) };
            _sr1 = new NumericField("滚屏区域左", 0, 639) { Location = new Point(55, 140) };
            _sr2 = new NumericField("滚屏区域上", 0, 479) { Location = new Point(195, 140) };
            _sr3 = new NumericField("滚屏区域右", 639, 639) { Location = new Point(335, 140) };
            _sr4 = new NumericField("滚屏区域下", 479, 479) { Location = new Point(475, 140) };
            _bg1 = new NumericField("背景左", 0, 639) { Location = new Point(55, 208) };
            _bg2 = new NumericField("背景上", 0, 479) { Location = new Point(195, 208) };
            _bg3 = new NumericField("背景右", 639, 639) { Location = new Point(335, 208) };
            _bg4 = new NumericField("背景下", 479, 479) { Location = new Point(475, 208) };
            _bgColor = new Win7ColorSelector("背景颜色", 0x4) { Location = new Point(55, 276) };
            _clear = Ui.CheckBox("绘制前清屏", false);
            _clear.Location = new Point(335, 298);
            _clear.CheckedChanged += delegate { RaiseRgbModeChanged(); };
            Controls.Add(_clear);
            Controls.Add(_x);
            Controls.Add(_y);
            Controls.Add(_color);
            Controls.Add(_sr1);
            Controls.Add(_sr2);
            Controls.Add(_sr3);
            Controls.Add(_sr4);
            Controls.Add(_bg1);
            Controls.Add(_bg2);
            Controls.Add(_bg3);
            Controls.Add(_bg4);
            Controls.Add(_bgColor);
            _color.ModeChanged += delegate { _bgColor.SetMode(_color.IsVga); RaiseRgbModeChanged(); };
            _bgColor.ModeChanged += delegate { _color.SetMode(_bgColor.IsVga); RaiseRgbModeChanged(); };
            _delayHint = Ui.Label(string.Empty, 8.5F, FontStyle.Regular, Ui.Muted);
            _delayHint.Location = new Point(185, 0);
            _delayHint.Visible = false;
            Controls.Add(_delayHint);
            _delayText = Ui.TextBox("500", false);
            _delayText.Location = new Point(185, 26);
            _delayText.Visible = false;
            _delayText.KeyPress += delegate (object sender, KeyPressEventArgs e)
            {
                if (!char.IsControl(e.KeyChar) && !char.IsDigit(e.KeyChar)) e.Handled = true;
            };
            _delayText.TextChanged += delegate
            {
                StringBuilder clean = new StringBuilder();
                foreach (char ch in _delayText.Text) if (ch >= '0' && ch <= '9') clean.Append(ch);
                string cleaned = clean.ToString();
                if (cleaned != _delayText.Text)
                {
                    int caret = _delayText.SelectionStart;
                    if (caret > cleaned.Length) caret = cleaned.Length;
                    _delayText.Text = cleaned;
                    if (caret > _delayText.Text.Length) caret = _delayText.Text.Length;
                    _delayText.SelectionStart = caret;
                }
                UpdateDelayHint();
            };
            Controls.Add(_delayText);
            UpdateDelayHint();
            UpdateMode();
            LayoutRow();
        }

        public int Index { set { _index.Text = value.ToString("00", CultureInfo.InvariantCulture); } }
        public bool IsDelay { get { return _kind.SelectedIndex == 1; } }
        public bool IsRgb { get { return _color.IsRgb; } }
        public bool RgbLocked { get; private set; }
        public bool IsRgbOwner { get { return IsRgb && !RgbLocked; } }
        public bool ClearBeforeDraw { get { return !IsDelay && _clear.Checked; } }
        public string DelayMilliseconds { get { return _delayText.Text; } }
        public event EventHandler RgbModeChanged;

        public void SetRgbLock(bool locked)
        {
            if (locked)
            {
                if (!RgbLocked) _lockedWasRgb = _color.IsRgb;
                RgbLocked = true;
                _color.SetRgbLocked(true);
                _bgColor.SetRgbLocked(true);
            }
            else
            {
                if (RgbLocked)
                {
                    _color.SetMode(!_lockedWasRgb);
                    _bgColor.SetMode(!_lockedWasRgb);
                }
                RgbLocked = false;
                _color.SetRgbLocked(false);
                _bgColor.SetRgbLocked(false);
            }
        }

        private void RaiseRgbModeChanged()
        {
            if (RgbModeChanged != null) RgbModeChanged(this, EventArgs.Empty);
        }

        public string BuildProtocolItem(string rgbColors)
        {
            string text = EscapeText(_text.Text);
            string item = "\"" + text + "\" " + _bg1.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _bg2.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _bg3.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _bg4.Value.ToString("X", CultureInfo.InvariantCulture) + " " + (_bgColor.IsRgb ? "4" : _bgColor.VgaText) + " " + (_color.IsRgb ? "F" : _color.VgaText) + " " + _sr1.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _sr2.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _sr3.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _sr4.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _x.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _y.Value.ToString("X", CultureInfo.InvariantCulture) + " " + (_clear.Checked ? "1" : "0");
            if (rgbColors != null) item = item + " " + rgbColors;
            return item;
        }

        public PreviewTextItem BuildPreviewItem(Color rgbBackground, Color rgbForeground)
        {
            float left = _bg1.Value * 1152F / 640F;
            float top = _bg2.Value * 864F / 480F;
            float width = Math.Max(1L, (long)_bg3.Value - _bg1.Value + 1) * 1152F / 640F;
            float height = Math.Max(1L, (long)_bg4.Value - _bg2.Value + 1) * 864F / 480F;
            return new PreviewTextItem
            {
                Text = MainForm.ValidateProtocolText(_text.Text, false),
                TextSize = 29,
                TextBackground = Color.FromArgb(0, 0, 0, 0),
                TextForeground = _color.IsRgb ? rgbForeground : _color.DisplayColor,
                ScreenBackground = _bgColor.IsRgb ? rgbBackground : _bgColor.DisplayColor,
                X = _x.Value * 1152u / 640u,
                Y = _y.Value * 864u / 480u,
                ClearScreen = _clear.Checked,
                ClearRect = new RectangleF(left, top, width, height),
                Monospace = true,
                VgaText = false,
                Rainbow = false
            };
        }

        private static string EscapeText(string value)
        {
            string text = MainForm.ValidateProtocolText(value, false);
            return text.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }

        private void UpdateDelayHint()
        {
            _delayHint.Text = "将在上一条命令执行完后延迟" + _delayText.Text + "毫秒后执行下一条命令";
        }

        private void UpdateMode()
        {
            bool delay = _kind.SelectedIndex == 1;
            _textLabel.Visible = !delay;
            _text.Visible = !delay;
            _x.Visible = _y.Visible = !delay;
            _color.Visible = !delay;
            _bgColor.Visible = !delay;
            _bg1.Visible = _bg2.Visible = _bg3.Visible = _bg4.Visible = !delay;
            _sr1.Visible = _sr2.Visible = _sr3.Visible = _sr4.Visible = !delay;
            _delayHint.Visible = delay;
            _delayText.Visible = delay;
            _clear.Visible = !delay;
            Height = delay ? 88 : 348;
            LayoutRow();
            RaiseRgbModeChanged();
        }

        private void LayoutRow()
        {
            _text.Size = new Size(Math.Max(200, Width - 240), 29);
            _delayText.Size = new Size(Math.Max(200, Width - 240), 29);
            _remove.Location = new Point(Width - 52, 26);
        }
    }

    internal sealed class DisplayStringsPage : PageView
    {
        private readonly FlowLayoutPanel _rows;
        private readonly Label _count;
        private readonly List<DisplayStringRow> _items = new List<DisplayStringRow>();
        private readonly CommandRequestHandler _send;
        private readonly LargeCommandRequestHandler _sendLarge;
        private readonly PreviewRequestHandler _preview;
        private readonly bool _windows7 = Program.IsWindowsVistaOr7();
        private FlowLayoutPanel _windows7Rows;
        private Windows7DisplayStringRow _windows7Row;
        private CheckBox _clearBeforeAll;
        private CheckBox _loopAll;
        private ColorPickerBox _clearBeforeAllBackground;
        private FlowLayoutPanel _nativeRows;
        private Label _nativeCount;
        private CheckBox _nativeLoop;
        private readonly List<Win7DisplayRow> _nativeItems = new List<Win7DisplayRow>();
        private CardPanel _nativeCard;
        private ModernButton _nativeApply;
        private ModernButton _nativePreview;
        private ModernButton _nativeMinus;
        private ModernButton _nativePlus;
        private Panel _rgbStrip;
        private ColorPickerBox _rgbBackground;
        private ColorPickerBox _rgbText;
        private bool _rgbLocking;
        public bool HasPreviewConfiguration { get; private set; }

        public DisplayStringsPage(CommandRequestHandler send, LargeCommandRequestHandler sendLarge, PreviewRequestHandler preview, bool inCallback = false) : base(Program.IsWindowsVistaOr7() ? "显示字符串" : "显示字符串/图片", "每一条都可以保留为文字，或转换成自定义图片画布")
        {
            _send = send;
            _sendLarge = sendLarge;
            _preview = preview;
            if (_windows7)
            {
                BuildWindows7Page();
                return;
            }
            CardPanel card = new CardPanel { Size = new Size(700, 480) };
            Label title = Ui.Label("显示字符串/图片", 13F, FontStyle.Bold, Ui.Text);
            title.Location = new Point(22, 5);
            card.Controls.Add(title);
            Label hint = Ui.Label("默认 5 条，最多 100 条，可将任意一条转换为图片", 8.8F, FontStyle.Regular, Ui.Muted);
            hint.Location = new Point(22, 42);
            card.Controls.Add(hint);
            LanguageManager.ExcludeFit(hint);
            _clearBeforeAll = Ui.CheckBox("绘制所有东西前清屏", false);
            _clearBeforeAll.Location = new Point(22, 94);
            card.Controls.Add(_clearBeforeAll);
            _loopAll = Ui.CheckBox("循环显示所有配置", false);
            _loopAll.Location = new Point(540, 94);
            card.Controls.Add(_loopAll);
            _clearBeforeAllBackground = new ColorPickerBox("背景色 ARGB", 0xFF0077D6u) { Location = new Point(255, 64) };
            _clearBeforeAllBackground.Enabled = false;
            card.Controls.Add(_clearBeforeAllBackground);
            _clearBeforeAll.CheckedChanged += delegate { _clearBeforeAllBackground.Enabled = _clearBeforeAll.Checked; };
            EventHandler placeTopRow = delegate
            {
                _clearBeforeAllBackground.Location = new Point(Math.Max(300, _clearBeforeAll.Right + 40), 64);
                _loopAll.Location = new Point(_clearBeforeAllBackground.Right + 30, 94);
            };
            card.Resize += placeTopRow;
            _clearBeforeAll.SizeChanged += placeTopRow;
            placeTopRow(null, EventArgs.Empty);
            _rows = new FlowLayoutPanel
            {
                Location = new Point(22, 136),
                Size = new Size(card.ClientSize.Width - 44, 251),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                AutoScroll = true,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                BackColor = Ui.Window,
                Padding = new Padding(8)
            };
            card.Controls.Add(_rows);
            _rows.SizeChanged += delegate { Ui.ResizeRows(_rows, 880); };
            ModernButton minus = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "−", Location = new Point(22, 412), Size = new Size(42, 38), BaseColor = Ui.CardAlt, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            minus.Click += delegate { RemoveLast(); };
            card.Controls.Add(minus);
            ModernButton plus = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "+", Location = new Point(minus.Right + 8, minus.Top), Size = new Size(42, 38), BaseColor = Ui.CardAlt, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            plus.Click += delegate { AddRow(); };
            card.Controls.Add(plus);
            _count = Ui.Label("0 / 100", 9F, FontStyle.Bold, Ui.Muted);
            _count.Location = new Point(168, 422);
            _count.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            card.Controls.Add(_count);
            ModernButton apply = new ModernButton { Text = "发送全部内容", Location = new Point(260, 410), Size = new Size(164, 42), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            apply.Click += delegate { Apply(); };
            card.Controls.Add(apply);
            apply.Visible = !inCallback;
            ModernButton previewButton = new ModernButton { Text = "预览", Location = new Point(inCallback ? apply.Left : apply.Right + 20, apply.Top), Size = new Size(100, 42), BaseColor = Ui.CardAlt, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            previewButton.Click += delegate { PreviewCurrent(); };
            card.Controls.Add(previewButton);
            AddCard(card, true);
            for (int i = 0; i < 5; i++) AddRow();
        }

        private void BuildWindows7Page()
        {
            _nativeCard = new CardPanel { Height = 640 };
            Label title = Ui.Label("显示字符串", 13F, FontStyle.Bold, Ui.Text);
            title.Location = new Point(22, 18);
            _nativeCard.Controls.Add(title);
            _nativeLoop = Ui.CheckBox("循环显示所有配置", false);
            _nativeLoop.Location = new Point(22, 50);
            _nativeCard.Controls.Add(_nativeLoop);
            _rgbStrip = new Panel { Location = new Point(260, 22), Size = new Size(556, 64), BackColor = Color.Transparent, Visible = false };
            _rgbBackground = new ColorPickerBox("背景 ARGB", 0xFF000080u) { Location = new Point(0, 0) };
            _rgbStrip.Controls.Add(_rgbBackground);
            _rgbText = new ColorPickerBox("文字 ARGB", 0xFFFFFFFFu) { Location = new Point(280, 0) };
            _rgbStrip.Controls.Add(_rgbText);
            _nativeCard.Controls.Add(_rgbStrip);
            _nativeRows = new FlowLayoutPanel
            {
                Location = new Point(22, 88),
                Size = new Size(700, 470),
                AutoScroll = true,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                BackColor = Ui.Window,
                Padding = new Padding(8)
            };
            _nativeCard.Controls.Add(_nativeRows);
            _nativeRows.SizeChanged += delegate { Ui.ResizeRows(_nativeRows, 860); };
            _nativeMinus = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "−", Location = new Point(22, 596), Size = new Size(42, 38), BaseColor = Ui.CardAlt };
            _nativeMinus.Click += delegate { RemoveNativeLast(); };
            _nativeCard.Controls.Add(_nativeMinus);
            _nativePlus = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "+", Location = new Point(72, 596), Size = new Size(42, 38), BaseColor = Ui.CardAlt };
            _nativePlus.Click += delegate { AddNativeRow(); };
            _nativeCard.Controls.Add(_nativePlus);
            _nativeCount = Ui.Label("0 / 50", 9F, FontStyle.Bold, Ui.Muted);
            _nativeCount.Location = new Point(128, 607);
            _nativeCard.Controls.Add(_nativeCount);
            _nativeApply = new ModernButton { Text = "显示字符串", Location = new Point(196, 592), Size = new Size(142, 42) };
            _nativeApply.Click += delegate { ApplyNative(); };
            _nativeCard.Controls.Add(_nativeApply);
            _nativePreview = new ModernButton { Text = "预览", Location = new Point(358, 592), Size = new Size(100, 42), BaseColor = Ui.CardAlt };
            _nativePreview.Click += delegate { PreviewNative(); };
            _nativeCard.Controls.Add(_nativePreview);
            _nativeCard.Resize += delegate { LayoutNativeCard(); };
            for (int i = 0; i < 3; i++) AddNativeRow();
            AddCard(_nativeCard, true);
            CardPanel vgaCard = new CardPanel { Height = 352 };
            Label vgaTitle = Ui.Label("VGA 显示字符串", 13F, FontStyle.Bold, Ui.Text);
            vgaTitle.Location = new Point(22, 18);
            vgaCard.Controls.Add(vgaTitle);
            _windows7Row = new Windows7DisplayStringRow();
            _windows7Row.Location = new Point(22, 72);
            _windows7Row.MinimumSize = new Size(0, _windows7Row.Height);
            vgaCard.Controls.Add(_windows7Row);
            ModernButton vgaApply = new ModernButton { Text = "VGA 显示字符串", Location = new Point(22, 296), Size = new Size(190, 42), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            vgaApply.Click += delegate { ApplyVga(); };
            vgaCard.Controls.Add(vgaApply);
            ModernButton vgaPreview = new ModernButton { Text = "预览", Location = new Point(vgaApply.Right + 20, vgaApply.Top), Size = new Size(100, 42), BaseColor = Ui.CardAlt, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            vgaPreview.Click += delegate { PreviewVga(); };
            vgaCard.Controls.Add(vgaPreview);
            EventHandler resizeVgaEditor = delegate
            {
                int width = Math.Max(720, vgaCard.ClientSize.Width - vgaCard.Padding.Horizontal - 22);
                int height = Math.Max(_windows7Row.MinimumSize.Height, vgaApply.Top - _windows7Row.Top - vgaCard.Padding.Top - 3);
                _windows7Row.Size = new Size(width, height);
            };
            vgaCard.Resize += resizeVgaEditor;
            vgaApply.LocationChanged += resizeVgaEditor;
            AddCard(vgaCard);
            LayoutNativeCard();
        }

        private void LayoutNativeCard()
        {
            if (_nativeCard == null || _nativeRows == null || _rgbStrip == null) return;
            int height = _nativeCard.ClientSize.Height;
            int buttonTop = height - _nativeCard.Padding.Bottom - 46;
            if (_nativeMinus != null) _nativeMinus.Location = new Point(22, buttonTop);
            if (_nativePlus != null) _nativePlus.Location = new Point(72, buttonTop);
            if (_nativeCount != null) _nativeCount.Location = new Point(128, buttonTop + 11);
            if (_nativeApply != null) _nativeApply.Location = new Point(196, buttonTop - 4);
            if (_nativePreview != null) _nativePreview.Location = new Point(358, buttonTop - 4);
            int top = 88;
            _nativeRows.Location = new Point(22, top);
            int listWidth = Math.Max(1, _nativeCard.ClientSize.Width - _nativeRows.Left - _nativeCard.Padding.Right);
            int listHeight = Math.Max(1, buttonTop - 8 - top);
            _nativeRows.Size = new Size(listWidth, listHeight);
        }

        private void AddNativeRow()
        {
            if (_nativeItems.Count >= 50) return;
            Win7DisplayRow row = new Win7DisplayRow();
            row.RemoveRequested += delegate { RemoveNativeRow(row); };
            row.RgbModeChanged += delegate { RefreshRgbLock(); };
            _nativeItems.Add(row);
            _nativeRows.Controls.Add(row);
            RefreshNativeRows();
        }

        private void RemoveNativeLast()
        {
            if (_nativeItems.Count > 1) RemoveNativeRow(_nativeItems[_nativeItems.Count - 1]);
        }

        private void RemoveNativeRow(Win7DisplayRow row)
        {
            if (_nativeItems.Count <= 1) return;
            _nativeItems.Remove(row);
            _nativeRows.Controls.Remove(row);
            row.Dispose();
            RefreshNativeRows();
        }

        private void RefreshNativeRows()
        {
            for (int i = 0; i < _nativeItems.Count; i++) _nativeItems[i].Index = i + 1;
            _nativeCount.Text = _nativeItems.Count.ToString(CultureInfo.InvariantCulture) + " / 50";
            Ui.ResizeRows(_nativeRows, 860);
            RefreshRgbLock();
        }

        private void RefreshRgbLock()
        {
            if (_rgbLocking) return;
            _rgbLocking = true;
            try
            {
                bool anyRgb = false;
                int segments = 1;
                int[] segmentOf = new int[_nativeItems.Count];
                for (int i = 0; i < _nativeItems.Count; i++)
                {
                    Win7DisplayRow row = _nativeItems[i];
                    if (!row.IsDelay && row.IsRgbOwner) anyRgb = true;
                    if (i > 0 && row.ClearBeforeDraw) segments++;
                    segmentOf[i] = segments - 1;
                }
                bool[] segmentRgb = new bool[segments];
                for (int i = 0; i < _nativeItems.Count; i++) if (!_nativeItems[i].IsDelay && _nativeItems[i].IsRgbOwner) segmentRgb[segmentOf[i]] = true;
                for (int i = 0; i < _nativeItems.Count; i++)
                {
                    Win7DisplayRow row = _nativeItems[i];
                    row.SetRgbLock(anyRgb && !row.IsDelay && !row.IsRgbOwner && segmentRgb[segmentOf[i]]);
                }
                if (_rgbStrip != null && _rgbStrip.Visible != anyRgb)
                {
                    _rgbStrip.Visible = anyRgb;
                    LayoutNativeCard();
                }
            }
            finally { _rgbLocking = false; }
        }

        private string BuildNativeCommand()
        {
            StringBuilder command = new StringBuilder(_nativeLoop.Checked ? "DS L{" : "DS {");
            string rgbColors = null;
            bool rgbSent = false;
            for (int i = 0; i < _nativeItems.Count; i++)
            {
                Win7DisplayRow row = _nativeItems[i];
                if (i > 0) command.Append(",");
                if (row.IsDelay)
                {
                    if (row.DelayMilliseconds.Length == 0) throw new InvalidOperationException("第 " + (i + 1).ToString(CultureInfo.InvariantCulture) + " 条的延迟毫秒数不能为空。");
                    command.Append("SL ").Append(row.DelayMilliseconds);
                }
                else if (row.IsRgb)
                {
                    if (rgbColors == null) rgbColors = _rgbBackground.VgaDacValue.ToString("X", CultureInfo.InvariantCulture) + " " + _rgbText.VgaDacValue.ToString("X", CultureInfo.InvariantCulture);
                    command.Append(row.BuildProtocolItem(rgbSent ? null : rgbColors));
                    rgbSent = true;
                }
                else command.Append(row.BuildProtocolItem(null));
            }
            return command.Append("}").ToString();
        }

        private void ApplyNative()
        {
            try
            {
                HasPreviewConfiguration = true;
                _send(BuildNativeCommand(), "DisplayString 配置已发送");
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "字符串配置无效", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void ApplyVga()
        {
            try
            {
                HasPreviewConfiguration = true;
                if (_windows7Row.HasBlinkBrightBackgroundConflict)
                {
                    DialogResult result = LanguageManager.Show(FindForm(), "当前同时启用了闪烁和 8–F 亮色背景Windows 7 文本模式中两者不能同时生效\n\n仍要按当前参数发送吗？", "闪烁与亮色背景不兼容", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                    if (result != DialogResult.Yes) return;
                }
                _send(_windows7Row.BuildProtocolCommand(), "Windows 7 DisplayString 配置已发送");
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "字符串配置无效", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void PreviewNative()
        {
            try
            {
                PreviewSnapshot snapshot = PreviewSnapshot.CreateDefault(false);
                snapshot.Kind = PreviewKind.ModernDisplayStrings;
                Color rgbBackground = Color.FromArgb(unchecked((int)_rgbBackground.Value));
                Color rgbForeground = Color.FromArgb(unchecked((int)_rgbText.Value));
                foreach (Win7DisplayRow row in _nativeItems) if (!row.IsDelay) snapshot.DisplayItems.Add(row.BuildPreviewItem(rgbBackground, rgbForeground));
                HasPreviewConfiguration = true;
                _preview(snapshot, "显示字符串预览");
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void PreviewVga()
        {
            try
            {
                PreviewSnapshot snapshot = PreviewSnapshot.CreateDefault(true);
                if (_windows7Row != null) snapshot.DisplayItems.Add(_windows7Row.BuildPreviewItem());
                snapshot.Kind = PreviewKind.Windows7DisplayString;
                HasPreviewConfiguration = true;
                _preview(snapshot, "VGA 显示字符串预览");
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void AddRow()
        {
            if (_items.Count >= 100) return;
            DisplayStringRow row = new DisplayStringRow();
            row.RemoveRequested += delegate { RemoveRow(row); };
            _items.Add(row);
            _rows.Controls.Add(row);
            RefreshRows();
        }

        private void RemoveLast()
        {
            if (_items.Count > 1) RemoveRow(_items[_items.Count - 1]);
        }

        private void RemoveRow(DisplayStringRow row)
        {
            if (_items.Count <= 1) return;
            _items.Remove(row);
            _rows.Controls.Remove(row);
            row.Dispose();
            RefreshRows();
        }

        private void RefreshRows()
        {
            for (int i = 0; i < _items.Count; i++) _items[i].Index = i + 1;
            _count.Text = _items.Count.ToString(CultureInfo.InvariantCulture) + " / 100";
            Ui.ResizeRows(_rows, 850);
        }

        public List<PreviewTextItem> GetPreviewItems()
        {
            List<PreviewTextItem> items = new List<PreviewTextItem>();
            if (_windows7)
            {
                if (_windows7Row != null) items.Add(_windows7Row.BuildPreviewItem());
                return items;
            }
            foreach (DisplayStringRow row in _items) if (!row.IsImage && !row.IsDelay) items.Add(row.BuildPreviewItem());
            return items;
        }

        public List<PreviewImageItem> GetPreviewImages()
        {
            List<PreviewImageItem> items = new List<PreviewImageItem>();
            if (_windows7) return items;
            foreach (DisplayStringRow row in _items) if (row.IsImage) items.Add(row.BuildPreviewImageItem());
            return items;
        }

        private void PreviewCurrent()
        {
            try
            {
                PreviewSnapshot snapshot = PreviewSnapshot.CreateDefault(_windows7);
                if (!_windows7 && _clearBeforeAll != null && _clearBeforeAll.Checked)
                {
                    Color background = Color.FromArgb(unchecked((int)_clearBeforeAllBackground.Value));
                    snapshot.DisplayItems.Add(new PreviewTextItem { Text = " ", TextSize = 0, TextBackground = background, TextForeground = background, ScreenBackground = background, X = 0, Y = 0, ClearScreen = true, VgaText = false });
                }
                snapshot.DisplayItems.AddRange(GetPreviewItems());
                snapshot.DisplayImages.AddRange(GetPreviewImages());
                foreach (PreviewTextItem item in snapshot.DisplayItems) if (item.ClearScreen) snapshot.Background = item.ScreenBackground;
                foreach (PreviewImageItem item in snapshot.DisplayImages) if (item.ClearScreen) snapshot.Background = item.ScreenBackground;
                snapshot.Kind = _windows7 ? PreviewKind.Windows7DisplayString : PreviewKind.ModernDisplayStrings;
                HasPreviewConfiguration = true;
                _preview(snapshot, "显示字符串/图片预览");
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "无法生成预览", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        internal sealed class Configuration
        {
            public readonly List<object> Items = new List<object>();
            public bool Clear;
            public bool Loop;
            public uint Background;
            public bool HasImages;
            public string Command;

            public void ApplyToPreview(PreviewSnapshot snapshot)
            {
                if (Clear)
                {
                    Color color = Color.FromArgb(unchecked((int)Background));
                    snapshot.CallbackDisplayItems.Add(new PreviewTextItem { Text = " ", TextForeground = color, TextBackground = color, ScreenBackground = color, ClearScreen = true });
                }
                foreach (object item in Items) if (!(item is string)) snapshot.CallbackDisplayItems.Add(item);
            }
        }

        public Configuration CaptureConfiguration()
        {
            Configuration configuration = new Configuration { Clear = _clearBeforeAll.Checked, Loop = _loopAll.Checked, Background = _clearBeforeAllBackground.Value };
            configuration.Command = BuildModernCommand(out configuration.HasImages);
            foreach (DisplayStringRow row in _items)
            {
                if (row.IsDelay) configuration.Items.Add(row.DelayMilliseconds);
                else if (row.IsImage) configuration.Items.Add(row.BuildPreviewImageItem());
                else configuration.Items.Add(row.BuildPreviewItem());
            }
            return configuration;
        }

        public void LoadConfiguration(Configuration configuration)
        {
            _clearBeforeAll.Checked = configuration.Clear;
            _loopAll.Checked = configuration.Loop;
            _clearBeforeAllBackground.Value = configuration.Background;
            _rows.SuspendLayout();
            try
            {
                while (_items.Count > configuration.Items.Count) RemoveLast();
                while (_items.Count < configuration.Items.Count) AddRow();
                for (int i = 0; i < _items.Count; i++) _items[i].LoadConfigurationItem(configuration.Items[i]);
            }
            finally { _rows.ResumeLayout(); }
        }

        private string BuildModernCommand(out bool hasImage)
        {
            hasImage = false;
            StringBuilder command = new StringBuilder(_loopAll.Checked ? "DS L{" : "DS {");
            bool hasText = false;
            bool hasOp = false;
            uint clearBeforeAllBackground = _clearBeforeAllBackground.Value;
            for (int i = 0; i < _items.Count; i++)
            {
                DisplayStringRow row = _items[i];
                if (row.IsDelay)
                {
                    if (row.DelayMilliseconds.Length == 0) throw new InvalidOperationException("第 " + (i + 1).ToString(CultureInfo.InvariantCulture) + " 条的延迟毫秒数不能为空。");
                    if (hasOp) command.Append(",");
                    command.Append("SL ").Append(row.DelayMilliseconds);
                    hasOp = true;
                    continue;
                }
                if (row.IsImage)
                {
                    hasImage = true;
                    foreach (string part in row.BuildProtocolImageItems())
                    {
                        if (hasOp) command.Append(",");
                        command.Append(part);
                        hasOp = true;
                    }
                    continue;
                }
                if (hasOp) command.Append(",");
                command.Append(row.BuildProtocolItem(_clearBeforeAll.Checked && !hasText, clearBeforeAllBackground));
                hasText = true;
                hasOp = true;
            }
            return command.Append("}").ToString();
        }

        private void Apply()
        {
            try
            {
                HasPreviewConfiguration = true;
                if (_windows7)
                {
                    if (_windows7Row.HasBlinkBrightBackgroundConflict)
                    {
                        DialogResult result = LanguageManager.Show(FindForm(), "当前同时启用了闪烁和 8–F 亮色背景Windows 7 文本模式中两者不能同时生效\n\n仍要按当前参数发送吗？", "闪烁与亮色背景不兼容", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                        if (result != DialogResult.Yes) return;
                    }
                    _send(_windows7Row.BuildProtocolCommand(), "Windows 7 DisplayString 配置已发送");
                    return;
                }
                bool hasImage;
                string command = BuildModernCommand(out hasImage);
                if (hasImage) _sendLarge(command.ToString(), "是否发送当前配置？\n命令长度:" + command.Length.ToString(CultureInfo.InvariantCulture) + " 字符", "DisplayString / DisplayImage 配置已发送");
                else _send(command.ToString(), "DisplayString 配置已发送");
            }
            catch (Exception ex)
            {
                LanguageManager.Show(FindForm(), ex.Message, "字符串配置无效", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }

    internal sealed class DisplayImageEditorPanel : Panel
    {
        private readonly NumericUpDown _width;
        private readonly NumericUpDown _height;
        private readonly NumericUpDown _x;
        private readonly NumericUpDown _y;
        private readonly NumericUpDown _thickness;
        private readonly NumericUpDown _fontSize;
        private readonly NumericUpDown _zoom;
        private readonly ColorPickerBox _background;
        private readonly CheckBox _clear;
        private readonly Label _dimensionStatus;
        private readonly Label _toolStatus;
        private readonly Panel _colorPreview;
        private readonly QrCanvasControl _canvas;
        private readonly Panel _canvasHost;
        private readonly Dictionary<QrPaintTool, ModernButton> _toolButtons = new Dictionary<QrPaintTool, ModernButton>();

        public DisplayImageEditorPanel()
        {
            Height = 570;
            BackColor = Color.Transparent;

            FlowLayoutPanel parameters = new FlowLayoutPanel
            {
                Location = new Point(0, 0),
                Height = 72,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoScroll = true,
                WrapContents = false,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = Color.Transparent
            };
            Controls.Add(parameters);
            _width = CreateNumberField(8, 1, uint.MaxValue, 82);
            _height = CreateNumberField(8, 1, uint.MaxValue, 82);
            _x = CreateNumberField(0, 0, uint.MaxValue, 108);
            _y = CreateNumberField(0, 0, uint.MaxValue, 108);
            parameters.Controls.Add(CreateFieldPanel("宽", _width, 90));
            parameters.Controls.Add(CreateFieldPanel("高", _height, 90));
            parameters.Controls.Add(CreateFieldPanel("X 坐标", _x, 116));
            parameters.Controls.Add(CreateFieldPanel("Y 坐标", _y, 116));
            _background = new ColorPickerBox("清屏背景", 0xFF0077D6u) { Margin = new Padding(4, 0, 4, 0) };
            parameters.Controls.Add(_background);
            _clear = Ui.CheckBox("绘制前清屏", false);
            _clear.Margin = new Padding(8, 29, 4, 0);
            _clear.CheckedChanged += ConfirmClear;
            parameters.Controls.Add(_clear);
            ModernButton rebuild = CreateToolbarButton("重建画布", 96);
            rebuild.Margin = new Padding(8, 20, 4, 0);
            rebuild.Click += delegate { RebuildCanvas(); };
            parameters.Controls.Add(rebuild);

            FlowLayoutPanel tools = new FlowLayoutPanel
            {
                Location = new Point(0, 78),
                Height = 78,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoScroll = true,
                WrapContents = true,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = Color.Transparent
            };
            Controls.Add(tools);
            AddToolButton(tools, QrPaintTool.Select, "选择");
            AddToolButton(tools, QrPaintTool.Brush, "画笔");
            AddToolButton(tools, QrPaintTool.Eraser, "橡皮");
            AddToolButton(tools, QrPaintTool.Fill, "填充");
            AddToolButton(tools, QrPaintTool.Line, "直线");
            AddToolButton(tools, QrPaintTool.Rectangle, "矩形");
            AddToolButton(tools, QrPaintTool.Ellipse, "椭圆");
            AddToolButton(tools, QrPaintTool.Text, "文字");
            ModernButton import = CreateToolbarButton("导入图像", 88);
            import.Click += delegate { ImportImage(); };
            tools.Controls.Add(import);
            ModernButton undo = CreateToolbarButton("撤销", 62);
            undo.Click += delegate { _canvas.Undo(); };
            tools.Controls.Add(undo);
            ModernButton redo = CreateToolbarButton("重做", 62);
            redo.Click += delegate { _canvas.Redo(); };
            tools.Controls.Add(redo);
            ModernButton clear = CreateToolbarButton("清空", 62);
            clear.Click += delegate { _canvas.Clear(Color.White); };
            tools.Controls.Add(clear);
            FlowLayoutPanel options = new FlowLayoutPanel
            {
                Location = new Point(0, 162),
                Height = 74,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoScroll = true,
                WrapContents = false,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = Color.Transparent
            };
            Controls.Add(options);
            _thickness = CreateNumberField(2, 1, 64, 72);
            _fontSize = CreateNumberField(18, 4, 128, 72);
            _zoom = CreateNumberField(6, 1, 16, 72);
            options.Controls.Add(CreateFieldPanel("粗细", _thickness, 80));
            options.Controls.Add(CreateFieldPanel("字号", _fontSize, 80));
            options.Controls.Add(CreateFieldPanel("缩放", _zoom, 80));
            _colorPreview = new Panel
            {
                Size = new Size(42, 29),
                BackColor = Color.Black,
                BorderStyle = BorderStyle.FixedSingle,
                Cursor = Cursors.Hand
            };
            _colorPreview.Click += delegate { PickCustomColor(); };
            options.Controls.Add(CreateFieldPanel("颜色", _colorPreview, 50));
            Color[] colors = { Color.Black, Color.White, Color.Red, Color.Lime, Color.Blue, Color.Yellow, Color.Cyan, Color.Magenta };
            foreach (Color color in colors) AddPaletteColor(options, color);
            _dimensionStatus = Ui.Label(string.Empty, 8.5F, FontStyle.Bold, Ui.Green);
            _dimensionStatus.Margin = new Padding(10, 28, 4, 0);
            options.Controls.Add(_dimensionStatus);
            _toolStatus = Ui.Label("当前工具：画笔", 8.5F, FontStyle.Regular, Ui.Muted);
            _toolStatus.Margin = new Padding(10, 28, 4, 0);
            options.Controls.Add(_toolStatus);
            _canvasHost = new Panel
            {
                Location = new Point(0, 242),
                Height = 320,
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                AutoScroll = true,
                BackColor = Color.FromArgb(222, 229, 239),
                BorderStyle = BorderStyle.FixedSingle
            };
            Controls.Add(_canvasHost);
            _canvas = new QrCanvasControl(8, 8, true)
            {
                Location = new Point(8, 8),
                PrimaryColor = Color.Black,
                BrushSize = 2,
                TextSize = 18,
                Zoom = 6
            };
            _canvas.Clear(Color.White);
            _canvasHost.Controls.Add(_canvas);
            _canvas.SizeChanged += delegate { UpdateCanvasScrollSize(); };
            _width.ValueChanged += delegate { UpdateDimensionStatus(); };
            _height.ValueChanged += delegate { UpdateDimensionStatus(); };
            _thickness.ValueChanged += delegate { _canvas.BrushSize = decimal.ToInt32(_thickness.Value); };
            _fontSize.ValueChanged += delegate { _canvas.TextSize = decimal.ToInt32(_fontSize.Value); };
            _zoom.ValueChanged += delegate
            {
                _canvas.Zoom = decimal.ToInt32(_zoom.Value);
                if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom;
            };
            _canvas.ZoomChanged += delegate { if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom; };
            Resize += delegate { LayoutEditor(); };
            SelectTool(QrPaintTool.Brush, "画笔");
            UpdateDimensionStatus();
            LayoutEditor();
        }

        public bool ClearScreen { get { return _clear.Checked; } }

        private void ConfirmClear(object sender, EventArgs e)
        {
            if (!_clear.Checked) return;
            DialogResult result = LanguageManager.Show(FindForm(), "图片会在文字之后绘制\n\n勾选“绘制前清屏”会先清除屏幕，因此之前绘制的文字也会被清除\n仍要勾选吗？", "确认图片清屏", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (result != DialogResult.Yes) _clear.Checked = false;
        }

        public List<string> BuildProtocolItems()
        {
            int width, height;
            EnsureCanvasDimensions(out width, out height);
            uint[] pixels = _canvas.GetArgbPixels();
            if ((long)width * height != pixels.Length) throw new InvalidOperationException("图片画布尺寸与像素数据不一致");
            uint baseX = decimal.ToUInt32(_x.Value);
            uint baseY = decimal.ToUInt32(_y.Value);
            ulong background = _background.Value;
            StringBuilder item = new StringBuilder();
            item.Append('[');
            for (int i = 0; i < pixels.Length; i++)
            {
                if (i > 0) item.Append(',');
                item.Append(pixels[i].ToString("X8", CultureInfo.InvariantCulture));
            }
            item.Append("] ");
            item.Append(background.ToString("X", CultureInfo.InvariantCulture));
            item.Append(' ');
            item.Append(baseX.ToString("X", CultureInfo.InvariantCulture));
            item.Append(' ');
            item.Append(baseY.ToString("X", CultureInfo.InvariantCulture));
            item.Append(' ');
            item.Append(width.ToString("X", CultureInfo.InvariantCulture));
            item.Append(' ');
            item.Append(height.ToString("X", CultureInfo.InvariantCulture));
            item.Append(' ');
            item.Append(_clear.Checked ? '1' : '0');
            return new List<string> { item.ToString() };
        }

        public PreviewImageItem BuildPreviewItem()
        {
            int width, height;
            EnsureCanvasDimensions(out width, out height);
            return new PreviewImageItem
            {
                Pixels = _canvas.GetArgbPixels(),
                Width = width,
                Height = height,
                X = decimal.ToUInt32(_x.Value),
                Y = decimal.ToUInt32(_y.Value),
                ScreenBackground = Color.FromArgb(unchecked((int)_background.Value)),
                ClearScreen = _clear.Checked
            };
        }

        public void LoadPreviewItem(PreviewImageItem item)
        {
            _width.Value = item.Width;
            _height.Value = item.Height;
            _x.Value = item.X;
            _y.Value = item.Y;
            _background.Value = unchecked((uint)item.ScreenBackground.ToArgb());
            _clear.CheckedChanged -= ConfirmClear;
            _clear.Checked = item.ClearScreen;
            _clear.CheckedChanged += ConfirmClear;
            _canvas.LoadDisplayPixels(item.Width, item.Height, item.Pixels);
        }

        private void RebuildCanvas()
        {
            int width, height;
            if (!TryGetDimensions(out width, out height, true)) return;
            _canvas.ResizeCanvas(height, width);
            if (_zoom.Value != _canvas.Zoom) _zoom.Value = _canvas.Zoom;
            UpdateCanvasScrollSize();
        }

        private void EnsureCanvasDimensions(out int width, out int height)
        {
            if (!TryGetDimensions(out width, out height, false)) throw new InvalidOperationException("图片宽和高必须大于 0");
            if (_canvas.ProtocolLength != width || _canvas.ProtocolWidth != height) _canvas.ResizeCanvas(height, width);
        }

        private bool TryGetDimensions(out int width, out int height, bool showMessage)
        {
            width = decimal.ToInt32(_width.Value);
            height = decimal.ToInt32(_height.Value);
            bool valid = width > 0 && height > 0;
            if (!valid && showMessage) LanguageManager.Show(FindForm(), "图片宽和高必须大于 0", "尺寸无效", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return valid;
        }

        private void UpdateDimensionStatus()
        {
            long pixels = decimal.ToInt64(_width.Value) * decimal.ToInt64(_height.Value);
            bool valid = pixels > 0;
            _dimensionStatus.Text = valid ? pixels.ToString(CultureInfo.InvariantCulture) + " 像素" : "尺寸无效";
            _dimensionStatus.ForeColor = valid ? Ui.Green : Ui.Red;
        }

        private void ImportImage()
        {
            int width, height;
            if (!TryGetDimensions(out width, out height, true)) return;
            if (_canvas.ProtocolLength != width || _canvas.ProtocolWidth != height) _canvas.ResizeCanvas(height, width);
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Title = LanguageManager.T("导入图像到 DisplayImage 画布");
                dialog.Filter = LanguageManager.T("图像文件|*.png;*.jpg;*.jpeg;*.bmp;*.gif|所有文件|*.*");
                if (dialog.ShowDialog(FindForm()) != DialogResult.OK) return;
                try { _canvas.ImportImage(dialog.FileName); }
                catch (Exception ex) { LanguageManager.Show(FindForm(), ex.Message, "无法导入图像", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            }
        }

        private void AddToolButton(FlowLayoutPanel tools, QrPaintTool tool, string text)
        {
            ModernButton button = CreateToolbarButton(text, 62);
            button.Click += delegate { SelectTool(tool, text); };
            _toolButtons.Add(tool, button);
            tools.Controls.Add(button);
        }

        private void SelectTool(QrPaintTool tool, string text)
        {
            _canvas.Tool = tool;
            foreach (KeyValuePair<QrPaintTool, ModernButton> item in _toolButtons) item.Value.SelectedState = item.Key == tool;
            _toolStatus.Text = "当前工具：" + text;
        }

        private void AddPaletteColor(FlowLayoutPanel palette, Color color)
        {
            Button swatch = new Button
            {
                Size = new Size(28, 28),
                Margin = new Padding(2, 23, 2, 0),
                BackColor = color,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand,
                Tag = color
            };
            swatch.FlatAppearance.BorderColor = color == Color.Black ? Color.DimGray : Ui.Border;
            swatch.Click += delegate (object sender, EventArgs e) { SetColor((Color)((Control)sender).Tag); };
            palette.Controls.Add(swatch);
        }

        private void PickCustomColor()
        {
            using (ColorDialog dialog = new ColorDialog())
            {
                dialog.FullOpen = true;
                dialog.AnyColor = true;
                dialog.Color = _canvas.PrimaryColor;
                if (dialog.ShowDialog(FindForm()) == DialogResult.OK) SetColor(Color.FromArgb(255, dialog.Color.R, dialog.Color.G, dialog.Color.B));
            }
        }

        private void SetColor(Color color)
        {
            _canvas.PrimaryColor = color;
            _colorPreview.BackColor = color;
        }

        private static NumericUpDown CreateNumberField(decimal value, decimal minimum, decimal maximum, int width)
        {
            return new NumericUpDown
            {
                Size = new Size(width, 29),
                Minimum = minimum,
                Maximum = maximum,
                Value = value,
                BackColor = Ui.Input,
                ForeColor = Ui.Text,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 9.5F),
                ImeMode = ImeMode.Disable,
                ThousandsSeparator = false
            };
        }

        private static Panel CreateFieldPanel(string label, Control input, int width)
        {
            Panel panel = new Panel { Width = width, Height = 62, Margin = new Padding(4, 0, 4, 0), BackColor = Color.Transparent };
            Label caption = Ui.Label(label, 8.3F, FontStyle.Regular, Ui.Muted);
            caption.Location = new Point(0, 0);
            input.Location = new Point(0, 24);
            panel.Controls.Add(caption);
            panel.Controls.Add(input);
            return panel;
        }

        private static ModernButton CreateToolbarButton(string text, int width)
        {
            return new ModernButton { Text = text, Size = new Size(width, 32), Margin = new Padding(3), BaseColor = Ui.CardAlt };
        }

        private void LayoutEditor()
        {
            int width = Math.Max(500, ClientSize.Width);
            foreach (Control control in Controls) if (control is FlowLayoutPanel) control.Width = width;
            _canvasHost.Width = width;
            UpdateCanvasScrollSize();
        }

        private void UpdateCanvasScrollSize()
        {
            _canvasHost.AutoScrollMinSize = new Size(_canvas.Width + 16, _canvas.Height + 16);
        }
    }

    internal sealed class DisplayStringRow : UserControl
    {
        private readonly Label _index;
        private readonly Label _textLabel;
        private readonly TextBox _text;
        private readonly NumericField _textSize;
        private readonly ColorPickerBox _textBack;
        private readonly ColorPickerBox _textFore;
        private readonly ColorPickerBox _background;
        private readonly NumericField _x;
        private readonly NumericField _y;
        private readonly CheckBox _clear;
        private readonly ModernButton _toggleMode;
        private readonly ModernButton _delayToggle;
        private readonly Label _delayHint;
        private readonly TextBox _delayText;
        private readonly ModernButton _remove;
        private DisplayImageEditorPanel _imageEditor;
        private bool _imageMode;
        private bool _delayMode;
        public event EventHandler RemoveRequested;

        public DisplayStringRow()
        {
            Height = 236;
            BackColor = Ui.CardAlt;
            Margin = new Padding(0, 0, 0, 10);
            Resize += delegate { Ui.RoundRegion(this, 9); LayoutRow(); };
            _index = Ui.Label("01", 10F, FontStyle.Bold, Ui.Accent);
            _index.Location = new Point(15, 15);
            Controls.Add(_index);
            _textLabel = Ui.Label("文本（不能包含双引号）", 8.5F, FontStyle.Regular, Ui.Muted);
            _textLabel.Location = new Point(55, 10);
            Controls.Add(_textLabel);
            _text = Ui.TextBox("Your custom text", false);
            _text.Location = new Point(55, 33);
            _text.Height = 29;
            Controls.Add(_text);
            _toggleMode = new ModernButton { Text = "转为图片", Size = new Size(92, 32), BaseColor = Ui.Accent };
            _toggleMode.Click += delegate
            {
                if (_delayMode) SetDelayMode(false);
                else SetImageMode(!_imageMode);
            };
            Controls.Add(_toggleMode);
            _delayToggle = new ModernButton { Text = "转为延迟", Size = new Size(92, 32), BaseColor = Ui.CardAlt };
            _delayToggle.Click += delegate { SetImageMode(false); SetDelayMode(!_delayMode); };
            Controls.Add(_delayToggle);
            _remove = new ModernButton { AutoEllipsis = true, Padding = Padding.Empty, Text = "×", Size = new Size(38, 32), BaseColor = Ui.SoftRed };
            _remove.Click += delegate { if (RemoveRequested != null) RemoveRequested(this, EventArgs.Empty); };
            Controls.Add(_remove);
            _textSize = new NumericField("字号", 24, 512) { Location = new Point(55, 78) };
            _x = new NumericField("X 坐标", 0, uint.MaxValue) { Location = new Point(205, 78) };
            _y = new NumericField("Y 坐标", 0, uint.MaxValue) { Location = new Point(355, 78) };
            _clear = Ui.CheckBox("绘制前清屏", false);
            _clear.Location = new Point(520, 107);
            Controls.Add(_textSize);
            Controls.Add(_x);
            Controls.Add(_y);
            Controls.Add(_clear);
            _textBack = new ColorPickerBox("文字背景 ARGB", 0x00000000u) { Location = new Point(55, 152) };
            _textFore = new ColorPickerBox("文字前景 ARGB", 0xFFFFFFFFu) { Location = new Point(330, 152) };
            _background = new ColorPickerBox("清屏背景 ARGB", 0xFF0077D6u) { Location = new Point(605, 152) };
            Controls.Add(_textBack);
            Controls.Add(_textFore);
            Controls.Add(_background);
            _delayHint = Ui.Label(string.Empty, 8.5F, FontStyle.Regular, Ui.Muted);
            _delayHint.Location = new Point(55, 10);
            _delayHint.Visible = false;
            Controls.Add(_delayHint);
            _delayText = Ui.TextBox("500", false);
            _delayText.Location = new Point(55, 33);
            _delayText.Height = 29;
            _delayText.Visible = false;
            _delayText.KeyPress += delegate (object sender, KeyPressEventArgs e)
            {
                if (!char.IsControl(e.KeyChar) && !char.IsDigit(e.KeyChar)) e.Handled = true;
            };
            _delayText.TextChanged += delegate
            {
                StringBuilder clean = new StringBuilder();
                foreach (char ch in _delayText.Text) if (ch >= '0' && ch <= '9') clean.Append(ch);
                string cleaned = clean.ToString();
                if (cleaned != _delayText.Text)
                {
                    int caret = _delayText.SelectionStart;
                    if (caret > cleaned.Length) caret = cleaned.Length;
                    _delayText.Text = cleaned;
                    if (caret > _delayText.Text.Length) caret = _delayText.Text.Length;
                    _delayText.SelectionStart = caret;
                }
                UpdateDelayHint();
            };
            Controls.Add(_delayText);
            UpdateDelayHint();
            LayoutRow();
        }

        private void UpdateDelayHint()
        {
            _delayHint.Text = "将在上一条命令执行完后延迟" + _delayText.Text + "毫秒后执行下一条命令";
        }

        public int Index { set { _index.Text = value.ToString("00", CultureInfo.InvariantCulture); } }
        public bool IsImage { get { return _imageMode && !_delayMode; } }
        public bool IsDelay { get { return _delayMode; } }
        public string DelayMilliseconds { get { return _delayText.Text; } }
        public bool ImageClearsScreen { get { return _imageMode && _imageEditor != null && _imageEditor.ClearScreen; } }

        public string BuildProtocolItem(bool clearBeforeAll, uint clearBeforeAllBackground)
        {
            string text = MainForm.ValidateProtocolText(_text.Text, true);
            string background = clearBeforeAll ? clearBeforeAllBackground.ToString("X8", CultureInfo.InvariantCulture) : ((ulong)_background.Value).ToString("X", CultureInfo.InvariantCulture);
            return "\"" + text + "\" " + _textSize.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _textBack.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _textFore.Value.ToString("X", CultureInfo.InvariantCulture) + " " + background + " " + _x.Value.ToString("X", CultureInfo.InvariantCulture) + " " + _y.Value.ToString("X", CultureInfo.InvariantCulture) + " " + (clearBeforeAll || _clear.Checked ? "1" : "0");
        }

        public PreviewTextItem BuildPreviewItem()
        {
            return new PreviewTextItem
            {
                Text = MainForm.ValidateProtocolText(_text.Text, true),
                TextSize = _textSize.Value,
                TextBackground = Color.FromArgb(unchecked((int)_textBack.Value)),
                TextForeground = Color.FromArgb(unchecked((int)_textFore.Value)),
                ScreenBackground = Color.FromArgb(unchecked((int)_background.Value)),
                X = _x.Value,
                Y = _y.Value,
                ClearScreen = _clear.Checked,
                VgaText = false
            };
        }

        public void LoadConfigurationItem(object configuration)
        {
            PreviewImageItem image = configuration as PreviewImageItem;
            string delay = configuration as string;
            SetImageMode(image != null);
            if (image != null) { _imageEditor.LoadPreviewItem(image); return; }
            if (delay != null) { SetDelayMode(true); _delayText.Text = delay; return; }
            PreviewTextItem item = (PreviewTextItem)configuration;
            _text.Text = item.Text;
            _textSize.Value = item.TextSize;
            _x.Value = item.X;
            _y.Value = item.Y;
            _textBack.Value = unchecked((uint)item.TextBackground.ToArgb());
            _textFore.Value = unchecked((uint)item.TextForeground.ToArgb());
            _background.Value = unchecked((uint)item.ScreenBackground.ToArgb());
            _clear.Checked = item.ClearScreen;
        }

        public List<string> BuildProtocolImageItems()
        {
            if (!_imageMode || _imageEditor == null) return new List<string>();
            return _imageEditor.BuildProtocolItems();
        }

        public PreviewImageItem BuildPreviewImageItem()
        {
            if (!_imageMode || _imageEditor == null) throw new InvalidOperationException("当前条目不是图片模式");
            return _imageEditor.BuildPreviewItem();
        }

        private void SetImageMode(bool imageMode)
        {
            _delayMode = false;
            _imageMode = imageMode;
            if (_imageMode && _imageEditor == null)
            {
                _imageEditor = new DisplayImageEditorPanel { Location = new Point(55, 68) };
                Controls.Add(_imageEditor);
            }
            _textLabel.Visible = !_imageMode;
            _text.Visible = !_imageMode;
            _textSize.Visible = !_imageMode;
            _x.Visible = !_imageMode;
            _y.Visible = !_imageMode;
            _clear.Visible = !_imageMode;
            _textBack.Visible = !_imageMode;
            _textFore.Visible = !_imageMode;
            _background.Visible = !_imageMode;
            _delayHint.Visible = false;
            _delayText.Visible = false;
            if (_imageEditor != null) _imageEditor.Visible = _imageMode;
            _delayToggle.Visible = true;
            _toggleMode.Text = _imageMode ? "转为文字" : "转为图片";
            _toggleMode.BaseColor = Ui.Accent;
            Height = _imageMode ? 660 : 236;
            LayoutRow();
        }

        private void SetDelayMode(bool delayMode)
        {
            _delayMode = delayMode;
            if (_delayMode) _imageMode = false;
            _textLabel.Visible = !_delayMode;
            _text.Visible = !_delayMode;
            _textSize.Visible = !_delayMode;
            _x.Visible = !_delayMode;
            _y.Visible = !_delayMode;
            _clear.Visible = !_delayMode;
            _textBack.Visible = !_delayMode;
            _textFore.Visible = !_delayMode;
            _background.Visible = !_delayMode;
            if (_imageEditor != null) _imageEditor.Visible = false;
            _delayHint.Visible = _delayMode;
            _delayText.Visible = _delayMode;
            _delayToggle.Visible = !_delayMode;
            _toggleMode.Text = _delayMode ? "转为文字" : (_imageMode ? "转为文字" : "转为图片");
            _toggleMode.BaseColor = Ui.Accent;
            Height = _delayMode ? 112 : (_imageMode ? 660 : 236);
            LayoutRow();
        }

        private void LayoutRow()
        {
            _remove.Location = new Point(Math.Max(0, Width - _remove.Width - 9), 31);
            _toggleMode.Location = new Point(Math.Max(0, _remove.Left - _toggleMode.Width - 8), 31);
            _delayToggle.Location = new Point(_toggleMode.Left, _toggleMode.Bottom + 8);
            _text.Width = Math.Max(250, _toggleMode.Left - _text.Left - 8);
            _delayText.Width = Math.Max(250, _toggleMode.Left - _delayText.Left - 8);
            if (_imageEditor != null) _imageEditor.Width = Math.Max(500, Width - 110);
            int available = Width - 110;
            if (available > 850)
            {
                int gap = Math.Max(8, (available - 795) / 2);
                _textBack.Left = 55;
                _textFore.Left = 55 + 265 + gap;
                _background.Left = _textFore.Left + 265 + gap;
            }
            _toggleMode.BringToFront();
            _delayToggle.BringToFront();
            _remove.BringToFront();
            _textBack.BringToFront();
            _textFore.BringToFront();
            _background.BringToFront();
        }
    }
}
