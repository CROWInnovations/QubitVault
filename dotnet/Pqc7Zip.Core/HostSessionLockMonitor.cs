using System.Runtime.InteropServices;

namespace Pqc7Zip.Core;

/// <summary>
/// Zero-dependency OS Session-Lock (Win+L) / Power-Suspend (Sleep/Hibernate) & User-Idle Detector.
/// - On Windows, runs a single invisible top-level message pump registered with WTSRegisterSessionNotification
///   so WTS_SESSION_LOCK (0x7) and WM_POWERBROADCAST / PBT_APMSUSPEND (0x4) fire immediately with zero UAC false positives.
/// - Provides wrap-safe 32-bit unsigned GetLastInputInfo idle-seconds measurement for optional idle auto-lock timers.
/// </summary>
public static class HostSessionLockMonitor
{
    public static event Action<string>? SessionLockedOrSuspending;

    private static int _started;

    public static void EnsureStarted()
    {
        if (!OperatingSystem.IsWindows())
            return;
        if (Interlocked.Exchange(ref _started, 1) != 0)
            return;

        var thread = new Thread(RunWin32SessionPump)
        {
            IsBackground = true,
            Name = "QubitVaultSessionLockPump",
        };
        thread.Start();
    }

    public static void SimulateLockSignalForTests(string reason = "SimulatedSessionLock") =>
        SessionLockedOrSuspending?.Invoke(reason);

    public static double GetUserIdleSeconds()
    {
        if (!OperatingSystem.IsWindows())
            return 0.0;
        try
        {
            var lii = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
            if (!GetLastInputInfo(ref lii))
                return 0.0;
            uint nowTicks = unchecked((uint)Environment.TickCount);
            uint elapsedMs = unchecked(nowTicks - lii.dwTime);
            return elapsedMs / 1000.0;
        }
        catch
        {
            return 0.0;
        }
    }

    private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    private static WndProcDelegate? _pinnedWndProc;

    private const uint WM_POWERBROADCAST = 0x0218;
    private const int PBT_APMSUSPEND = 0x0004;
    private const uint WM_WTSSESSION_CHANGE = 0x02B1;
    private const int WTS_SESSION_LOCK = 0x7;
    private const int WTS_SESSION_LOGOFF = 0x6;
    private const int NOTIFY_FOR_THIS_SESSION = 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int pt_x;
        public int pt_y;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW(ref WNDCLASSEXW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowExW(
        uint dwExStyle,
        string lpClassName,
        string lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        IntPtr hWndParent,
        IntPtr hMenu,
        IntPtr hInstance,
        IntPtr lpParam);

    [DllImport("user32.dll")]
    private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessageW(ref MSG lpMsg);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int dwFlags);

    private static void RunWin32SessionPump()
    {
        try
        {
            _pinnedWndProc = SessionWndProc;
            IntPtr hInst = GetModuleHandleW(null);
            string clsName = $"QubitVaultSessionMonitor_{Environment.ProcessId}";
            var wc = new WNDCLASSEXW
            {
                cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
                lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_pinnedWndProc),
                hInstance = hInst,
                lpszClassName = clsName,
            };
            if (RegisterClassExW(ref wc) == 0)
                return;

            const uint WS_POPUP = 0x80000000u;
            const uint WS_EX_TOOLWINDOW = 0x00000080u;
            IntPtr hwnd = CreateWindowExW(WS_EX_TOOLWINDOW, clsName, "", WS_POPUP, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, hInst, IntPtr.Zero);
            if (hwnd == IntPtr.Zero)
                return;

            _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);

            while (GetMessageW(out MSG msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }
        }
        catch
        {
            // Headless / sandbox environment without interactive Win32 desktop station
        }
    }

    private static IntPtr SessionWndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (msg == WM_WTSSESSION_CHANGE)
            {
                int code = wParam.ToInt32();
                if (code is WTS_SESSION_LOCK or WTS_SESSION_LOGOFF)
                    SessionLockedOrSuspending?.Invoke("WorkstationLock");
            }
            else if (msg == WM_POWERBROADCAST)
            {
                int pbt = wParam.ToInt32();
                if (pbt == PBT_APMSUSPEND)
                    SessionLockedOrSuspending?.Invoke("SystemSleep");
            }
        }
        catch { }
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
}
