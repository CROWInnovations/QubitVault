using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Microsoft.Win32;
using Pqc7Zip.Core;

namespace Pqc7Zip.App;

public sealed class FortressAvaloniaApp : Application
{
    public static string LaunchMode { get; set; } = "suite";
    public static string? TargetVaultPath { get; set; }
    public static string? TargetAppVaultId { get; set; }
    public static string? ShellActionFlag { get; set; }
    public static string? ShellTargetPath { get; set; }
    public static IReadOnlyList<string> ShellTargetPaths { get; set; } = [];

    public override void Initialize()
    {
        Styles.Add(new FluentTheme());
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.ShutdownMode = Avalonia.Controls.ShutdownMode.OnMainWindowClose;
            IReadOnlyList<string> targets = ShellTargetPaths.Count > 0
                ? ShellTargetPaths
                : (!string.IsNullOrEmpty(ShellTargetPath) ? [ShellTargetPath] : []);

            if (LaunchMode == "app-vault-launch" && !string.IsNullOrWhiteSpace(TargetAppVaultId))
            {
                desktop.MainWindow = new AppVaultLauncherWindow(TargetAppVaultId);
            }
            else if (LaunchMode == "app-vault-unvault" && !string.IsNullOrWhiteSpace(TargetAppVaultId))
            {
                desktop.MainWindow = new AppVaultLauncherWindow(TargetAppVaultId, startInUnvaultMode: true);
            }
            else if (LaunchMode == "vault-login" && !string.IsNullOrWhiteSpace(TargetVaultPath))
            {
                desktop.MainWindow = new VaultLoginWindow(TargetVaultPath);
            }
            else if (!string.IsNullOrEmpty(ShellActionFlag) && targets.Count > 0)
            {
                desktop.MainWindow = ShellActionFlag switch
                {
                    "--quick-qz"       => new QuickShellWindow(QuickShellAction.QuickSealQz, targets),
                    "--quick-zip"      => new QuickShellWindow(QuickShellAction.QuickCreateZip, targets),
                    "--extract-here"   => new QuickShellWindow(QuickShellAction.ExtractHere, targets),
                    "--extract-subdir" => new QuickShellWindow(QuickShellAction.ExtractToSubfolder, targets),
                    "--test-archive"   => new QuickShellWindow(QuickShellAction.TestArchive, targets),
                    "--hash-file"      => new QuickShellWindow(QuickShellAction.ComputePqcHash, targets[0]),
                    "--usb-target" when targets.Count == 1 && Directory.Exists(Path.Combine(targets[0], ".pqc_usb_vault"))
                                       => new VaultLoginWindow(targets[0]),
                    _                  => CreatePreconfiguredMainWindow(ShellActionFlag, targets),
                };
            }
            else
            {
                desktop.MainWindow = new MainWindow();
            }
        }
        base.OnFrameworkInitializationCompleted();
    }

    private static MainWindow CreatePreconfiguredMainWindow(string flag, IReadOnlyList<string> paths)
    {
        var mw = new MainWindow();
        mw.ConfigureStartupActions(flag, paths);
        return mw;
    }
}

public static class Program
{
    public const string VersionString = "2.6.3";
    public const string BannerLine = "QZip v2.6.3 (Qubit Vault · qz) · Post-Quantum 7-Zip, App Vault & Multi-USB Vault (CROW Innovations · https://crowinnovations.com)";

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(int dwProcessId);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SetCurrentProcessExplicitAppUserModelID(string AppID);

    private static readonly string[] GuiActionFlags =
    [
        "--add-dialog", "--quick-qz", "--quick-zip", "--open-archive",
        "--extract-dialog", "--extract-here", "--extract-subdir",
        "--test-archive", "--hash-file", "--usb-target", "--wipe-drive",
        "--app-vault-setup", "--app-vault-unvault",
    ];

    public static (string LaunchMode, string? TargetVaultPath) DetectStartupModeForDirectory(string exeDirectory, string[] args)
    {
        if (args.Length == 0)
        {
            string hdr = Path.Combine(exeDirectory, UsbVaultEngine.VaultDirName, "vault_header.json");
            if (File.Exists(hdr))
                return ("vault-login", exeDirectory);
        }
        return ("suite", null);
    }

    private static string ResolveSelfExecutableDirectory()
    {
        string? proc = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(proc))
        {
            string? dir = Path.GetDirectoryName(proc);
            if (!string.IsNullOrEmpty(dir)) return dir;
        }
        return AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    private static void EnsureCliConsoleAttached()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            if (!Console.IsOutputRedirected && !Console.IsErrorRedirected)
            {
                if (AttachConsole(-1))
                {
                    var stdOut = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true };
                    var stdErr = new StreamWriter(Console.OpenStandardError()) { AutoFlush = true };
                    Console.SetOut(stdOut);
                    Console.SetError(stdErr);
                }
            }
        }
        catch { /* headless / non-console parent */ }
    }

    private static bool IsHeadlessLinuxWithoutDisplay() =>
        OperatingSystem.IsLinux() &&
        string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("DISPLAY")) &&
        string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY"));

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0].Equals("--watch-usb", StringComparison.OrdinalIgnoreCase))
            return RunUsbInsertionAutoLauncher();

        if (args.Length >= 2 && args[0].Equals("--elevated-wipe-worker", StringComparison.OrdinalIgnoreCase))
            return CounterForensicCleaner.RunElevatedWipeWorkerCli(args[1..]);

        if (args.Length == 0)
        {
            if (IsHeadlessLinuxWithoutDisplay())
            {
                Console.Error.WriteLine(BannerLine);
                Console.Error.WriteLine("No X11 or Wayland display detected. Run 'qz --help' for full CLI & Multi-USB Vault commands.");
                return 1;
            }
            var (autoMode, autoVault) = DetectStartupModeForDirectory(ResolveSelfExecutableDirectory(), args);
            FortressAvaloniaApp.LaunchMode = autoMode;
            FortressAvaloniaApp.TargetVaultPath = autoVault;
            FortressAvaloniaApp.ShellActionFlag = null;
            FortressAvaloniaApp.ShellTargetPath = null;
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }

        if (args[0].Equals("gui", StringComparison.OrdinalIgnoreCase))
        {
            if (IsHeadlessLinuxWithoutDisplay())
            {
                Console.Error.WriteLine("Cannot launch desktop GUI: no X11 or Wayland display detected. Use 'qz --help' for CLI mode.");
                return 1;
            }
            ParseGuiArgs(args);

            // If a vaulted application shortcut ("QubitVault.exe" gui --app-vault "<vaultId>") is clicked while that
            // application is ALREADY unlocked and running, immediately focus/restore the running app window (or wake it
            // from the Windows System Tray) and exit 0 in < 25 ms — NEVER lock the running app or ask to unlock again!
            if (FortressAvaloniaApp.LaunchMode == "app-vault-launch" &&
                !string.IsNullOrWhiteSpace(FortressAvaloniaApp.TargetAppVaultId))
            {
                if (AppVaultEngine.TryFocusOrActivateAlreadyRunningAppVault(FortressAvaloniaApp.TargetAppVaultId))
                    return 0;

                if (OperatingSystem.IsWindows())
                {
                    try { _ = SetCurrentProcessExplicitAppUserModelID($"CROW.QZip.AppVault.{FortressAvaloniaApp.TargetAppVaultId}"); }
                    catch { }
                }
            }

            // When a user highlights multiple folders/files in Windows Explorer (or a Linux file manager invoking '%f' once per item),
            // multiple processes spawn within milliseconds. Coalesce all N single-target invocations into ONE batch window
            // BEFORE initializing Avalonia (while '%F' / '"$@"' multi-arg invocations open immediately with 0 ms wait)!
            if (!string.IsNullOrEmpty(FortressAvaloniaApp.ShellActionFlag) &&
                FortressAvaloniaApp.ShellTargetPaths.Count == 1 &&
                IsBatchableExplorerActionFlag(FortressAvaloniaApp.ShellActionFlag))
            {
                var (isLeader, mergedPaths) = CoalesceConcurrentExplorerTargets(
                    FortressAvaloniaApp.ShellActionFlag,
                    FortressAvaloniaApp.ShellTargetPaths);
                if (!isLeader)
                    return 0;

                FortressAvaloniaApp.ShellTargetPaths = mergedPaths;
                FortressAvaloniaApp.ShellTargetPath = mergedPaths[0];
            }

            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }

        EnsureCliConsoleAttached();
        try
        {
            return RunCli(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    /// <summary>
    /// Built-in zero-console native C# background USB insertion watcher (zero PowerShell / .bat files).
    /// Automatically detects when 1 or N encrypted QUBIT VAULT USB drives are plugged into ANY USB ports,
    /// deduplicates multi-USB RAID-0 arrays by array_uuid, and opens ONLY the 3D Vault Login Gate.
    /// </summary>
    private static int RunUsbInsertionAutoLauncher()
    {
        string watcherMutexName = OperatingSystem.IsWindows()
            ? @"Local\QubitVaultUsbAutoWatcher_v2"
            : "QubitVaultUsbAutoWatcher_v2";
        using var mutex = new Mutex(true, watcherMutexName, out bool isSingleInstance);
        if (!isSingleInstance)
            return 0;

        string selfExe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "QubitVault.exe" : "qz");
        string sysRoot = OperatingSystem.IsWindows()
            ? ((Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\') + "\\")
            : "/";
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var activeArrays = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        while (true)
        {
            try
            {
                if (CounterForensicCleaner.IsElevatedWipeActiveOnHost())
                {
                    Thread.Sleep(2000);
                    continue;
                }
                var currentlyPresent = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (!d.IsReady) continue;
                        string root = d.RootDirectory.FullName;
                        if (cmp.Equals(root, sysRoot)) continue;
                        string hdrPath = Path.Combine(root, UsbVaultEngine.VaultDirName, "vault_header.json");
                        if (!File.Exists(hdrPath)) continue;

                        string arrayKey = root;
                        try
                        {
                            var hdr = JsonNode.Parse(File.ReadAllText(hdrPath))?.AsObject();
                            string? id = hdr?["array_uuid"]?.GetValue<string>();
                            if (!string.IsNullOrWhiteSpace(id)) arrayKey = id;
                        }
                        catch { /* fallback to root */ }

                        currentlyPresent.Add(arrayKey);
                        if (activeArrays.Add(arrayKey) && File.Exists(selfExe))
                        {
                            var psi = new ProcessStartInfo(selfExe)
                            {
                                UseShellExecute = false,
                                CreateNoWindow = true,
                            };
                            psi.ArgumentList.Add("gui");
                            psi.ArgumentList.Add("--mode");
                            psi.ArgumentList.Add("vault-login");
                            psi.ArgumentList.Add("--vault");
                            psi.ArgumentList.Add(root);
                            Process.Start(psi);
                        }
                    }
                    catch { /* drive detached mid-poll */ }
                }
                activeArrays.IntersectWith(currentlyPresent);
            }
            catch { /* keep watcher alive */ }
            Thread.Sleep(2000);
        }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<FortressAvaloniaApp>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();

    private static bool IsBatchableExplorerActionFlag(string flag) =>
        flag is "--quick-qz" or "--add-dialog" or "--quick-zip" or "--extract-here" or "--extract-subdir" or "--test-archive" or "--extract-dialog";

    public static void ParseGuiArgs(string[] args)
    {
        FortressAvaloniaApp.LaunchMode = "suite";
        FortressAvaloniaApp.TargetVaultPath = null;
        FortressAvaloniaApp.TargetAppVaultId = null;
        FortressAvaloniaApp.ShellActionFlag = null;
        FortressAvaloniaApp.ShellTargetPath = null;
        var targets = new List<string>();

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "gui" && i == 0)
                continue;
            if (args[i] == "--mode" && i + 1 < args.Length)
                FortressAvaloniaApp.LaunchMode = args[++i];
            else if (args[i] == "--vault" && i + 1 < args.Length)
                FortressAvaloniaApp.TargetVaultPath = ValidateCliPath(args[++i], "--vault");
            else if (args[i].Equals("--app-vault", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                string rawVid = args[++i].Trim().Trim('"').Trim();
                if (!Regex.IsMatch(rawVid, @"^[A-Za-z0-9_-]{1,64}$"))
                    throw new ArgumentException($"Invalid App Vault ID: {rawVid}");
                FortressAvaloniaApp.LaunchMode = "app-vault-launch";
                FortressAvaloniaApp.TargetAppVaultId = rawVid;
            }
            else if (GuiActionFlags.Contains(args[i], StringComparer.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                string flag = args[i].ToLowerInvariant();
                FortressAvaloniaApp.ShellActionFlag = flag;
                while (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    targets.Add(Path.GetFullPath(ValidateCliPath(args[++i], flag)));
                }
            }
        }

        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var dedup = targets.Distinct(cmp).ToList();
        FortressAvaloniaApp.ShellTargetPaths = dedup;
        FortressAvaloniaApp.ShellTargetPath = dedup.Count > 0 ? dedup[0] : null;

        // Smart shortcut recognition:
        // - If user right-clicks a vaulted shortcut -> "Unvault Application from QZip..." (--app-vault-unvault <path>),
        //   OR accidentally clicks "Lock Application in QZip..." (--app-vault-setup <path>) on an ALREADY-vaulted shortcut,
        //   extract <vaultId> directly and open the authenticated Unvault & Restore popup!
        if (dedup.Count == 1 &&
            (FortressAvaloniaApp.ShellActionFlag == "--app-vault-unvault" ||
             FortressAvaloniaApp.ShellActionFlag == "--app-vault-setup"))
        {
            string? existingVid = AppVaultEngine.TryExtractVaultIdFromShortcut(dedup[0]);
            if (!string.IsNullOrWhiteSpace(existingVid))
            {
                FortressAvaloniaApp.LaunchMode = "app-vault-unvault";
                FortressAvaloniaApp.TargetAppVaultId = existingVid;
                FortressAvaloniaApp.ShellActionFlag = null;
                FortressAvaloniaApp.ShellTargetPaths = [];
                FortressAvaloniaApp.ShellTargetPath = null;
            }
            else if (FortressAvaloniaApp.ShellActionFlag == "--app-vault-unvault")
            {
                // Not a vaulted shortcut — route cleanly to the App vault tab in MainWindow
                FortressAvaloniaApp.ShellActionFlag = "--app-vault-setup";
            }
        }
    }

    /// <summary>
    /// Lock-free atomic inbox + Local\ per-user leader mutex coalescer for concurrent Windows Explorer "%1" invocations.
    /// Every process writes its target(s) atomically into %LOCALAPPDATA%\QubitVault\shell_batch_inbox\&lt;action&gt; FIRST,
    /// then contends non-blockingly for the leader mutex:
    ///   - Followers exit immediately (IsLeader = false) in &lt; 5 ms with zero UI windows.
    ///   - The single Leader waits for a brief quiet window after the last arrival, drains all sibling items
    ///     (including a post-release re-acquire straggler check so 0 items can ever slip between sweep and unlock),
    ///     and opens ONE unified batch popup / main window!
    /// </summary>
    public static (bool IsLeader, IReadOnlyList<string> MergedTargets) CoalesceConcurrentExplorerTargets(
        string actionFlag,
        IReadOnlyList<string> localTargets,
        string? inboxRootOverride = null,
        int quietWindowMs = 175)
    {
        if (localTargets is null || localTargets.Count == 0)
            return (true, []);

        string actionKey = Regex.Replace((actionFlag ?? "quick-qz").Trim().TrimStart('-').ToLowerInvariant(), @"[^a-z0-9_-]", "");
        if (string.IsNullOrEmpty(actionKey)) actionKey = "batch";

        string rootBase = !string.IsNullOrWhiteSpace(inboxRootOverride)
            ? Path.GetFullPath(inboxRootOverride)
            : Path.Combine(CrossPlatformAuth.DefaultUserStateDir, "shell_batch_inbox");
        string inboxDir = Path.Combine(rootBase, actionKey);
        Directory.CreateDirectory(inboxDir);

        // Step 1: Atomically drop our validated path(s) BEFORE testing the leader mutex!
        string stageFile = Path.Combine(inboxDir, $".stage_{Guid.NewGuid():N}.tmp");
        string finalItemFile = Path.Combine(inboxDir, $"item_{DateTime.UtcNow.Ticks:D20}_{Guid.NewGuid():N}.txt");
        File.WriteAllLines(stageFile, localTargets, Encoding.UTF8);
        File.Move(stageFile, finalItemFile, overwrite: true);

        string dirHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(inboxDir.ToLowerInvariant())))[..12];
        string mutexPrefix = OperatingSystem.IsWindows() ? @"Local\" : "";
        string mutexName = $"{mutexPrefix}QubitVault_ShellBatch_{actionKey}_{dirHash}";

        using var mutex = new Mutex(false, mutexName);
        bool isLeader;
        try
        {
            isLeader = mutex.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            isLeader = true;
        }

        if (!isLeader)
            return (false, []);

        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var seen = new HashSet<string>(cmp);
        var ordered = new List<string>();
        int clampedQuietMs = Math.Clamp(quietWindowMs, 30, 1000);
        const int maxTotalWaitMs = 2500;

        try
        {
            var totalSw = Stopwatch.StartNew();
            while (totalSw.ElapsedMilliseconds < maxTotalWaitMs)
            {
                Thread.Sleep(Math.Min(45, clampedQuietMs));
                if (totalSw.ElapsedMilliseconds < clampedQuietMs)
                    continue;

                DateTime newestWriteUtc = DateTime.MinValue;
                try
                {
                    foreach (string f in Directory.EnumerateFiles(inboxDir, "item_*.txt"))
                    {
                        try
                        {
                            DateTime wt = File.GetLastWriteTimeUtc(f);
                            if (wt > newestWriteUtc) newestWriteUtc = wt;
                        }
                        catch { }
                    }
                }
                catch { }

                if (newestWriteUtc == DateTime.MinValue ||
                    (DateTime.UtcNow - newestWriteUtc).TotalMilliseconds >= clampedQuietMs)
                {
                    break;
                }
            }

            DrainShellBatchInbox(inboxDir, seen, ordered);
        }
        finally
        {
            try { mutex.ReleaseMutex(); } catch { }
        }

        // Post-release straggler guard: if a follower wrote its item 1 microsecond before ReleaseMutex() and exited,
        // and no new batch leader has started yet, re-acquire briefly and drain it so 0 items are ever stranded!
        bool reacquired = false;
        try
        {
            reacquired = mutex.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            reacquired = true;
        }
        if (reacquired)
        {
            try
            {
                DrainShellBatchInbox(inboxDir, seen, ordered);
            }
            finally
            {
                try { mutex.ReleaseMutex(); } catch { }
            }
        }

        foreach (string own in localTargets)
        {
            string fullOwn = Path.GetFullPath(own);
            if (seen.Add(fullOwn))
                ordered.Add(fullOwn);
        }

        return (true, ordered);
    }

    private static void DrainShellBatchInbox(string inboxDir, HashSet<string> seen, List<string> ordered)
    {
        DateTime staleCutoffUtc = DateTime.UtcNow.AddSeconds(-30);
        List<string> itemFiles;
        try
        {
            itemFiles = Directory.EnumerateFiles(inboxDir, "item_*.txt")
                .OrderBy(p => Path.GetFileName(p), StringComparer.Ordinal)
                .ToList();
        }
        catch
        {
            return;
        }

        foreach (string itemFile in itemFiles)
        {
            try
            {
                var fi = new FileInfo(itemFile);
                if (!fi.Exists) continue;
                if ((fi.Attributes & FileAttributes.ReparsePoint) != 0 || fi.LastWriteTimeUtc < staleCutoffUtc || fi.Length > 256 * 1024)
                {
                    try { File.Delete(itemFile); } catch { }
                    continue;
                }

                string[] lines = File.ReadAllLines(itemFile, Encoding.UTF8);
                try { File.Delete(itemFile); } catch { }

                foreach (string rawLine in lines)
                {
                    if (string.IsNullOrWhiteSpace(rawLine)) continue;
                    string valid = Path.GetFullPath(ValidateCliPath(rawLine, "batch-item"));
                    if ((File.Exists(valid) || Directory.Exists(valid)) && seen.Add(valid))
                        ordered.Add(valid);
                }
            }
            catch { /* concurrent writer or already drained */ }
        }

        // Clean up any orphaned .stage_*.tmp older than 30 seconds
        try
        {
            foreach (string st in Directory.EnumerateFiles(inboxDir, ".stage_*.tmp"))
            {
                try
                {
                    if (File.GetLastWriteTimeUtc(st) < staleCutoffUtc)
                        File.Delete(st);
                }
                catch { }
            }
        }
        catch { }
    }

    public static string ValidateCliPath(string raw, string flagName)
    {
        // Strip surrounding spaces and any trailing '"' produced if Windows Explorer expands "%1" for a drive root ("I:\")
        string s = (raw ?? "").Trim().Trim('"').Trim();
        if (OperatingSystem.IsWindows() && s.Length == 2 && char.IsLetter(s[0]) && s[1] == ':')
            s += "\\";
        if (s.Length is < 1 or > 1024 || s.StartsWith('-') || s.Contains('\0'))
            throw new ArgumentException($"Blocked unsafe or invalid path in {flagName}: {raw}");
        return s;
    }

    public static int RunCli(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch { }
        string cmd = args[0].ToLowerInvariant();

        if (cmd is "--version" or "-v" or "version")
        {
            Console.WriteLine(BannerLine);
            return 0;
        }

        if (cmd is "--help" or "-h" or "help" or "-?")
        {
            PrintFullHelp();
            return 0;
        }

        // -----------------------------------------------------------------
        // 1. Classic 7-Zip Single/Short Verb Commands (a, b, d, e, h, i, l, rn, t, u, x)
        //    Works identically on Windows (qz.exe) and Linux/macOS (qz)!
        // -----------------------------------------------------------------
        if (cmd is "a" or "u" or "x" or "e" or "l" or "t" or "d" or "rn" or "h" or "b" or "i")
            return RunClassic7ZipStyleCli(cmd, args[1..]);

        // -----------------------------------------------------------------
        // 2. Built-in Self-Install / Uninstall & Shell Integration (Zero .sh/.bat/.cmd Scripts!)
        // -----------------------------------------------------------------
        if (cmd is "install" or "--install")
        {
            bool sysScope = HasFlag(args, "--system") || string.Equals(GetOpt(args, "--scope", "user"), "system", StringComparison.OrdinalIgnoreCase);
            string? selfPath = Environment.ProcessPath;
            string installDir = OperatingSystem.IsWindows()
                ? (sysScope
                    ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "QubitVault")
                    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "QubitVault"))
                : (sysScope
                    ? "/opt/qubit-vault"
                    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share", "qubit-vault"));
            Directory.CreateDirectory(installDir);
            string dstBin = Path.Combine(installDir, OperatingSystem.IsWindows() ? "QubitVault.exe" : "qz");
            if (!string.IsNullOrEmpty(selfPath) && File.Exists(selfPath) && !string.Equals(Path.GetFullPath(selfPath), Path.GetFullPath(dstBin), StringComparison.OrdinalIgnoreCase))
            {
                File.Copy(selfPath, dstBin, overwrite: true);
                if (OperatingSystem.IsWindows())
                {
                    string qzAlias = Path.Combine(installDir, "qz.exe");
                    try
                    {
                        File.Copy(dstBin, qzAlias, overwrite: true);
                        using var fs = new FileStream(qzAlias, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                        if (fs.Length >= 512)
                        {
                            Span<byte> b4 = stackalloc byte[4];
                            fs.Seek(0x3C, SeekOrigin.Begin);
                            if (fs.Read(b4) == 4)
                            {
                                int peOff = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(b4);
                                if (peOff >= 64 && peOff <= fs.Length - 160)
                                {
                                    fs.Seek(peOff + 0x58, SeekOrigin.Begin);
                                    fs.Write([0, 0, 0, 0]);
                                    fs.Seek(peOff + 0x5C, SeekOrigin.Begin);
                                    fs.Write([3, 0]); // IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
                                }
                            }
                        }
                    }
                    catch { }
                }
                else
                {
                    try
                    {
                        File.SetUnixFileMode(dstBin,
                            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
                    }
                    catch { }
                }
            }
            var st = ShellIntegration.InstallContextMenuAndAssociations(installDir, addCliToUserPath: true, iconPngBytes: BrandAssets.GetCrowEmblemPngBytes(), systemWide: sysScope);
            Console.WriteLine(JsonSerializer.Serialize(st, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (cmd is "uninstall" or "--uninstall")
        {
            bool sysScope = HasFlag(args, "--system") || string.Equals(GetOpt(args, "--scope", "user"), "system", StringComparison.OrdinalIgnoreCase) || ShellIntegration.IsCurrentProcessElevated();
            var st = ShellIntegration.UninstallContextMenuAndAssociations(removeCliFromUserPath: true, systemWide: sysScope);
            if (OperatingSystem.IsWindows())
            {
                try { Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\QubitVault", false); } catch { }
                if (sysScope)
                {
                    try { Registry.LocalMachine.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\QubitVault", false); } catch { }
                    try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "QUBIT VAULT (QZip).lnk")); } catch { }
                    try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "QUBIT VAULT (QZip).lnk")); } catch { }
                }
                try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "QUBIT VAULT (QZip).lnk")); } catch { }
                try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Uninstall QUBIT VAULT.lnk")); } catch { }
                try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "QUBIT VAULT (QZip).lnk")); } catch { }
            }
            Console.WriteLine("QUBIT VAULT shell menus, file associations, shortcuts, and PATH entries removed.");
            Console.WriteLine(JsonSerializer.Serialize(st, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (cmd == "context-menu")
        {
            bool install = HasFlag(args, "--install");
            bool uninstall = HasFlag(args, "--uninstall");
            if (!install && !uninstall && !HasFlag(args, "--status"))
                throw new ArgumentException("Specify --install, --uninstall, or --status.");

            string? dirOverride = GetOpt(args, "--install-dir", "");
            if (string.IsNullOrWhiteSpace(dirOverride)) dirOverride = null;
            bool sysScope = HasFlag(args, "--system") || string.Equals(GetOpt(args, "--scope", "user"), "system", StringComparison.OrdinalIgnoreCase);

            ShellIntegrationStatus st = install
                ? ShellIntegration.InstallContextMenuAndAssociations(dirOverride, addCliToUserPath: !HasFlag(args, "--no-path"), iconPngBytes: BrandAssets.GetCrowEmblemPngBytes(), systemWide: sysScope)
                : (uninstall
                    ? ShellIntegration.UninstallContextMenuAndAssociations(dirOverride, removeCliFromUserPath: HasFlag(args, "--remove-path"), systemWide: sysScope)
                    : ShellIntegration.GetStatus(dirOverride));

            Console.WriteLine(JsonSerializer.Serialize(st, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        // -----------------------------------------------------------------
        // 3. Extended QUBIT VAULT Commands (keygen, compress, extract, repair-parity, usb-init, usb-scan)
        // -----------------------------------------------------------------
        if (cmd == "usb-scan")
        {
            var rep = UsbVaultEngine.ScanUsbStorage(includeUnmountedDiskHints: true);
            Console.WriteLine(JsonSerializer.Serialize(rep, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (cmd == "keygen")
        {
            string kind = GetOpt(args, "--kind", "KEM").ToUpperInvariant();
            string profile = GetOpt(args, "--profile", kind == "KEM" ? "P384-MLKEM1024" : "MLDSA87-ECDSAP384");
            string outPrefix = ValidateCliPath(GetRequiredOpt(args, "--out-prefix"), "--out-prefix");

            var (pub, priv) = kind == "KEM"
                ? CryptoEngine.GenerateHybridKemKeypair(profile)
                : CryptoEngine.GenerateSignatureKeypair(profile);

            CodecsAndVolumes.AtomicWrite(outPrefix + ".pub.json", Encoding.UTF8.GetBytes(pub.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));
            CodecsAndVolumes.AtomicWrite(outPrefix + ".priv.json", Encoding.UTF8.GetBytes(priv.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));
            Console.WriteLine(new JsonObject { ["key_id"] = pub["key_id"]?.DeepClone(), ["profile"] = profile, ["pub"] = outPrefix + ".pub.json" }.ToJsonString());
            return 0;
        }

        if (cmd == "compress")
        {
            var inputs = GetMultiOpt(args, "-i", "--inputs").Select(x => ValidateCliPath(x, "--inputs")).ToList();
            string output = ValidateCliPath(GetRequiredOpt(args, "-o", "--output"), "--output");
            string codec = GetOpt(args, "--codec", "ZSTD");
            int level = int.Parse(GetOpt(args, "--level", "6"));
            string aead = GetOpt(args, "--aead", "CASCADE-AES256GCM-CHACHA20");
            string pwEnv = GetOpt(args, "--passphrase-env", "");
            string? pw = string.IsNullOrEmpty(pwEnv) ? null : Environment.GetEnvironmentVariable(pwEnv);
            string recPubPath = GetOpt(args, "--recipient-pub", "");
            string sigPrivPath = GetOpt(args, "--signer-priv", "");
            bool hwLock = HasFlag(args, "--hardware-lock");
            bool parity = HasFlag(args, "--parity");
            double splitMb = double.Parse(GetOpt(args, "--split-mb", "0"));

            JsonObject? recPub = string.IsNullOrEmpty(recPubPath) ? null : JsonNode.Parse(File.ReadAllText(ValidateCliPath(recPubPath, "--recipient-pub")))!.AsObject();
            JsonObject? sigPriv = string.IsNullOrEmpty(sigPrivPath) ? null : JsonNode.Parse(File.ReadAllText(ValidateCliPath(sigPrivPath, "--signer-priv")))!.AsObject();
            JsonObject? hwPub = hwLock ? CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject() : null;

            var res = CodecsAndVolumes.CreatePqc7zArchive(
                inputs, output, codec, level,
                new ArchiveSecurityOptions
                {
                    AeadProfile = aead,
                    Passphrase = pw,
                    RecipientKemPub = recPub,
                    SignerPriv = sigPriv,
                    HardwareKemPub = hwPub,
                },
                splitMb > 0 ? (long)(splitMb * 1024 * 1024) : 0,
                parity);

            Console.WriteLine(JsonSerializer.Serialize(res, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (cmd == "extract")
        {
            string input = ValidateCliPath(GetRequiredOpt(args, "-i", "--input"), "--input");
            string output = ValidateCliPath(GetRequiredOpt(args, "-o", "--output"), "--output");
            string pwEnv = GetOpt(args, "--passphrase-env", "");
            string? pw = string.IsNullOrEmpty(pwEnv) ? null : Environment.GetEnvironmentVariable(pwEnv);
            string recPrivPath = GetOpt(args, "--recipient-priv", "");
            string sigPubPath = GetOpt(args, "--trusted-signer-pub", "");
            bool listOnly = HasFlag(args, "--list-only");

            JsonObject? recPriv = string.IsNullOrEmpty(recPrivPath) ? null : JsonNode.Parse(File.ReadAllText(ValidateCliPath(recPrivPath, "--recipient-priv")))!.AsObject();
            JsonObject? sigPub = string.IsNullOrEmpty(sigPubPath) ? null : JsonNode.Parse(File.ReadAllText(ValidateCliPath(sigPubPath, "--trusted-signer-pub")))!.AsObject();
            JsonObject? hwPriv = null;
            try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }

            var res = CodecsAndVolumes.ExtractPqc7zArchive(input, output, pw, recPriv, hwPriv, trustedSignerPub: sigPub, listOnly: listOnly);
            Console.WriteLine(new JsonObject
            {
                ["extracted_count"] = res.ExtractedFiles.Count,
                ["security_audit"] = res.SecurityAudit,
            }.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (cmd == "repair-parity")
        {
            string input = ValidateCliPath(GetRequiredOpt(args, "-i", "--input"), "--input");
            string par = GetOpt(args, "-p", "");
            string parPath = string.IsNullOrEmpty(par) ? input + ".par" : ValidateCliPath(par, "--parity");
            long fixedLen = CodecsAndVolumes.RepairFileWithParityOnDisk(input, parPath);
            Console.WriteLine(new JsonObject { ["repaired_archive"] = input, ["bytes"] = fixedLen }.ToJsonString());
            return 0;
        }

        if (cmd == "shred")
        {
            var inputs = GetMultiOpt(args, "-i", "--inputs").Select(x => ValidateCliPath(x, "--inputs")).ToList();
            var std = CounterForensicCleaner.ParseStandardCli(GetOpt(args, "--standard", "DOD-3PASS"));
            bool verify = !HasFlag(args, "--no-verify");
            bool scrubAds = !HasFlag(args, "--no-ads");
            var rep = CounterForensicCleaner.ShredTargets(inputs, std, verifyFinalPass: verify, scrubNtfsAds: scrubAds);
            Console.WriteLine(rep.SummaryText);
            return 0;
        }

        if (cmd is "wipe-free-space" or "wipe-drive")
        {
            string target = ValidateCliPath(GetRequiredOpt(args, "--target", "--drive"), "--target");
            var std = CounterForensicCleaner.ParseStandardCli(GetOpt(args, "--standard", "DOD-3PASS"));
            var mode = cmd == "wipe-drive" && HasFlag(args, "--confirm-destroy-entire-removable-drive")
                ? DriveWipeMode.EntireRemovableVolume
                : DriveWipeMode.FreeSpaceOnly;
            bool scrubMft = !HasFlag(args, "--no-mft");
            bool verify = !HasFlag(args, "--no-verify");
            var rep = CounterForensicCleaner.WipeDriveOrFreeSpace(target, mode, std, scrubMft, verify);
            Console.WriteLine(rep.SummaryText);
            return 0;
        }

        if (cmd == "usb-init")
        {
            var roots = GetMultiOpt(args, "--vault-root", "--drives").Select(x => ValidateCliPath(x, "--vault-root")).ToList();
            string label = GetOpt(args, "--label", "QUBIT-VAULT-USB");
            string pwEnv = GetOpt(args, "--passphrase-env", "");
            string pw = string.IsNullOrEmpty(pwEnv) ? "" : (Environment.GetEnvironmentVariable(pwEnv) ?? "");
            int quota = int.Parse(GetOpt(args, "--quota-pct", "98"));
            int cdSec = int.Parse(GetOpt(args, "--self-destruct-countdown-sec", "0"));
            int maxFails = int.Parse(GetOpt(args, "--self-destruct-max-fails", "0"));

            var res = UsbVaultEngine.InitializeUsbPqcVault(roots, new VaultSetupConfig
            {
                VaultLabel = label,
                Passphrase = pw,
                PartitionQuotaPct = quota,
                LockToThisHardwareId = HasFlag(args, "--hardware-lock"),
                EnableTotp2Fa = HasFlag(args, "--enable-2fa"),
                SelfDestruct = new SelfDestructPolicy
                {
                    Enabled = cdSec > 0 || maxFails > 0,
                    CountdownAfterFirstFailSec = cdSec,
                    MaxFailedAttempts = maxFails,
                },
            });
            Console.WriteLine(res.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (cmd is "usb-list" or "usb-store" or "usb-extract")
        {
            string vaultRoot = ValidateCliPath(GetRequiredOpt(args, "--vault-root", "--drive"), "--vault-root");
            string pwEnv = GetOpt(args, "--passphrase-env", "");
            string? pw = string.IsNullOrEmpty(pwEnv) ? null : Environment.GetEnvironmentVariable(pwEnv);
            if (string.IsNullOrEmpty(pw) && HasFlag(args, "-p"))
                pw = ReadHiddenConsolePassword("Enter USB Vault passphrase: ");
            string totp = GetOpt(args, "--totp", "");
            string sso = GetOpt(args, "--sso-subject", "");

            var (dek, info) = UsbVaultEngine.AuthenticateUsbVault(vaultRoot, pw ?? "", totp, sso);
            try
            {
                if (cmd == "usb-list")
                {
                    var listed = UsbVaultEngine.VaultListFiles(vaultRoot, dek);
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        vault = info,
                        files = listed,
                    }, new JsonSerializerOptions { WriteIndented = true }));
                }
                else if (cmd == "usb-store")
                {
                    var inputs = GetMultiOpt(args, "-i", "--inputs").Select(x => ValidateCliPath(x, "--inputs")).ToList();
                    int stored = UsbVaultEngine.VaultStoreFiles(vaultRoot, dek, inputs);
                    Console.WriteLine(new JsonObject
                    {
                        ["stored_total_files"] = stored,
                        ["array_uuid"] = info["array_uuid"]?.DeepClone(),
                        ["pfs_ratchet_epoch"] = info["pfs_ratchet_epoch"]?.DeepClone(),
                    }.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                }
                else
                {
                    string outDir = UsbVaultEngine.ValidateSafeExtractionDestination(
                        ValidateCliPath(GetRequiredOpt(args, "-o", "--output"), "--output"));
                    var extracted = UsbVaultEngine.VaultExtractFiles(vaultRoot, dek, outDir);
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        extracted_count = extracted.Count,
                        output_dir = outDir,
                        files = extracted,
                    }, new JsonSerializerOptions { WriteIndented = true }));
                }
                return 0;
            }
            finally
            {
                CryptoEngine.Zeroize(dek);
            }
        }

        throw new ArgumentException($"Unknown command '{cmd}'. Run 'qz --help'.");
    }

    // =========================================================================
    // FULL 7-ZIP-COMPATIBLE 'qz' CLI ENGINE (Windows & Linux Parity)
    // =========================================================================
    private static int RunClassic7ZipStyleCli(string verb, string[] rest)
    {
        if (verb == "b")
        {
            Console.WriteLine(BannerLine);
            Console.WriteLine("Running QZip compression & Post-Quantum Cryptography benchmark...");
            var rep = CodecsAndVolumes.RunRealSystemBenchmark();
            Console.WriteLine($"CPU Logical Cores          : {rep.CpuLogicalCores}");
            Console.WriteLine($"ZSTD Compress              : {rep.ZstdCompressMBps,8:N1} MB/s");
            Console.WriteLine($"ZSTD Decompress            : {rep.ZstdDecompressMBps,8:N1} MB/s");
            Console.WriteLine($"Cascade AEAD (PQC-Enabled) : {rep.Aes256GcmCascadeMBps,8:N1} MB/s");
            Console.WriteLine($"FIPS 203 ML-KEM-1024       : {rep.MlKem1024OpsPerSec,8:N0} ops/s");
            Console.WriteLine($"FIPS 204 ML-DSA-87         : {rep.MlDsa87OpsPerSec,8:N0} ops/s");
            return 0;
        }

        if (verb == "i")
        {
            var seedAudit = CryptoEngine.AuditPqcSeedAndDrbgHealth();
            Console.WriteLine(BannerLine);
            Console.WriteLine("Formats : qz (QZip PQC Default · Unlimited 64-Bit Streaming), pqc7z (PQC), 7z, zip, tar.zst, tar, rar");
            Console.WriteLine("Codecs  : ZSTD, LZMA2, LZMA, PPMd, BZip2, Deflate, Brotli, LZ4, Store");
            Console.WriteLine("PQC KEM : P384-MLKEM1024 (FIPS 203 · 512-bit d||z seed), X25519-MLKEM768 (FIPS 203 · 512-bit d||z seed)");
            Console.WriteLine("PQC SIG : MLDSA87-ECDSAP384 (FIPS 204 · 256-bit xi + hedged rnd), MLDSA65-ECDSAP384, SLHDSA-SHA2-128S (FIPS 205)");
            Console.WriteLine("AEAD/KDF: CASCADE-AES256GCM-CHACHA20, AES-256-GCM, CHACHA20-POLY1305 | Argon2id (64..1024 MiB)");
            Console.WriteLine($"RNG/Seed: {seedAudit["cryptographic_extractor"]} -> {seedAudit["drbg"]} (Strength: {seedAudit["security_strength_bits"]}-bit · Health: {seedAudit["status"]})");
            Console.WriteLine("Hashes  : BLAKE3-256, SHA-384, SHA-512, SHA-256, CRC-32");
            return 0;
        }

        // Parse 7-Zip style switches + QZip PQC switches + '--' positional guard
        string? explicitType = null;
        string codec = "ZSTD";
        int level = 5;
        int dictMb = 16;
        int wordSz = 64;
        string solidMode = "2g";
        int threads = 0;
        long splitBytes = 0;
        string? password = null;
        bool promptPassword = false;
        bool encryptNames = true;
        bool createSfx = false;
        bool deleteSource = false;
        bool createParity = false;
        bool technicalListingSlt = false;
        bool suppressHeadersBa = false;
        bool setArchiveTimestampStl = false;
        bool disableWildcardsSpd = false;
        bool caseSensitiveSsc = !OperatingSystem.IsWindows();
        ExtractPathMode? explicitPathModeSpf = null;
        string? workingTempDir = null;
        var includeWildcards = new List<string>();
        var excludeWildcards = new List<string>();
        var extraIncludedTargets = new List<string>();
        string? outDir = null;
        var overwriteMode = ExtractOverwriteMode.OverwriteExisting;
        string hashAlgo = "ALL";
        string aeadProfile = "CASCADE-AES256GCM-CHACHA20";
        int kdfMib = 64;
        string? recPubPath = null, recPrivPath = null, sigPrivPath = null, sigPubPath = null;
        bool hwLock = false;
        var positionals = new List<string>();
        bool endOfSwitches = false;

        static string Normalize7ZipMethodName(string rawMethod)
        {
            string up = rawMethod.Trim().ToUpperInvariant();
            return up switch
            {
                "COPY" or "0" => "STORE",
                "ZSTANDARD"   => "ZSTD",
                _             => up,
            };
        }

        static int Parse7ZipDictionaryToMb(string rawDict)
        {
            string s = rawDict.Trim().ToLowerInvariant();
            var m = Regex.Match(s, @"^(\d+)([bkmg]?)$");
            if (!m.Success) return 16;
            long val = long.Parse(m.Groups[1].Value);
            long mb = m.Groups[2].Value switch
            {
                "g" => val * 1024L,
                "k" => Math.Max(1L, val / 1024L),
                "b" => Math.Max(1L, val / (1024L * 1024L)),
                _   => val,
            };
            return (int)Math.Clamp(mb, 1L, 512L);
        }

        static IEnumerable<string> ReadSafe7ZipListFile(string rawListFilePath, string flagName)
        {
            string fullList = Path.GetFullPath(ValidateCliPath(rawListFilePath, flagName));
            var fi = new FileInfo(fullList);
            if (!fi.Exists)
                throw new FileNotFoundException($"7-Zip listfile not found ({flagName}): {fullList}");
            if (fi.Length > 16L * 1024 * 1024)
                throw new ArgumentException($"Listfile exceeds 16 MiB safety limit: {fullList}");

            var items = new List<string>();
            foreach (string rawLine in File.ReadLines(fullList, Encoding.UTF8))
            {
                string trimmed = rawLine.Trim().Trim('"').Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith(';') || trimmed.StartsWith('#'))
                    continue;
                if (items.Count >= 250_000)
                    throw new ArgumentException($"Listfile exceeds 250,000-entry safety cap: {fullList}");
                items.Add(trimmed);
            }
            return items;
        }

        static void Parse7ZipFilterSwitchBody(string body, bool isExclude, List<string> patternSink, List<string> targetSink, string flagLabel)
        {
            // Supports 7-Zip syntax: -[x|i][r[-|0]]!wildcard  AND  -[x|i][r[-|0]]@listfile
            string s = body;
            if (s.StartsWith("r-", StringComparison.OrdinalIgnoreCase) || s.StartsWith("r0", StringComparison.OrdinalIgnoreCase))
                s = s[2..];
            else if (s.StartsWith("r", StringComparison.OrdinalIgnoreCase) && s.Length > 1 && (s[1] == '!' || s[1] == '@'))
                s = s[1..];

            if (s.StartsWith('!') && s.Length > 1)
            {
                string pat = s[1..].Trim();
                if (!isExclude && (File.Exists(pat) || Directory.Exists(pat)) && pat.IndexOfAny(['*', '?']) < 0)
                    targetSink.Add(ValidateCliPath(pat, flagLabel));
                else
                    patternSink.Add(pat);
            }
            else if (s.StartsWith('@') && s.Length > 1)
            {
                foreach (string entry in ReadSafe7ZipListFile(s[1..], flagLabel))
                {
                    if (!isExclude && (File.Exists(entry) || Directory.Exists(entry)) && entry.IndexOfAny(['*', '?']) < 0)
                        targetSink.Add(ValidateCliPath(entry, flagLabel));
                    else
                        patternSink.Add(entry);
                }
            }
            else
            {
                throw new ArgumentException($"Invalid 7-Zip filter switch '{flagLabel}' (expected !pattern or @listfile).");
            }
        }

        for (int i = 0; i < rest.Length; i++)
        {
            string a = rest[i];
            if (endOfSwitches)
            {
                if (a.Contains('\0') || a.Length > 1024) throw new ArgumentException($"Invalid path: {a}");
                positionals.Add(a);
                continue;
            }
            if (a == "--") { endOfSwitches = true; continue; }

            if (a.StartsWith("-t", StringComparison.OrdinalIgnoreCase) && !a.StartsWith("--", StringComparison.Ordinal))
            {
                explicitType = a[2..].TrimStart('=');
            }
            else if (a.StartsWith("-mx", StringComparison.OrdinalIgnoreCase))
            {
                string v = a[3..].TrimStart('=');
                level = string.IsNullOrEmpty(v) ? 9 : Math.Clamp(int.Parse(v), 0, 9);
            }
            else if (a.StartsWith("-m0=", StringComparison.OrdinalIgnoreCase) || a.StartsWith("-mm=", StringComparison.OrdinalIgnoreCase))
            {
                codec = Normalize7ZipMethodName(a[4..]);
                if (codec == "STORE") level = 0;
            }
            else if (a.StartsWith("-md", StringComparison.OrdinalIgnoreCase) && a.Length > 3 && (a[3] == '=' || char.IsDigit(a[3])))
            {
                dictMb = Parse7ZipDictionaryToMb(a[3..].TrimStart('='));
            }
            else if (a.StartsWith("-mfb", StringComparison.OrdinalIgnoreCase) && a.Length > 4 && (a[4] == '=' || char.IsDigit(a[4])))
            {
                if (int.TryParse(a[4..].TrimStart('='), out int fb)) wordSz = Math.Clamp(fb, 8, 273);
            }
            else if (a.StartsWith("-ms", StringComparison.OrdinalIgnoreCase) && (a.Length == 3 || a[3] is '=' or '-' || char.IsDigit(a[3]) || a[3..].Equals("on", StringComparison.OrdinalIgnoreCase) || a[3..].Equals("off", StringComparison.OrdinalIgnoreCase)))
            {
                string sv = a[3..].TrimStart('=');
                solidMode = sv == "-" ? "off" : (string.IsNullOrEmpty(sv) ? "on" : sv.ToLowerInvariant());
            }
            else if (a.StartsWith("-mmt", StringComparison.OrdinalIgnoreCase))
            {
                string tv = a[4..].TrimStart('=');
                threads = (string.IsNullOrEmpty(tv) || tv.Equals("on", StringComparison.OrdinalIgnoreCase)) ? 0
                    : ((tv == "-" || tv.Equals("off", StringComparison.OrdinalIgnoreCase)) ? 1 : Math.Max(0, int.Parse(tv)));
            }
            else if (a.StartsWith("-mhe", StringComparison.OrdinalIgnoreCase))
            {
                string hv = a[4..].TrimStart('=');
                encryptNames = hv != "-" && !hv.Equals("off", StringComparison.OrdinalIgnoreCase);
            }
            else if (Regex.IsMatch(a, @"^-m(tc|tm|ta|qs|yx)(=.*|-)?$", RegexOptions.IgnoreCase))
            {
                // Standard 7-Zip timestamp/sorting/analysis modifiers (-mtc=on, -mtm=on, -mta=on, -mqs=on, -myx=5)
            }
            else if (a.StartsWith("-v", StringComparison.OrdinalIgnoreCase) && a.Length > 2 && char.IsDigit(a[2]))
            {
                splitBytes = ParseVolumeSize(a[2..]);
            }
            else if (a is "-par" or "--parity")
            {
                createParity = true;
            }
            else if (a.Equals("-p", StringComparison.Ordinal))
            {
                promptPassword = true;
            }
            else if (a.StartsWith("-p", StringComparison.Ordinal) && !a.StartsWith("--", StringComparison.Ordinal))
            {
                password = a[2..];
            }
            else if (a == "--passphrase-env" && i + 1 < rest.Length)
            {
                password = Environment.GetEnvironmentVariable(rest[++i]);
            }
            else if (a.Equals("-sfx", StringComparison.OrdinalIgnoreCase))
            {
                createSfx = true;
            }
            else if (a.Equals("-sdel", StringComparison.OrdinalIgnoreCase))
            {
                deleteSource = true;
            }
            else if (a.Equals("-slt", StringComparison.OrdinalIgnoreCase))
            {
                technicalListingSlt = true;
            }
            else if (a.Equals("-stl", StringComparison.OrdinalIgnoreCase))
            {
                setArchiveTimestampStl = true;
            }
            else if (a.Equals("-spd", StringComparison.OrdinalIgnoreCase))
            {
                disableWildcardsSpd = true;
            }
            else if (a.Equals("-spf", StringComparison.OrdinalIgnoreCase))
            {
                explicitPathModeSpf = ExtractPathMode.FullPathnames;
            }
            else if (a.Equals("-spf2", StringComparison.OrdinalIgnoreCase))
            {
                explicitPathModeSpf = ExtractPathMode.CurrentPathnames;
            }
            else if (a.Equals("-ssc", StringComparison.OrdinalIgnoreCase))
            {
                caseSensitiveSsc = true;
            }
            else if (a.Equals("-ssc-", StringComparison.OrdinalIgnoreCase))
            {
                caseSensitiveSsc = false;
            }
            else if (a.Equals("-w", StringComparison.OrdinalIgnoreCase))
            {
                workingTempDir = Path.GetTempPath();
            }
            else if (a.StartsWith("-w", StringComparison.OrdinalIgnoreCase) && !a.StartsWith("--", StringComparison.Ordinal) && a.Length > 2)
            {
                workingTempDir = ValidateCliPath(a[2..], "-w");
            }
            else if (a.StartsWith("-x", StringComparison.OrdinalIgnoreCase) && !a.StartsWith("--", StringComparison.Ordinal) && a.Length > 3)
            {
                Parse7ZipFilterSwitchBody(a[2..], isExclude: true, excludeWildcards, extraIncludedTargets, a);
            }
            else if (a.StartsWith("-i", StringComparison.OrdinalIgnoreCase) && !a.StartsWith("--", StringComparison.Ordinal) && a.Length > 3)
            {
                Parse7ZipFilterSwitchBody(a[2..], isExclude: false, includeWildcards, extraIncludedTargets, a);
            }
            else if (a.Equals("-o", StringComparison.Ordinal) && i + 1 < rest.Length)
            {
                outDir = ValidateCliPath(rest[++i], "-o");
            }
            else if (a.StartsWith("-o", StringComparison.Ordinal) && !a.StartsWith("--", StringComparison.Ordinal) && a.Length > 2)
            {
                outDir = ValidateCliPath(a[2..], "-o");
            }
            else if (a.Equals("-aoa", StringComparison.OrdinalIgnoreCase)) overwriteMode = ExtractOverwriteMode.OverwriteExisting;
            else if (a.Equals("-aos", StringComparison.OrdinalIgnoreCase)) overwriteMode = ExtractOverwriteMode.SkipExisting;
            else if (a.Equals("-aou", StringComparison.OrdinalIgnoreCase)) overwriteMode = ExtractOverwriteMode.AutoRename;
            else if (a.Equals("-aot", StringComparison.OrdinalIgnoreCase)) overwriteMode = ExtractOverwriteMode.AutoRenameExisting;
            else if (Regex.IsMatch(a, @"^-(y|r[-0]?|ssw|snl|snh|bd|ba|bb[0-3]?|bs[oep][0-2])$", RegexOptions.IgnoreCase))
            {
                if (a.Equals("-ba", StringComparison.OrdinalIgnoreCase))
                    suppressHeadersBa = true;
            }
            else if (a.StartsWith("-scrc", StringComparison.OrdinalIgnoreCase))
            {
                string ha = a[5..].Trim().ToUpperInvariant();
                hashAlgo = ha is "" or "*" ? "ALL" : ha;
            }
            else if (a == "--aead" && i + 1 < rest.Length) aeadProfile = rest[++i].ToUpperInvariant();
            else if (a == "--kdf-mib" && i + 1 < rest.Length) kdfMib = Math.Clamp(int.Parse(rest[++i]), 64, 1024);
            else if (a == "--recipient-pub" && i + 1 < rest.Length) recPubPath = ValidateCliPath(rest[++i], "--recipient-pub");
            else if (a == "--recipient-priv" && i + 1 < rest.Length) recPrivPath = ValidateCliPath(rest[++i], "--recipient-priv");
            else if (a == "--signer-priv" && i + 1 < rest.Length) sigPrivPath = ValidateCliPath(rest[++i], "--signer-priv");
            else if (a == "--trusted-signer-pub" && i + 1 < rest.Length) sigPubPath = ValidateCliPath(rest[++i], "--trusted-signer-pub");
            else if (a == "--qrng-seed-file" && i + 1 < rest.Length)
            {
                string qrngPath = ValidateCliPath(rest[++i], "--qrng-seed-file");
                using var qfs = new FileStream(qrngPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                byte[] qbuf = new byte[(int)Math.Min(65536L, qfs.Length)];
                int qread = qfs.Read(qbuf, 0, qbuf.Length);
                if (qread <= 0) throw new ArgumentException("QRNG seed file is empty.");
                CryptoEngine.MixExternalHardwareOrQrngEntropy(qbuf.AsSpan(0, qread));
                CryptoEngine.Zeroize(qbuf);
            }
            else if (a == "--hardware-lock") hwLock = true;
            else if (a.StartsWith('@') && a.Length > 1)
            {
                foreach (string listedPath in ReadSafe7ZipListFile(a[1..], "@listfile"))
                    positionals.Add(ValidateCliPath(listedPath, "@listfile"));
            }
            else if (a.StartsWith('-'))
                throw new ArgumentException($"Unknown or unsafe leading-dash switch: {a}");
            else
                positionals.Add(ValidateCliPath(a, "path"));
        }

        static List<string> Expand7ZipInputTargets(IEnumerable<string> rawTargets, bool disableWildcards)
        {
            var expanded = new List<string>();
            foreach (string raw in rawTargets)
            {
                if (!disableWildcards && raw.IndexOfAny(['*', '?']) >= 0)
                {
                    string? dirPart = Path.GetDirectoryName(raw);
                    string searchDir = string.IsNullOrEmpty(dirPart) ? Directory.GetCurrentDirectory() : Path.GetFullPath(dirPart);
                    string pattern = Path.GetFileName(raw);
                    if (Directory.Exists(searchDir) && !string.IsNullOrEmpty(pattern))
                    {
                        foreach (string match in Directory.EnumerateFileSystemEntries(searchDir, pattern).OrderBy(p => p, StringComparer.Ordinal))
                            expanded.Add(match);
                        continue;
                    }
                }
                expanded.Add(raw);
            }
            return expanded;
        }

        using var cliFilterGuard = CodecsAndVolumes.PushCliFilterScope(
            includeWildcards,
            excludeWildcards,
            caseSensitive: caseSensitiveSsc,
            workingTempDir: workingTempDir);

        if (promptPassword && password is null)
            password = ReadHiddenConsolePassword("Enter QZip passphrase: ");

        if (verb == "h")
        {
            var hashTargets = Expand7ZipInputTargets(positionals.Concat(extraIncludedTargets), disableWildcardsSpd);
            if (hashTargets.Count == 0) throw new ArgumentException("Usage: qz h [-scrcBLAKE3|SHA384|SHA512|SHA256|CRC32|*] <files...>");
            foreach (string fp in hashTargets)
            {
                var rep = CodecsAndVolumes.ComputeFileChecksums(fp);
                Console.WriteLine($"File: {rep.FilePath} ({rep.SizeBytes:N0} bytes)");
                if (hashAlgo is "ALL" or "BLAKE3") Console.WriteLine($"  BLAKE3-256 : {rep.Blake3Hex}");
                if (hashAlgo is "ALL" or "SHA384" or "SHA-384") Console.WriteLine($"  SHA-384    : {rep.Sha384Hex}");
                if (hashAlgo is "SHA512" or "SHA-512") Console.WriteLine($"  SHA-512    : {rep.Sha512Hex}");
                if (hashAlgo is "ALL" or "SHA256" or "SHA-256") Console.WriteLine($"  SHA-256    : {rep.Sha256Hex}");
                if (hashAlgo is "ALL" or "CRC32" or "CRC-32") Console.WriteLine($"  CRC-32     : {rep.Crc32Hex}");
            }
            return 0;
        }

        if (positionals.Count == 0)
            throw new ArgumentException($"Archive path required for 'qz {verb}'. Run 'qz --help' for usage.");

        string archivePath = positionals[0];
        JsonObject? recPub = recPubPath is not null ? JsonNode.Parse(File.ReadAllText(recPubPath))!.AsObject() : null;
        JsonObject? recPriv = recPrivPath is not null ? JsonNode.Parse(File.ReadAllText(recPrivPath))!.AsObject() : null;
        JsonObject? sigPriv = sigPrivPath is not null ? JsonNode.Parse(File.ReadAllText(sigPrivPath))!.AsObject() : null;
        JsonObject? sigPub = sigPubPath is not null ? JsonNode.Parse(File.ReadAllText(sigPubPath))!.AsObject() : null;
        JsonObject? hwPub = hwLock ? CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject() : null;

        if (verb is "a" or "u")
        {
            var resolvedInputs = Expand7ZipInputTargets(positionals.Skip(1).Concat(extraIncludedTargets), disableWildcardsSpd);
            if (resolvedInputs.Count == 0)
                throw new ArgumentException($"Usage: qz {verb} [switches] <archive.qz> <files_or_folders...>");

            string fmt = ResolveFormatForArchive(archivePath, explicitType);
            if (fmt == "qz" && !HasKnownArchiveExtension(archivePath))
                archivePath += ".qz";

            DateTime? newestInputUtc = null;
            if (setArchiveTimestampStl)
            {
                foreach (var (_, fi) in CodecsAndVolumes.CollectInputFileList(resolvedInputs, archivePath))
                {
                    if (newestInputUtc is null || fi.LastWriteTimeUtc > newestInputUtc.Value)
                        newestInputUtc = fi.LastWriteTimeUtc;
                }
            }

            var secOpts = new ArchiveSecurityOptions
            {
                AeadProfile = aeadProfile,
                Passphrase = string.IsNullOrEmpty(password) ? null : password,
                Argon2MemoryKiB = kdfMib * 1024,
                RecipientKemPub = recPub,
                SignerPriv = sigPriv,
                HardwareKemPub = hwPub,
            };
            var cOpts = new Classic7ZipOptions
            {
                ArchiveFormat = fmt,
                UpdateMode = verb == "u" ? ArchiveUpdateMode.UpdateNewer : ArchiveUpdateMode.AddAndReplace,
                DictionarySizeMb = dictMb,
                WordSize = wordSz,
                SolidBlockMode = solidMode,
                CpuThreads = threads,
                EncryptFileNames = encryptNames,
                VerifyAfterCreation = true,
                CreateSfx = createSfx,
                DeleteSourceAfterArchiving = deleteSource,
            };

            var res = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                resolvedInputs, archivePath, codec, level, secOpts, cOpts, splitBytes, createParity);

            if (newestInputUtc is DateTime stlUtc)
            {
                foreach (string part in res.Parts)
                {
                    try { File.SetLastWriteTimeUtc(part, stlUtc); } catch { }
                }
            }

            Console.WriteLine($"Creating archive: {res.Parts[0]} ({fmt.ToUpperInvariant()} · {res.Codec})");
            Console.WriteLine($"Items compressed: {res.FileCount} | Output: {res.TotalEncryptedBytes:N0} B | BLAKE3: {res.ContainerDigests.Blake3[..16]}..");
            Console.WriteLine("Everything is Ok");
            return 0;
        }

        if (verb == "l")
        {
            var items = CodecsAndVolumes.ListArchiveEntriesUniversal(archivePath, password, recPriv, sigPub);
            if (technicalListingSlt)
            {
                if (!suppressHeadersBa)
                {
                    Console.WriteLine($"Path = {Path.GetFullPath(archivePath)}");
                    Console.WriteLine($"Type = {ResolveFormatForArchive(archivePath, explicitType)}");
                    Console.WriteLine("----------");
                }
                foreach (var it in items)
                {
                    Console.WriteLine($"Path = {it.RelPath}");
                    Console.WriteLine($"Size = {it.SizeBytes}");
                    Console.WriteLine($"Modified = {it.ModifiedUtc}");
                    Console.WriteLine($"Encrypted = {(it.IsPqcEncrypted ? "+" : "-")}");
                    Console.WriteLine($"CRC = {it.IntegrityDigest}");
                    Console.WriteLine();
                }
                return 0;
            }

            if (!suppressHeadersBa)
            {
                Console.WriteLine($"Listing archive: {Path.GetFullPath(archivePath)}");
                Console.WriteLine("   Date      Time         Size  Integrity/CRC     Name");
                Console.WriteLine("-------------------  ---------  ----------------  ------------------------");
            }
            long total = 0;
            foreach (var it in items)
            {
                total += it.SizeBytes;
                Console.WriteLine($"{it.ModifiedUtc,-19}  {it.SizeBytes,9:N0}  {it.IntegrityDigest,-16}  {it.RelPath}");
            }
            if (!suppressHeadersBa)
            {
                Console.WriteLine("-------------------  ---------  ----------------  ------------------------");
                Console.WriteLine($"Files: {items.Count} | Total Uncompressed: {total:N0} bytes");
            }
            return 0;
        }

        if (verb == "t")
        {
            var (_, _, summary) = CodecsAndVolumes.TestArchiveIntegrity(
                archivePath, password, recPriv, sigPub, requireSignature: sigPub is not null);
            Console.WriteLine(summary);
            return 0;
        }

        if (verb is "x" or "e")
        {
            string targetOut = outDir ?? Directory.GetCurrentDirectory();
            if (!CodecsAndVolumes.IsQZipContainerPath(archivePath))
            {
                var files = CodecsAndVolumes.ExtractLegacyArchiveCrossPlatform(archivePath, targetOut);
                if (verb == "e")
                {
                    foreach (string f in files)
                    {
                        string flat = Path.Combine(Path.GetFullPath(targetOut), Path.GetFileName(f));
                        if (!string.Equals(Path.GetFullPath(f), flat, StringComparison.OrdinalIgnoreCase))
                            File.Move(f, flat, overwrite: overwriteMode == ExtractOverwriteMode.OverwriteExisting);
                    }
                }
                Console.WriteLine($"Extracted {files.Count} file(s) -> {Path.GetFullPath(targetOut)}");
                Console.WriteLine("Everything is Ok");
                return 0;
            }

            JsonObject? hwPriv = null;
            try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }
            var pMode = verb == "e"
                ? ExtractPathMode.FlatNoPathnames
                : (explicitPathModeSpf ?? ExtractPathMode.FullPathnames);
            var res = CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                archivePath, targetOut, password, recPriv, hwPriv, pMode, overwriteMode,
                trustedSignerPub: sigPub,
                requireSignature: sigPub is not null);
            Console.WriteLine($"Verified & extracted {res.ExtractedFiles.Count} file(s) -> {Path.GetFullPath(targetOut)}");
            Console.WriteLine("Everything is Ok");
            return 0;
        }

        if (verb == "d")
        {
            if (positionals.Count < 2)
                throw new ArgumentException("Usage: qz d [switches] <archive.qz> <entry_names...>");
            var secOpts = new ArchiveSecurityOptions
            {
                AeadProfile = aeadProfile,
                Passphrase = password,
                Argon2MemoryKiB = kdfMib * 1024,
                RecipientKemPub = recPub,
                SignerPriv = sigPriv,
                HardwareKemPub = hwPub,
            };
            int deleted = CodecsAndVolumes.DeleteEntriesFromArchive(archivePath, positionals.Skip(1).ToList(), secOpts, recPriv);
            Console.WriteLine($"Deleted {deleted} entry(s) from {archivePath}");
            Console.WriteLine("Everything is Ok");
            return 0;
        }

        if (verb == "rn")
        {
            var restNames = positionals.Skip(1).ToList();
            if (restNames.Count < 2 || (restNames.Count % 2) != 0)
                throw new ArgumentException("Usage: qz rn [switches] <archive.qz> <old_name_1> <new_name_1> [...]");
            var pairs = new List<(string, string)>();
            for (int i = 0; i < restNames.Count; i += 2)
                pairs.Add((restNames[i], restNames[i + 1]));
            var secOpts = new ArchiveSecurityOptions
            {
                AeadProfile = aeadProfile,
                Passphrase = password,
                Argon2MemoryKiB = kdfMib * 1024,
                RecipientKemPub = recPub,
                SignerPriv = sigPriv,
                HardwareKemPub = hwPub,
            };
            int renamed = CodecsAndVolumes.RenameEntriesInArchive(archivePath, pairs, secOpts, recPriv);
            Console.WriteLine($"Renamed {renamed} entry(s) in {archivePath}");
            Console.WriteLine("Everything is Ok");
            return 0;
        }

        throw new ArgumentException($"Unsupported verb: {verb}");
    }

    private static string ResolveFormatForArchive(string archivePath, string? explicitType)
    {
        if (!string.IsNullOrWhiteSpace(explicitType))
            return explicitType.Trim().TrimStart('.').ToLowerInvariant();
        string low = archivePath.ToLowerInvariant();
        if (low.EndsWith(".qz")) return "qz";
        if (low.EndsWith(".pqc7z")) return "pqc7z";
        if (low.EndsWith(".tar.zst")) return "tar.zst";
        if (low.EndsWith(".7z")) return "7z";
        if (low.EndsWith(".zip")) return "zip";
        if (low.EndsWith(".tar")) return "tar";
        return "qz";
    }

    private static bool HasKnownArchiveExtension(string path)
    {
        string low = path.ToLowerInvariant();
        return low.EndsWith(".qz") || low.EndsWith(".pqc7z") || low.EndsWith(".7z") ||
               low.EndsWith(".zip") || low.EndsWith(".tar.zst") || low.EndsWith(".tar");
    }

    private static long ParseVolumeSize(string spec)
    {
        var m = Regex.Match(spec.Trim(), @"^(\d+)([bBkKmMgG]?)$");
        if (!m.Success) throw new ArgumentException($"Invalid split volume size '-v{spec}' (examples: -v100m, -v1g).");
        long val = long.Parse(m.Groups[1].Value);
        string unit = m.Groups[2].Value.ToLowerInvariant();
        return unit switch
        {
            "g" => val * 1024L * 1024L * 1024L,
            "k" => val * 1024L,
            "b" => val,
            _   => val * 1024L * 1024L,
        };
    }

    private static string ReadHiddenConsolePassword(string prompt)
    {
        Console.Write(prompt);
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (key.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0) sb.Length--;
            }
            else if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
            }
        }
        return sb.ToString();
    }

    private static void PrintFullHelp()
    {
        Console.WriteLine(BannerLine);
        Console.WriteLine("Original 7-Zip created by Igor Pavlov (Apache-2.0 Attribution Notice)");
        Console.WriteLine();
        Console.WriteLine("Usage: qz <command> [<switches>...] <archive_name> [<file_names>...]");
        Console.WriteLine();
        Console.WriteLine("<7-Zip Compatible Commands>");
        Console.WriteLine("  a   : Add files to archive (defaults to Post-Quantum .qz)");
        Console.WriteLine("  b   : Benchmark compression & NIST Post-Quantum cryptography speed");
        Console.WriteLine("  d   : Delete files from archive");
        Console.WriteLine("  e   : Extract files from archive (without using directory names)");
        Console.WriteLine("  h   : Calculate hash values (BLAKE3, SHA-384, SHA-512, SHA-256, CRC-32)");
        Console.WriteLine("  i   : Show information about supported formats & PQC algorithms");
        Console.WriteLine("  l   : List contents of archive");
        Console.WriteLine("  rn  : Rename files in archive");
        Console.WriteLine("  t   : Test integrity of archive");
        Console.WriteLine("  u   : Update newer files to archive");
        Console.WriteLine("  x   : eXtract files with full paths");
        Console.WriteLine();
        Console.WriteLine("<7-Zip & QZip Post-Quantum Switches>");
        Console.WriteLine("  -t{Type}               : Archive format: qz (default), pqc7z, 7z, zip, tar.zst, tar");
        Console.WriteLine("  -mx[=]{0..9}           : Compression level (0=Store/Copy, 5=Normal, 9=Ultra)");
        Console.WriteLine("  -m0={M} / -mm={M}      : Method: ZSTD (default), LZMA2, LZMA, PPMd, BZip2, Deflate, Brotli, LZ4, Copy");
        Console.WriteLine("  -md[=]{N}[k|m|g]       : Dictionary size (e.g. -md64m, -md=128m) | -mfb[=]{N} : Word size");
        Console.WriteLine("  -ms[=]{on|off|2g}      : Solid block size (-ms- for non-solid) | -mmt[=]{on|off|N} : CPU threads");
        Console.WriteLine("  -mhe[=]{on|off}        : Encrypt archive file names & directory structure (-mhe- to disable)");
        Console.WriteLine("  -v{Size}[b|k|m|g]      : Create multi-volume split archives (e.g. -v100m, -v4092m)");
        Console.WriteLine("  -o{Directory}          : Set output directory for extraction");
        Console.WriteLine("  -p{Password} / -p      : Passphrase (or use --passphrase-env <VAR> to keep off argv)");
        Console.WriteLine("  -ao{a|s|u|t}           : Overwrite mode (a=Overwrite, s=Skip, u=Rename extracting, t=Rename existing)");
        Console.WriteLine("  -x!{pat} / -x@{file}   : Exclude filenames/wildcards (also -xr!{pat}, -i!{pat}, -i@{file}, @listfile)");
        Console.WriteLine("  -slt / -ba             : Show technical listing ('qz l -slt') / suppress table headers ('-ba')");
        Console.WriteLine("  -spf / -spf2 / -spd    : Full/relative pathnames / disable wildcard matching");
        Console.WriteLine("  -stl / -ssw / -w{Dir}  : Archive timestamp from newest file / shared read / working temp dir");
        Console.WriteLine("  -y / -r / -bd / -bso0  : Assume Yes / recurse / disable percentage / script log verbosity (-bb0..3)");
        Console.WriteLine("  -sdel / -sfx / -par    : Delete source after compression / SFX (.7z) / Reed-Solomon .par");
        Console.WriteLine("  -scrc{BLAKE3|SHA384|*} : Hash algorithm for 'qz h'");
        Console.WriteLine("  --aead <Profile>       : CASCADE-AES256GCM-CHACHA20 (default), AES-256-GCM, CHACHA20-POLY1305");
        Console.WriteLine("  --recipient-pub <file> : Encrypt to NIST FIPS 203 ML-KEM hybrid public key");
        Console.WriteLine("  --signer-priv <file>   : Sign with NIST FIPS 204/205 ML-DSA or SLH-DSA private key");
        Console.WriteLine("  --hardware-lock        : Lock archive to this machine's Hardware-ID PQC key");
        Console.WriteLine();
        Console.WriteLine("<QUBIT VAULT Suite, Multi-USB RAID-0 & Shell Menu Commands>");
        Console.WriteLine("  gui                    : Launch QUBIT VAULT Desktop GUI (or 3D USB Gate via --mode vault-login)");
        Console.WriteLine("  context-menu           : --install | --uninstall | --status (Windows Explorer & Linux right-click)");
        Console.WriteLine("  keygen                 : Generate NIST PQC Hybrid KEM or Signature keypair");
        Console.WriteLine("  usb-scan / usb-init    : Scan USB bus or provision 1..32-drive Quantum RAID-0 USB Vault");
        Console.WriteLine("  usb-list / usb-store   : Unlock & list or stripe files into a 1..32-drive Quantum RAID-0 USB Vault");
        Console.WriteLine("  usb-extract            : Unlock & decrypt files from a 1..32-drive Quantum RAID-0 USB Vault");
        Console.WriteLine("  repair-parity          : Heal damaged archive bytes via Reed-Solomon .par file");
        Console.WriteLine("  shred                  : Multi-pass anti-forensic file/folder shredder (--standard DOD-3PASS|GUTMANN-35|PQC-SSD -i ...)");
        Console.WriteLine("  wipe-free-space        : Wipe unallocated drive free space & NTFS $MFT slack (--target C:\\ --standard DOD-3PASS)");
    }

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => a.Equals(flag, StringComparison.Ordinal));

    private static string GetOpt(string[] args, string flag, string def)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i] == flag) return args[i + 1];
        return def;
    }

    private static string GetRequiredOpt(string[] args, params string[] flags)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (flags.Contains(args[i])) return args[i + 1];
        throw new ArgumentException($"Missing required option {string.Join('/', flags)}");
    }

    private static List<string> GetMultiOpt(string[] args, params string[] flags)
    {
        var list = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            if (flags.Contains(args[i]))
            {
                for (int j = i + 1; j < args.Length && !args[j].StartsWith('-'); j++)
                    list.Add(args[j]);
                break;
            }
        }
        if (list.Count == 0)
            throw new ArgumentException($"Missing required option {string.Join('/', flags)}");
        return list;
    }
}
