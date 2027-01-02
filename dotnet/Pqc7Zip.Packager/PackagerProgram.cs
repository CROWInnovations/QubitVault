using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Pure C# Packager for QZip (QUBIT VAULT) v2.6.2 (zero .ps1, .bat, .sh, or .py scripts).
/// Produces ONLY clean standalone & installer binaries inside dist\:
///   - dist\QubitVault.exe        (Windows Single-File Standalone GUI + CLI + Self-Embedding USB Vault)
///   - dist\QubitVault-Setup.exe  (Windows Single-File Graphical & Silent Installer + Uninstaller)
///   - dist\qz-linux-x64          (Linux Single-File Standalone GUI + CLI + Self-Installer)
/// </summary>
internal static class PackagerProgram
{
    private const string Win32ManifestXml =
@"<?xml version=""1.0"" encoding=""utf-8""?>
<assembly manifestVersion=""1.0"" xmlns=""urn:schemas-microsoft-com:asm.v1"">
  <assemblyIdentity version=""2.6.2.0"" processorArchitecture=""amd64"" name=""CROWInnovations.QubitVault.Setup"" type=""win32""/>
  <description>QUBIT VAULT (QZip) Post-Quantum 7-Zip &amp; Multi-USB Vault Setup</description>
  <trustInfo xmlns=""urn:schemas-microsoft-com:asm.v3"">
    <security>
      <requestedPrivileges xmlns=""urn:schemas-microsoft-com:asm.v3"">
        <requestedExecutionLevel level=""asInvoker"" uiAccess=""false"" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns=""urn:schemas-microsoft-com:compatibility.v1"">
    <application>
      <supportedOS Id=""{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"" />
      <supportedOS Id=""{1f676c76-80e1-4239-95bb-83d0f6d0da78}"" />
      <supportedOS Id=""{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"" />
      <supportedOS Id=""{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"" />
    </application>
  </compatibility>
  <application xmlns=""urn:schemas-microsoft-com:asm.v3"">
    <windowsSettings>
      <dpiAware xmlns=""http://schemas.microsoft.com/SMI/2005/WindowsSettings"">true/pm</dpiAware>
      <dpiAwareness xmlns=""http://schemas.microsoft.com/SMI/2016/WindowsSettings"">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns=""http://schemas.microsoft.com/SMI/2016/WindowsSettings"">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>";

    public static int Main(string[] args)
    {
        string packagerDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", ".."));
        if (!File.Exists(Path.Combine(packagerDir, "SetupStubSource.txt")))
            packagerDir = Directory.GetCurrentDirectory();

        string dotnetDir = Path.GetFullPath(Path.Combine(packagerDir, ".."));
        string rootDir = Path.GetFullPath(Path.Combine(dotnetDir, ".."));
        string distDir = Path.Combine(rootDir, "dist");
        string assetsDir = Path.Combine(dotnetDir, "Pqc7Zip.App", "Assets");
        string icoPath = Path.Combine(assetsDir, "qubit_vault.ico");
        string bannerPath = Path.Combine(assetsDir, "qubit_vault_banner.png");
        string licensePath = Path.Combine(rootDir, "LICENSE");
        string noticePath = Path.Combine(rootDir, "NOTICE");
        string appProj = Path.Combine(dotnetDir, "Pqc7Zip.App", "Pqc7Zip.App.csproj");
        string localDotnet = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".dotnet",
            OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        string dotnetExe = Environment.ProcessPath ?? (File.Exists(localDotnet) ? localDotnet : "dotnet");
        if (!Path.GetFileName(dotnetExe).StartsWith("dotnet", StringComparison.OrdinalIgnoreCase))
            dotnetExe = File.Exists(localDotnet) ? localDotnet : "dotnet";

        string tempOut = Directory.CreateTempSubdirectory("qv_pkg_").FullName;
        try
        {
            // 1. Wipe old cluttered dist folders so dist contains ONLY clean standalone & installer executables
            if (Directory.Exists(distDir))
                Directory.Delete(distDir, recursive: true);
            Directory.CreateDirectory(distDir);

            // 2. Publish single-file Windows Standalone EXE -> dist\QubitVault.exe
            string winStage = Path.Combine(tempOut, "win");
            RunProcess(dotnetExe, [
                "publish", appProj, "-c", "Release", "-r", "win-x64",
                "--self-contained", "true",
                "-p:PublishSingleFile=true",
                "-p:IncludeNativeLibrariesForSelfExtract=true",
                "-p:DebugType=None", "-p:DebugSymbols=false", "-p:Deterministic=true",
                $"-p:PathMap={rootDir}=/src",
                "-o", winStage, "-v", "quiet",
            ]);
            string standaloneWinExe = Path.Combine(distDir, "QubitVault.exe");
            File.Copy(Path.Combine(winStage, "QubitVault.exe"), standaloneWinExe, overwrite: true);

            // 3. Publish single-file Linux Standalone binary -> dist\qz-linux-x64
            string linStage = Path.Combine(tempOut, "lin");
            RunProcess(dotnetExe, [
                "publish", appProj, "-c", "Release", "-r", "linux-x64",
                "--self-contained", "true",
                "-p:PublishSingleFile=true",
                "-p:IncludeNativeLibrariesForSelfExtract=true",
                "-p:DebugType=None", "-p:DebugSymbols=false", "-p:Deterministic=true",
                $"-p:PathMap={rootDir}=/src",
                "-o", linStage, "-v", "quiet",
            ]);
            string standaloneLinBin = Path.Combine(distDir, "qz-linux-x64");
            File.Copy(Path.Combine(linStage, "qz-linux-x64"), standaloneLinBin, overwrite: true);

            // 4. Compile Windows Setup stub with Win32 OS/DPI manifest, VS_VERSION_INFO attributes, icon, banner & license resources
            string cscExe = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";
            string stubSrcCs = Path.Combine(tempOut, "QubitVaultSetup.cs");
            string manifestPath = Path.Combine(tempOut, "app.manifest");
            File.Copy(Path.Combine(packagerDir, "SetupStubSource.txt"), stubSrcCs, overwrite: true);
            File.WriteAllText(manifestPath, Win32ManifestXml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            string stubExe = Path.Combine(tempOut, "_setup_stub.exe");

            var cscArgs = new List<string>
            {
                "/nologo", "/optimize+", "/debug-", "/platform:x64", "/target:winexe",
                $"/win32icon:{icoPath}",
                $"/win32manifest:{manifestPath}",
                $"/resource:{bannerPath},qubit_vault_banner.png",
                $"/out:{stubExe}",
                "/r:System.Windows.Forms.dll",
                "/r:System.Drawing.dll",
                "/r:System.IO.Compression.dll",
                "/r:Microsoft.CSharp.dll",
            };
            if (File.Exists(licensePath))
                cscArgs.Add($"/resource:{licensePath},LICENSE.txt");
            if (File.Exists(noticePath))
                cscArgs.Add($"/resource:{noticePath},NOTICE.txt");
            cscArgs.Add(stubSrcCs);
            RunProcess(cscExe, cscArgs);

            string payloadZip = Path.Combine(tempOut, "_payload.zip");
            using (var fsZip = new FileStream(payloadZip, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var za = new ZipArchive(fsZip, ZipArchiveMode.Create))
            {
                za.CreateEntryFromFile(standaloneWinExe, "QubitVault.exe", CompressionLevel.Optimal);
                if (File.Exists(licensePath))
                    za.CreateEntryFromFile(licensePath, "LICENSE", CompressionLevel.Optimal);
                if (File.Exists(noticePath))
                    za.CreateEntryFromFile(noticePath, "NOTICE", CompressionLevel.Optimal);
            }

            byte[] stubBytes = File.ReadAllBytes(stubExe);
            byte[] zipBytes = File.ReadAllBytes(payloadZip);
            byte[] zipSha384 = SHA384.HashData(zipBytes); // 48-byte NIST PQC-baseline payload integrity digest

            // QVSETUP3 64-byte footer: [8B zipLen LE] + [48B SHA-384(zipBytes)] + [8B "QVSETUP3"]
            string setupOutExe = Path.Combine(distDir, "QubitVault-Setup.exe");
            using (var outFs = new FileStream(setupOutExe, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                outFs.Write(stubBytes);
                outFs.Write(zipBytes);
                Span<byte> footer = stackalloc byte[64];
                BinaryPrimitives.WriteInt64LittleEndian(footer[..8], zipBytes.LongLength);
                zipSha384.CopyTo(footer[8..56]);
                Encoding.ASCII.GetBytes("QVSETUP3").CopyTo(footer[56..64]);
                outFs.Write(footer);
            }

            Console.WriteLine($"Packaged Standalone Windows EXE : {standaloneWinExe} ({new FileInfo(standaloneWinExe).Length:N0} B)");
            Console.WriteLine($"Packaged Windows Installer EXE  : {setupOutExe} ({new FileInfo(setupOutExe).Length:N0} B · SHA-384 sealed)");
            Console.WriteLine($"Packaged Standalone Linux Binary: {standaloneLinBin} ({new FileInfo(standaloneLinBin).Length:N0} B)");

            // 5. On Windows dev/build hosts where QUBIT VAULT is already installed, automatically upgrade the local
            //    installation in place (unless --skip-local-sync is passed or an active GUI/wipe job is running)
            //    so Start Menu, Explorer right-click, PATH, and --watch-usb never lag behind dist\!
            if (OperatingSystem.IsWindows() && !args.Any(a => a.Equals("--skip-local-sync", StringComparison.OrdinalIgnoreCase)))
                TryAutoSyncExistingLocalWindowsInstall(setupOutExe);

            return 0;
        }
        finally
        {
            try { Directory.Delete(tempOut, recursive: true); } catch { }
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void TryAutoSyncExistingLocalWindowsInstall(string setupOutExe)
    {
        try
        {
            using var hklmKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\QubitVault");
            using var hkcuKey = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\QubitVault");
            string pfExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "QubitVault", "QubitVault.exe");
            string usrExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "QubitVault", "QubitVault.exe");

            bool hasSys = hklmKey is not null || File.Exists(pfExe);
            bool hasUsr = hkcuKey is not null || File.Exists(usrExe);
            if (!hasSys && !hasUsr)
                return;

            // Never interrupt an active drive wipe or open interactive QubitVault GUI window during background build packaging
            DateTime wipeCutoff = DateTime.UtcNow.AddSeconds(-75);
            if (Directory.GetDirectories(Path.GetTempPath(), "qv_wipe_ipc_*")
                .Any(d => File.Exists(Path.Combine(d, "progress.txt")) && File.GetLastWriteTimeUtc(Path.Combine(d, "progress.txt")) >= wipeCutoff))
            {
                Console.WriteLine("Skipped automatic local install sync because an active drive wipe is currently running.");
                return;
            }

            bool hasOpenGuiWindow = Process.GetProcessesByName("QubitVault").Any(p =>
            {
                try { return p.MainWindowHandle != IntPtr.Zero; }
                catch { return false; }
                finally { p.Dispose(); }
            });
            if (hasOpenGuiWindow)
            {
                Console.WriteLine("Skipped automatic local install sync while a QUBIT VAULT GUI window is open (run dist\\QubitVault-Setup.exe --silent once closed).");
                return;
            }

            bool isAdmin = false;
            try
            {
                using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                isAdmin = new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { }

            if (hasSys && !isAdmin)
            {
                Console.WriteLine("Note: System-wide QUBIT VAULT install detected; run dist\\QubitVault-Setup.exe to elevate and sync Program Files.");
                return;
            }

            string scopeFlag = hasSys ? "--system" : "--user";
            RunProcess(setupOutExe, ["--silent", scopeFlag]);
            string activeExe = hasSys ? pfExe : usrExe;
            if (File.Exists(activeExe))
            {
                try
                {
                    Process.Start(new ProcessStartInfo(activeExe, "--watch-usb")
                    {
                        WorkingDirectory = Path.GetDirectoryName(activeExe) ?? "",
                        UseShellExecute = true,
                        WindowStyle = ProcessWindowStyle.Hidden,
                    });
                }
                catch { }
            }
            Console.WriteLine($"Auto-synced installed Windows QUBIT VAULT ({scopeFlag}) + retired any duplicate older copy.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Warning: Local install auto-sync skipped: {ex.Message}");
        }
    }

    private static void RunProcess(string fileName, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (string a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi)!;
        string so = proc.StandardOutput.ReadToEnd();
        string se = proc.StandardError.ReadToEnd();
        proc.WaitForExit(180_000);
        if (proc.ExitCode != 0)
            throw new InvalidOperationException($"{Path.GetFileName(fileName)} failed ({proc.ExitCode}): {(string.IsNullOrWhiteSpace(se) ? so : se)}");
    }
}
