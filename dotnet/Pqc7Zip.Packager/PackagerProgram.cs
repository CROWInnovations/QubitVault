using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;

/// <summary>
/// Pure C# Packager for QUBIT VAULT v2.0.2 (zero .ps1, .bat, .sh, or .py scripts).
/// Produces ONLY clean standalone & installer binaries inside dist\:
///   - dist\QubitVault.exe        (Windows Single-File Standalone GUI + CLI + Self-Embedding USB Vault)
///   - dist\QubitVault-Setup.exe  (Windows Single-File Graphical & Silent Installer)
///   - dist\qz-linux-x64          (Linux Single-File Standalone GUI + CLI + Self-Installer)
/// </summary>
internal static class PackagerProgram
{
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

            // 4. Compile Windows Setup stub via built-in Windows csc.exe & append compressed payload ZIP
            string cscExe = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";
            string stubSrcCs = Path.Combine(tempOut, "QubitVaultSetup.cs");
            File.Copy(Path.Combine(packagerDir, "SetupStubSource.txt"), stubSrcCs, overwrite: true);
            string stubExe = Path.Combine(tempOut, "_setup_stub.exe");

            RunProcess(cscExe, [
                "/nologo", "/optimize+", "/debug-", "/platform:x64", "/target:winexe",
                $"/win32icon:{icoPath}",
                $"/resource:{bannerPath},qubit_vault_banner.png",
                $"/out:{stubExe}",
                "/r:System.Windows.Forms.dll",
                "/r:System.Drawing.dll",
                "/r:System.IO.Compression.dll",
                "/r:Microsoft.CSharp.dll",
                stubSrcCs,
            ]);

            string payloadZip = Path.Combine(tempOut, "_payload.zip");
            using (var fsZip = new FileStream(payloadZip, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var za = new ZipArchive(fsZip, ZipArchiveMode.Create))
            {
                za.CreateEntryFromFile(standaloneWinExe, "QubitVault.exe", CompressionLevel.Optimal);
            }

            byte[] stubBytes = File.ReadAllBytes(stubExe);
            byte[] zipBytes = File.ReadAllBytes(payloadZip);
            string setupOutExe = Path.Combine(distDir, "QubitVault-Setup.exe");
            using (var outFs = new FileStream(setupOutExe, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                outFs.Write(stubBytes);
                outFs.Write(zipBytes);
                Span<byte> footer = stackalloc byte[16];
                BinaryPrimitives.WriteInt64LittleEndian(footer[..8], zipBytes.Length);
                Encoding.ASCII.GetBytes("QVSETUP2").CopyTo(footer[8..16]);
                outFs.Write(footer);
            }

            Console.WriteLine($"Packaged Standalone Windows EXE : {standaloneWinExe} ({new FileInfo(standaloneWinExe).Length:N0} B)");
            Console.WriteLine($"Packaged Windows Installer EXE  : {setupOutExe} ({new FileInfo(setupOutExe).Length:N0} B)");
            Console.WriteLine($"Packaged Standalone Linux Binary: {standaloneLinBin} ({new FileInfo(standaloneLinBin).Length:N0} B)");
            return 0;
        }
        finally
        {
            try { Directory.Delete(tempOut, recursive: true); } catch { }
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
