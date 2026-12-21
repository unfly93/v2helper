using System.Collections;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace V2Helper;

public static class SystemServices
{
    public const string FwPrefix = "V2Helper_NoPhysUDP_";
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    public static bool IsAdmin()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static void RefreshWinInet()
    {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
    }

    public static void SetSystemPac(string pacUrl)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
        if (key == null) return;
        key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
        key.SetValue("AutoConfigURL", pacUrl, RegistryValueKind.String);
        RefreshWinInet();
    }

    public static void ClearSystemPac()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
            key?.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
            RefreshWinInet();
        }
        catch { }
    }

    public static string DetectV2RayNDir()
    {
        foreach (var p in Process.GetProcessesByName("v2rayN"))
        {
            try
            {
                string? exePath = p.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(exePath))
                {
                    string? dir = Path.GetDirectoryName(exePath);
                    if (!string.IsNullOrWhiteSpace(dir)) return dir;
                }
            }
            catch { }
            finally { p.Dispose(); }
        }
        return "";
    }

    public static List<string> GetConnectedInterfaces()
    {
        try
        {
            string[] ignoreKeywords =
            [
                "wfp ", "qos packet scheduler", "lightweight filter", "filter driver",
                "hyper-v virtual switch", "vswitch", "vethernet",
                "virtual filtering platform", "npcap", "teredo",
                "isatap", "6to4", "本地连接*", "local area connection*"
            ];

            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                            n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                            n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
                .Select(n => n.Name)
                .Where(name => !ignoreKeywords.Any(k => name.Contains(k, StringComparison.OrdinalIgnoreCase)))
                .Distinct()
                .ToList();
        }
        catch { return []; }
    }

    public static List<object> ListRunningProcesses()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<(string Name, string Path)>();

        foreach (var p in Process.GetProcesses())
        {
            try
            {
                string? path = p.MainModule?.FileName;
                if (string.IsNullOrWhiteSpace(path)) continue;
                string low = path.ToLowerInvariant();
                if (low.StartsWith(@"c:\windows\system32") || low.StartsWith(@"c:\windows\syswow64")) continue;
                if (seen.Add(path))
                    list.Add((p.ProcessName, path));
            }
            catch { }
            finally { p.Dispose(); }
        }

        return list.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
                   .Select(x => (object)new { name = x.Name, path = x.Path })
                   .ToList();
    }

    private static List<string> ExtractComInterfaces(object? rawInterfaces)
    {
        var ifaces = new List<string>();
        if (rawInterfaces == null) return ifaces;

        if (rawInterfaces is object[] arr)
        {
            foreach (var item in arr)
            {
                string? s = item?.ToString();
                if (!string.IsNullOrWhiteSpace(s)) ifaces.Add(s);
            }
            return ifaces;
        }

        if (rawInterfaces is IEnumerable enumerable)
        {
            foreach (var item in enumerable)
            {
                string? s = item?.ToString();
                if (!string.IsNullOrWhiteSpace(s)) ifaces.Add(s);
            }
            return ifaces;
        }

        string? single = rawInterfaces.ToString();
        if (!string.IsNullOrWhiteSpace(single)) ifaces.Add(single);
        return ifaces;
    }

    public static List<object> ListFirewallRules()
    {
        var result = new List<object>();
        try
        {
            Type? policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (policyType == null) return result;
            dynamic policy = Activator.CreateInstance(policyType)!;
            foreach (dynamic rule in policy.Rules)
            {
                string name = rule.Name ?? "";
                if (!name.StartsWith(FwPrefix, StringComparison.OrdinalIgnoreCase)) continue;
                var ifaces = ExtractComInterfaces((object?)rule.Interfaces);
                result.Add(new
                {
                    name,
                    enabled = (bool)rule.Enabled,
                    program = (string)(rule.ApplicationName ?? ""),
                    interfaces = ifaces
                });
            }
        }
        catch { }
        return result;
    }

    private static string PsQuote(string s) => "'" + s.Replace("'", "''") + "'";

    private static void RunElevatedPowerShell(string script)
    {
        string wrapped = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;\n" + script;
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped));
        var psi = new ProcessStartInfo("powershell.exe")
        {
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden
        };
        using var proc = Process.Start(psi) ?? throw new Exception(L10n.T("无法启动提权进程", "Failed to start elevated process."));
        proc.WaitForExit(20000);
        if (proc.ExitCode != 0) throw new Exception(L10n.T($"PowerShell 退出码: {proc.ExitCode}", $"PowerShell exited with code: {proc.ExitCode}"));
    }

    public static (bool Ok, string Message) AddFirewallRule(string programPath, List<string> interfaces)
    {
        string prog = programPath.Trim().Trim('"', '\'');
        if (string.IsNullOrWhiteSpace(prog) || !prog.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return (false, L10n.T("请输入有效的 .exe 程序路径", "Please enter a valid .exe program path."));
        if (interfaces.Count == 0)
            return (false, L10n.T("请至少选择一个物理网卡", "Please select at least one physical NIC."));

        string exeName = Path.GetFileNameWithoutExtension(prog);
        string hash = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(prog.ToLowerInvariant())))[..6].ToLowerInvariant();
        string ruleName = $"{FwPrefix}{exeName}_{hash}";

        try
        {
            if (IsAdmin())
            {
                dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
                try { policy.Rules.Remove(ruleName); } catch { }
                dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule")!)!;
                rule.Name = ruleName;
                rule.Direction = 2; // Outbound
                rule.Action = 0;    // Block
                rule.Protocol = 17; // UDP
                rule.ApplicationName = prog;
                rule.Interfaces = interfaces.Cast<object>().ToArray();
                rule.Profiles = 0x7fffffff; // All
                rule.Enabled = true;
                policy.Rules.Add(rule);
            }
            else
            {
                string ifArr = "@(" + string.Join(",", interfaces.Select(PsQuote)) + ")";
                string ps =
                    $"Remove-NetFirewallRule -DisplayName {PsQuote(ruleName)} -ErrorAction SilentlyContinue; " +
                    $"New-NetFirewallRule -DisplayName {PsQuote(ruleName)} -Direction Outbound -Action Block -Protocol UDP " +
                    $"-Program {PsQuote(prog)} -InterfaceAlias {ifArr} -Profile Any | Out-Null";
                RunElevatedPowerShell(ps);
            }
            return (true, ruleName);
        }
        catch (Exception ex)
        {
            return (false, L10n.T($"添加失败: {ex.Message}", $"Failed to add rule: {ex.Message}"));
        }
    }

    public static (bool Ok, string Message) ToggleFirewallRule(string ruleName, bool enabled)
    {
        if (!ruleName.StartsWith(FwPrefix, StringComparison.OrdinalIgnoreCase))
            return (false, L10n.T("仅允许操作本工具创建的规则", "Only rules created by this tool can be modified."));
        try
        {
            if (IsAdmin())
            {
                dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
                dynamic rule = policy.Rules.Item(ruleName);
                rule.Enabled = enabled;
            }
            else
            {
                string val = enabled ? "True" : "False";
                RunElevatedPowerShell($"Set-NetFirewallRule -DisplayName {PsQuote(ruleName)} -Enabled {val}");
            }
            return (true, "ok");
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    public static (bool Ok, string Message) DeleteFirewallRule(string ruleName)
    {
        if (!ruleName.StartsWith(FwPrefix, StringComparison.OrdinalIgnoreCase))
            return (false, L10n.T("仅允许删除本工具创建的规则", "Only rules created by this tool can be deleted."));
        try
        {
            if (IsAdmin())
            {
                dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
                policy.Rules.Remove(ruleName);
            }
            else
            {
                RunElevatedPowerShell($"Remove-NetFirewallRule -DisplayName {PsQuote(ruleName)} -ErrorAction SilentlyContinue");
            }
            return (true, "ok");
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    public static (List<string> AddedRules, List<string> Programs) SyncNewInterfacesToExistingRules(
        IEnumerable<string> newInterfaces,
        IEnumerable<string> allPhysicalInterfaces)
    {
        var addedRules = new List<string>();
        var touchedPrograms = new List<string>();

        var newList = newInterfaces
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (newList.Count == 0) return (addedRules, touchedPrograms);

        var physSet = new HashSet<string>(
            allPhysicalInterfaces.Where(s => !string.IsNullOrWhiteSpace(s)),
            StringComparer.OrdinalIgnoreCase);

        var existingRules = ListFirewallRules();
        var byProgram = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

        foreach (dynamic rule in existingRules)
        {
            string prog = (string)(rule.program ?? "");
            if (string.IsNullOrWhiteSpace(prog)) continue;
            if (!byProgram.TryGetValue(prog, out var ifSet))
            {
                ifSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                byProgram[prog] = ifSet;
            }
            if (rule.interfaces is IEnumerable ifList)
            {
                foreach (var item in ifList)
                {
                    string? nic = item?.ToString();
                    if (!string.IsNullOrWhiteSpace(nic) && physSet.Contains(nic))
                        ifSet.Add(nic);
                }
            }
        }

        foreach (var (prog, ifSet) in byProgram)
        {
            int beforeCount = ifSet.Count;
            foreach (var nic in newList) ifSet.Add(nic);
            if (ifSet.Count == beforeCount) continue;

            var (ok, ruleName) = AddFirewallRule(prog, ifSet.ToList());
            if (ok)
            {
                addedRules.Add(ruleName);
                touchedPrograms.Add(Path.GetFileName(prog));
            }
        }

        return (addedRules, touchedPrograms);
    }
}
