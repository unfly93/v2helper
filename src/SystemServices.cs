using System.Collections;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using Microsoft.Win32;

namespace V2Helper;

public record InterfaceInfo(string Name, string Description);

public record BrowserInfo(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("path")] string Path);

public record FirewallRuleInfo(
    string Name,
    bool Enabled,
    string Program,
    List<string> Interfaces);

public record V2NodeInfo(
    string IndexId,
    string Remarks,
    string SubId,
    string SubRemarks,
    int SubSort,
    int Sort,
    int? DbDelayMs = null);

public record V2RoutingInfo(
    string Id,
    string Remarks,
    int Sort,
    bool IsActive);

public record V2ActiveRoutingDomains(
    string RoutingId,
    string RoutingRemarks,
    List<string> ExternalProxyDomains,
    List<string> ExternalDirectDomains,
    List<string> ManagedProxyDomains,
    List<string> ManagedDirectDomains);

public static class SystemServices
{
    public const string FwPrefix = "V2Helper_NoPhysUDP_";
    public const string ManagedProxyRemark = "v2helper_force_proxy";
    public const string ManagedDirectRemark = "v2helper_force_direct";
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    private static readonly string[] IgnoreNicKeywords =
    [
        "wfp ", "qos packet scheduler", "lightweight filter", "filter driver",
        "hyper-v virtual switch", "vswitch", "vethernet",
        "virtual filtering platform", "npcap", "teredo",
        "isatap", "6to4", "本地连接*", "local area connection*"
    ];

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

    public const string DefaultProxyOverride =
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    public static void SetSystemPac(string pacUrl)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
        if (key == null) return;
        key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
        key.SetValue("AutoConfigURL", pacUrl, RegistryValueKind.String);
        RefreshWinInet();
    }

    public static void SetSystemFixedProxy(string host, int port, string? proxyOverride = null)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
        if (key == null) return;
        key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
        key.SetValue("ProxyServer", $"{host}:{port}", RegistryValueKind.String);
        key.SetValue("ProxyOverride", string.IsNullOrWhiteSpace(proxyOverride) ? DefaultProxyOverride : proxyOverride, RegistryValueKind.String);
        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        RefreshWinInet();
    }

    public static void ClearSystemProxy()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
            if (key == null) return;
            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
            RefreshWinInet();
        }
        catch { }
    }

    public static void ClearSystemPac() => ClearSystemProxy();

    public static void OpenInBrowser(string url)
    {
        string[] chromeCandidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Google\Chrome\Application\chrome.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Google\Chrome\Application\chrome.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Google\Chrome\Application\chrome.exe")
        ];

        string? chrome = chromeCandidates.FirstOrDefault(File.Exists);
        if (!string.IsNullOrWhiteSpace(chrome))
        {
            try
            {
                var psi = new ProcessStartInfo(chrome) { UseShellExecute = false };
                psi.ArgumentList.Add(url);
                Process.Start(psi);
                return;
            }
            catch { }
        }

        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch { }
    }

    public static List<BrowserInfo> DetectBrowsers()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        (string Name, string[] Paths)[] candidates =
        [
            ("Chrome", [
                Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(pf86, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(local, @"Google\Chrome\Application\chrome.exe")
            ]),
            ("Edge", [
                Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe")
            ]),
            ("Brave", [
                Path.Combine(pf, @"BraveSoftware\Brave-Browser\Application\brave.exe"),
                Path.Combine(local, @"BraveSoftware\Brave-Browser\Application\brave.exe")
            ]),
            ("Firefox", [
                Path.Combine(pf, @"Mozilla Firefox\firefox.exe"),
                Path.Combine(pf86, @"Mozilla Firefox\firefox.exe")
            ])
        ];

        var found = new List<BrowserInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (name, paths) in candidates)
        {
            string? hit = paths.FirstOrDefault(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p));
            if (hit != null && seen.Add(hit))
                found.Add(new BrowserInfo(name, hit));
        }

        return found;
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

    public static List<InterfaceInfo> GetConnectedInterfaceInfos()
    {
        try
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<InterfaceInfo>();

            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up) continue;
                if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    n.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                    continue;

                string name = (n.Name ?? "").Trim();
                string desc = (n.Description ?? "").Trim();
                if (string.IsNullOrEmpty(name)) continue;

                if (IgnoreNicKeywords.Any(k =>
                        name.Contains(k, StringComparison.OrdinalIgnoreCase) ||
                        desc.Contains(k, StringComparison.OrdinalIgnoreCase)))
                    continue;

                if (seen.Add(name))
                    list.Add(new InterfaceInfo(name, desc));
            }

            return list;
        }
        catch { return []; }
    }

    public static bool IsConflictNic(InterfaceInfo info, IEnumerable<string>? excludeKeywords)
    {
        if (excludeKeywords == null) return false;
        foreach (var k in excludeKeywords)
        {
            if (string.IsNullOrWhiteSpace(k)) continue;
            if (info.Name.Contains(k, StringComparison.OrdinalIgnoreCase) ||
                info.Description.Contains(k, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static bool IsTunInterface(InterfaceInfo info, IEnumerable<string> keywords, IEnumerable<string>? excludeKeywords = null)
    {
        if (IsConflictNic(info, excludeKeywords)) return false;
        foreach (var k in keywords)
        {
            if (string.IsNullOrWhiteSpace(k)) continue;
            if (info.Name.Contains(k, StringComparison.OrdinalIgnoreCase) ||
                info.Description.Contains(k, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static List<string> ListRunningConflictApps(IEnumerable<string> targetApps)
    {
        var targetMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in targetApps)
        {
            string s = (raw ?? "").Trim().Trim('"', '\'');
            if (string.IsNullOrEmpty(s)) continue;
            s = Path.GetFileName(s);
            if (!s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) s += ".exe";
            string baseName = Path.GetFileNameWithoutExtension(s);
            if (!string.IsNullOrEmpty(baseName))
                targetMap[baseName] = s.ToLowerInvariant();
        }

        var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (targetMap.Count == 0) return [];

        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (targetMap.TryGetValue(p.ProcessName, out var exeName))
                    running.Add(exeName);
            }
            catch { }
            finally { p.Dispose(); }
        }

        return running.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool? ReadV2RayNTunEnabled(string v2raynDir)
    {
        if (string.IsNullOrWhiteSpace(v2raynDir)) return null;
        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        if (!File.Exists(cfgPath)) return null;
        try
        {
            var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject;
            var tunObj = (root?["TunModeItem"] ?? root?["tunModeItem"]) as JsonObject;
            var valNode = tunObj?["EnableTun"] ?? tunObj?["enableTun"];
            return valNode?.GetValue<bool>();
        }
        catch { return null; }
    }

    public static (bool Ok, string Message) SetV2RayNTunAndRestart(string v2raynDir, bool enableTun)
    {
        if (string.IsNullOrWhiteSpace(v2raynDir) || !Directory.Exists(v2raynDir))
            return (false, L10n.T("未配置有效的 v2rayN 目录", "Valid v2rayN directory is not configured."));

        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        string exePath = Path.Combine(v2raynDir, "v2rayN.exe");
        if (!File.Exists(cfgPath))
            return (false, L10n.T($"未找到 {cfgPath}", $"Config not found: {cfgPath}"));
        if (!File.Exists(exePath))
            return (false, L10n.T($"未找到 {exePath}", $"Executable not found: {exePath}"));

        try
        {
            // 1. 先优雅关闭 v2rayN，超时再强杀，防止退出时回写旧配置
            var v2Procs = Process.GetProcessesByName("v2rayN");
            foreach (var p in v2Procs)
            {
                try { p.CloseMainWindow(); } catch { }
            }
            foreach (var p in v2Procs)
            {
                try
                {
                    if (!p.HasExited && !p.WaitForExit(3000))
                    {
                        p.Kill(entireProcessTree: true);
                        p.WaitForExit(2000);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }

            // 2. 清理位于 v2rayN 目录下的 sing-box / xray 内核进程，避免虚拟网卡残留
            string normDir = Path.GetFullPath(v2raynDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            foreach (var coreName in new[] { "sing-box", "xray" })
            {
                foreach (var p in Process.GetProcessesByName(coreName))
                {
                    try
                    {
                        string? modPath = p.MainModule?.FileName;
                        if (!string.IsNullOrEmpty(modPath) &&
                            Path.GetFullPath(modPath).StartsWith(normDir, StringComparison.OrdinalIgnoreCase))
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(1500);
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }

            Thread.Sleep(350);

            // 3. 修改 guiNConfig.json 中的 EnableTun
            var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject
                       ?? throw new InvalidDataException("Invalid guiNConfig.json");
            JsonObject tunObj;
            if (root["TunModeItem"] is JsonObject upperTun) tunObj = upperTun;
            else if (root["tunModeItem"] is JsonObject lowerTun) tunObj = lowerTun;
            else
            {
                tunObj = new JsonObject();
                root["TunModeItem"] = tunObj;
            }

            if (tunObj.ContainsKey("enableTun") && !tunObj.ContainsKey("EnableTun"))
                tunObj["enableTun"] = enableTun;
            else
                tunObj["EnableTun"] = enableTun;

            var opts = new JsonSerializerOptions { WriteIndented = true };
            File.WriteAllText(cfgPath, root.ToJsonString(opts), new UTF8Encoding(false));

            // 4. 重新启动 v2rayN
            Process.Start(new ProcessStartInfo(exePath)
            {
                UseShellExecute = true,
                WorkingDirectory = v2raynDir
            });

            return (true, "ok");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public static (string CurrentIndexId, List<V2NodeInfo> Nodes) ListV2RayNNodes(string v2raynDir)
    {
        if (string.IsNullOrWhiteSpace(v2raynDir)) return ("", []);
        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        string dbPath = Path.Combine(v2raynDir, "guiConfigs", "guiNDB.db");
        if (!File.Exists(dbPath)) return ("", []);

        string currentId = "";
        if (File.Exists(cfgPath))
        {
            try
            {
                var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject;
                currentId = (root?["IndexId"] ?? root?["indexId"])?.GetValue<string>()?.Trim() ?? "";
            }
            catch { }
        }

        string tmpDb = Path.Combine(Path.GetTempPath(), $"v2helper_guiNDB_{Environment.ProcessId}.db");
        try
        {
            File.Copy(dbPath, tmpDb, overwrite: true);
            foreach (var suffix in new[] { "-wal", "-shm" })
            {
                try
                {
                    if (File.Exists(dbPath + suffix))
                        File.Copy(dbPath + suffix, tmpDb + suffix, overwrite: true);
                }
                catch { }
            }

            var subs = new Dictionary<string, (string Remarks, int Sort)>(StringComparer.OrdinalIgnoreCase);
            var nodes = new List<V2NodeInfo>();

            using (var con = new SqliteConnection($"Data Source={tmpDb};Mode=ReadOnly;Pooling=False"))
            {
                con.Open();

                try
                {
                    using var subCmd = con.CreateCommand();
                    subCmd.CommandText = "SELECT id, remarks, sort FROM SubItem";
                    using var sr = subCmd.ExecuteReader();
                    while (sr.Read())
                    {
                        string sid = sr.IsDBNull(0) ? "" : (sr.GetValue(0)?.ToString()?.Trim() ?? "");
                        string srem = sr.IsDBNull(1) ? "" : (sr.GetValue(1)?.ToString()?.Trim() ?? "");
                        int ssort = !sr.IsDBNull(2) && int.TryParse(sr.GetValue(2)?.ToString(), out var sv) ? sv : 0;
                        subs[sid] = (srem, ssort);
                    }
                }
                catch { }

                var exCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    using var exColCmd = con.CreateCommand();
                    exColCmd.CommandText = "PRAGMA table_info(ProfileExItem)";
                    using var ecr = exColCmd.ExecuteReader();
                    while (ecr.Read())
                    {
                        if (!ecr.IsDBNull(1))
                            exCols.Add(ecr.GetString(1));
                    }
                }
                catch { }

                bool hasExJoin = exCols.Count > 0 && exCols.Contains("indexId");
                string sortExpr = hasExJoin && exCols.Contains("sort") ? "COALESCE(e.sort, 999999)" : "999999";
                string delayExpr = hasExJoin && exCols.Contains("delay") ? "e.delay" : "NULL";
                string joinClause = hasExJoin ? "LEFT JOIN ProfileExItem e ON p.indexId = e.indexId " : "";

                using var cmd = con.CreateCommand();
                cmd.CommandText =
                    $"SELECT p.indexId, p.remarks, p.subid, p.address, {sortExpr}, {delayExpr} " +
                    "FROM ProfileItem p " +
                    joinClause +
                    $"ORDER BY {sortExpr} ASC, p.remarks ASC";
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    string idxId = r.IsDBNull(0) ? "" : (r.GetValue(0)?.ToString()?.Trim() ?? "");
                    if (string.IsNullOrEmpty(idxId)) continue;
                    string rem = r.IsDBNull(1) ? "" : (r.GetValue(1)?.ToString()?.Trim() ?? "");
                    string subId = r.IsDBNull(2) ? "" : (r.GetValue(2)?.ToString()?.Trim() ?? "");
                    string addr = r.IsDBNull(3) ? "" : (r.GetValue(3)?.ToString()?.Trim() ?? "");
                    int sortVal = !r.IsDBNull(4) && int.TryParse(r.GetValue(4)?.ToString(), out var nv) ? nv : 999999;
                    int? dbDelayMs = !r.IsDBNull(5) && int.TryParse(r.GetValue(5)?.ToString(), out var dv) && dv > 0
                        ? dv
                        : null;
                    string label = !string.IsNullOrEmpty(rem) ? rem : (!string.IsNullOrEmpty(addr) ? addr : idxId);
                    var (subName, subSort) = subs.TryGetValue(subId, out var s) ? s : ("", 999999);
                    nodes.Add(new V2NodeInfo(idxId, label, subId, subName, subSort, sortVal, dbDelayMs));
                }
            }

            nodes = nodes
                .OrderBy(x => x.SubSort)
                .ThenBy(x => x.Sort)
                .ThenBy(x => x.Remarks, StringComparer.OrdinalIgnoreCase)
                .ToList();
            return (currentId, nodes);
        }
        catch
        {
            return (currentId, []);
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                try { if (File.Exists(tmpDb + suffix)) File.Delete(tmpDb + suffix); } catch { }
            }
        }
    }

    public static (bool Ok, string Message) SwitchV2RayNNodeAndRestart(string v2raynDir, string indexId, string subId)
    {
        if (string.IsNullOrWhiteSpace(v2raynDir) || !Directory.Exists(v2raynDir))
            return (false, L10n.T("未配置有效的 v2rayN 目录", "Valid v2rayN directory is not configured."));

        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        string exePath = Path.Combine(v2raynDir, "v2rayN.exe");
        if (!File.Exists(cfgPath) || !File.Exists(exePath))
            return (false, L10n.T("未找到 v2rayN 配置或主程序", "v2rayN config or executable not found."));

        try
        {
            var v2Procs = Process.GetProcessesByName("v2rayN");
            foreach (var p in v2Procs)
            {
                try { p.CloseMainWindow(); } catch { }
            }
            foreach (var p in v2Procs)
            {
                try
                {
                    if (!p.HasExited && !p.WaitForExit(3000))
                    {
                        p.Kill(entireProcessTree: true);
                        p.WaitForExit(2000);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }

            string normDir = Path.GetFullPath(v2raynDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            foreach (var coreName in new[] { "sing-box", "xray" })
            {
                foreach (var p in Process.GetProcessesByName(coreName))
                {
                    try
                    {
                        string? modPath = p.MainModule?.FileName;
                        if (!string.IsNullOrEmpty(modPath) &&
                            Path.GetFullPath(modPath).StartsWith(normDir, StringComparison.OrdinalIgnoreCase))
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(1500);
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }

            Thread.Sleep(350);

            var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject
                       ?? throw new InvalidDataException("Invalid guiNConfig.json");

            if (root.ContainsKey("indexId") && !root.ContainsKey("IndexId"))
                root["indexId"] = indexId;
            else
                root["IndexId"] = indexId;

            if (subId != null)
            {
                if (root.ContainsKey("subIndexId") && !root.ContainsKey("SubIndexId"))
                    root["subIndexId"] = subId;
                else if (root.ContainsKey("SubIndexId") || !string.IsNullOrEmpty(subId))
                    root["SubIndexId"] = subId;
            }

            var opts = new JsonSerializerOptions { WriteIndented = true };
            File.WriteAllText(cfgPath, root.ToJsonString(opts), new UTF8Encoding(false));

            Process.Start(new ProcessStartInfo(exePath)
            {
                UseShellExecute = true,
                WorkingDirectory = v2raynDir
            });

            return (true, "ok");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public static (string CurrentRoutingId, List<V2RoutingInfo> Routings) ListV2RayNRoutings(string v2raynDir)
    {
        if (string.IsNullOrWhiteSpace(v2raynDir)) return ("", []);
        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        string dbPath = Path.Combine(v2raynDir, "guiConfigs", "guiNDB.db");
        if (!File.Exists(dbPath)) return ("", []);

        string fallbackId = "";
        if (File.Exists(cfgPath))
        {
            try
            {
                var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject;
                var rb = (root?["RoutingBasicItem"] ?? root?["routingBasicItem"]) as JsonObject;
                fallbackId = (rb?["RoutingIndexId"] ?? rb?["routingIndexId"])?.GetValue<string>()?.Trim() ?? "";
            }
            catch { }
        }

        string tmpDb = Path.Combine(Path.GetTempPath(), $"v2helper_guiNDB_routing_{Environment.ProcessId}.db");
        try
        {
            File.Copy(dbPath, tmpDb, overwrite: true);
            foreach (var suffix in new[] { "-wal", "-shm" })
            {
                try
                {
                    if (File.Exists(dbPath + suffix))
                        File.Copy(dbPath + suffix, tmpDb + suffix, overwrite: true);
                }
                catch { }
            }

            var rawList = new List<(V2RoutingInfo Info, bool Enabled)>();
            using (var con = new SqliteConnection($"Data Source={tmpDb};Mode=ReadOnly;Pooling=False"))
            {
                con.Open();
                using var cmd = con.CreateCommand();
                cmd.CommandText =
                    "SELECT id, remarks, COALESCE(sort, 999999), COALESCE(IsActive, 0), COALESCE(enabled, 1) " +
                    "FROM RoutingItem " +
                    "WHERE COALESCE(locked, 0) = 0 " +
                    "ORDER BY COALESCE(sort, 999999) ASC, remarks ASC";
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    string id = r.IsDBNull(0) ? "" : (r.GetValue(0)?.ToString()?.Trim() ?? "");
                    if (string.IsNullOrEmpty(id)) continue;
                    string rem = r.IsDBNull(1) ? "" : (r.GetValue(1)?.ToString()?.Trim() ?? "");
                    if (rem.Equals("locked", StringComparison.OrdinalIgnoreCase)) continue;
                    int sortVal = !r.IsDBNull(2) && int.TryParse(r.GetValue(2)?.ToString(), out var sv) ? sv : 999999;
                    bool isActive = !r.IsDBNull(3) && int.TryParse(r.GetValue(3)?.ToString(), out var av) && av != 0;
                    bool enabled = r.IsDBNull(4) || !int.TryParse(r.GetValue(4)?.ToString(), out var ev) || ev != 0;
                    string label = string.IsNullOrEmpty(rem) ? id : rem;
                    rawList.Add((new V2RoutingInfo(id, label, sortVal, isActive), enabled));
                }
            }

            var enabledOnly = rawList.Where(x => x.Enabled).Select(x => x.Info).ToList();
            var list = enabledOnly.Count > 0 ? enabledOnly : rawList.Select(x => x.Info).ToList();
            string currentId = list.FirstOrDefault(x => x.IsActive)?.Id ?? fallbackId;
            return (currentId, list);
        }
        catch
        {
            return (fallbackId, []);
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                try { if (File.Exists(tmpDb + suffix)) File.Delete(tmpDb + suffix); } catch { }
            }
        }
    }

    public static (bool Ok, string Message) SwitchV2RayNRoutingAndRestart(string v2raynDir, string routingId)
    {
        if (string.IsNullOrWhiteSpace(v2raynDir) || !Directory.Exists(v2raynDir))
            return (false, L10n.T("未配置有效的 v2rayN 目录", "Valid v2rayN directory is not configured."));

        string dbPath = Path.Combine(v2raynDir, "guiConfigs", "guiNDB.db");
        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        string exePath = Path.Combine(v2raynDir, "v2rayN.exe");
        if (!File.Exists(dbPath) || !File.Exists(exePath))
            return (false, L10n.T("未找到 v2rayN 数据库或主程序", "v2rayN database or executable not found."));

        try
        {
            var v2Procs = Process.GetProcessesByName("v2rayN");
            foreach (var p in v2Procs)
            {
                try { p.CloseMainWindow(); } catch { }
            }
            foreach (var p in v2Procs)
            {
                try
                {
                    if (!p.HasExited && !p.WaitForExit(3000))
                    {
                        p.Kill(entireProcessTree: true);
                        p.WaitForExit(2000);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }

            string normDir = Path.GetFullPath(v2raynDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            foreach (var coreName in new[] { "sing-box", "xray" })
            {
                foreach (var p in Process.GetProcessesByName(coreName))
                {
                    try
                    {
                        string? modPath = p.MainModule?.FileName;
                        if (!string.IsNullOrEmpty(modPath) &&
                            Path.GetFullPath(modPath).StartsWith(normDir, StringComparison.OrdinalIgnoreCase))
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(1500);
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }

            Thread.Sleep(350);

            using (var con = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                con.Open();
                using var tx = con.BeginTransaction();
                using (var clearCmd = con.CreateCommand())
                {
                    clearCmd.Transaction = tx;
                    clearCmd.CommandText = "UPDATE RoutingItem SET IsActive = 0 WHERE COALESCE(locked, 0) = 0";
                    clearCmd.ExecuteNonQuery();
                }
                using (var setCmd = con.CreateCommand())
                {
                    setCmd.Transaction = tx;
                    setCmd.CommandText = "UPDATE RoutingItem SET IsActive = 1 WHERE id = $id";
                    setCmd.Parameters.AddWithValue("$id", routingId);
                    setCmd.ExecuteNonQuery();
                }
                tx.Commit();
            }

            if (File.Exists(cfgPath))
            {
                try
                {
                    var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject;
                    var rb = (root?["RoutingBasicItem"] ?? root?["routingBasicItem"]) as JsonObject;
                    if (rb != null)
                    {
                        string? key = rb.ContainsKey("RoutingIndexId") ? "RoutingIndexId"
                                    : (rb.ContainsKey("routingIndexId") ? "routingIndexId" : null);
                        if (key != null && !string.IsNullOrWhiteSpace(rb[key]?.GetValue<string>()))
                        {
                            rb[key] = routingId;
                            var opts = new JsonSerializerOptions { WriteIndented = true };
                            File.WriteAllText(cfgPath, root!.ToJsonString(opts), new UTF8Encoding(false));
                        }
                    }
                }
                catch { }
            }

            Process.Start(new ProcessStartInfo(exePath)
            {
                UseShellExecute = true,
                WorkingDirectory = v2raynDir
            });

            return (true, "ok");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static string? NormalizeRoutingDomainToken(string raw)
    {
        string s = (raw ?? "").Trim();
        if (string.IsNullOrEmpty(s)) return null;

        if (s.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase) ||
            s.StartsWith("ext:", StringComparison.OrdinalIgnoreCase) ||
            s.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (s.StartsWith("domain:", StringComparison.OrdinalIgnoreCase))
            s = s[7..];
        else if (s.StartsWith("full:", StringComparison.OrdinalIgnoreCase))
            s = s[5..];

        s = s.Trim().Trim('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(s) || !s.Contains('.') ||
            s.Contains(' ') || s.Contains('/') || s.Contains(':'))
        {
            return null;
        }

        return s;
    }

    public static V2ActiveRoutingDomains ReadActiveV2RayNRoutingDomains(string v2raynDir)
    {
        var empty = new V2ActiveRoutingDomains("", "", [], [], [], []);
        if (string.IsNullOrWhiteSpace(v2raynDir)) return empty;

        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        string dbPath = Path.Combine(v2raynDir, "guiConfigs", "guiNDB.db");
        if (!File.Exists(dbPath)) return empty;

        string fallbackId = "";
        if (File.Exists(cfgPath))
        {
            try
            {
                var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject;
                var rb = (root?["RoutingBasicItem"] ?? root?["routingBasicItem"]) as JsonObject;
                fallbackId = (rb?["RoutingIndexId"] ?? rb?["routingIndexId"])?.GetValue<string>()?.Trim() ?? "";
            }
            catch { }
        }

        string tmpDb = Path.Combine(Path.GetTempPath(), $"v2helper_guiNDB_rtread_{Environment.ProcessId}_{Guid.NewGuid():N}.db");
        try
        {
            File.Copy(dbPath, tmpDb, overwrite: true);
            foreach (var suffix in new[] { "-wal", "-shm" })
            {
                try
                {
                    if (File.Exists(dbPath + suffix))
                        File.Copy(dbPath + suffix, tmpDb + suffix, overwrite: true);
                }
                catch { }
            }

            string routingId = "";
            string routingRemarks = "";
            string ruleSetJson = "";

            using (var con = new SqliteConnection($"Data Source={tmpDb};Mode=ReadOnly;Pooling=False"))
            {
                con.Open();
                using (var cmd = con.CreateCommand())
                {
                    cmd.CommandText =
                        "SELECT id, remarks, ruleSet FROM RoutingItem " +
                        "WHERE COALESCE(locked, 0) = 0 AND COALESCE(IsActive, 0) != 0 " +
                        "LIMIT 1";
                    using var r = cmd.ExecuteReader();
                    if (r.Read())
                    {
                        routingId = r.IsDBNull(0) ? "" : (r.GetValue(0)?.ToString()?.Trim() ?? "");
                        routingRemarks = r.IsDBNull(1) ? "" : (r.GetValue(1)?.ToString()?.Trim() ?? "");
                        ruleSetJson = r.IsDBNull(2) ? "" : (r.GetValue(2)?.ToString() ?? "");
                    }
                }

                if (string.IsNullOrEmpty(routingId) && !string.IsNullOrEmpty(fallbackId))
                {
                    using var cmd = con.CreateCommand();
                    cmd.CommandText = "SELECT id, remarks, ruleSet FROM RoutingItem WHERE id = $id LIMIT 1";
                    cmd.Parameters.AddWithValue("$id", fallbackId);
                    using var r = cmd.ExecuteReader();
                    if (r.Read())
                    {
                        routingId = r.IsDBNull(0) ? "" : (r.GetValue(0)?.ToString()?.Trim() ?? "");
                        routingRemarks = r.IsDBNull(1) ? "" : (r.GetValue(1)?.ToString()?.Trim() ?? "");
                        ruleSetJson = r.IsDBNull(2) ? "" : (r.GetValue(2)?.ToString() ?? "");
                    }
                }
            }

            if (string.IsNullOrEmpty(routingId) || string.IsNullOrWhiteSpace(ruleSetJson))
                return new V2ActiveRoutingDomains(routingId, routingRemarks, [], [], [], []);

            var extProxy = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var extDirect = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var managedProxy = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var managedDirect = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var arr = JsonNode.Parse(ruleSetJson) as JsonArray;
            if (arr != null)
            {
                foreach (var node in arr)
                {
                    if (node is not JsonObject obj) continue;
                    var enabledNode = obj["Enabled"] ?? obj["enabled"];
                    if (enabledNode != null)
                    {
                        try
                        {
                            if (!enabledNode.GetValue<bool>()) continue;
                        }
                        catch { }
                    }

                    string remarks = (obj["Remarks"] ?? obj["remarks"])?.GetValue<string>()?.Trim() ?? "";
                    string outbound = (obj["OutboundTag"] ?? obj["outboundTag"])?.GetValue<string>()?.Trim() ?? "";
                    var domainArr = (obj["Domain"] ?? obj["domain"]) as JsonArray;
                    if (domainArr == null || domainArr.Count == 0) continue;

                    bool isManagedProxy = remarks.Equals(ManagedProxyRemark, StringComparison.OrdinalIgnoreCase);
                    bool isManagedDirect = remarks.Equals(ManagedDirectRemark, StringComparison.OrdinalIgnoreCase);

                    foreach (var dNode in domainArr)
                    {
                        string? rawTok = dNode?.GetValue<string>();
                        if (string.IsNullOrWhiteSpace(rawTok)) continue;
                        string? dom = NormalizeRoutingDomainToken(rawTok);
                        if (string.IsNullOrEmpty(dom)) continue;

                        if (isManagedProxy) managedProxy.Add(dom);
                        else if (isManagedDirect) managedDirect.Add(dom);
                        else if (outbound.Equals("proxy", StringComparison.OrdinalIgnoreCase)) extProxy.Add(dom);
                        else if (outbound.Equals("direct", StringComparison.OrdinalIgnoreCase)) extDirect.Add(dom);
                    }
                }
            }

            return new V2ActiveRoutingDomains(
                routingId,
                routingRemarks,
                extProxy.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList(),
                extDirect.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList(),
                managedProxy.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList(),
                managedDirect.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList());
        }
        catch
        {
            return empty;
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                try { if (File.Exists(tmpDb + suffix)) File.Delete(tmpDb + suffix); } catch { }
            }
        }
    }

    private static bool IsLeadingProtectedRule(JsonObject obj)
    {
        var procArr = (obj["Process"] ?? obj["process"]) as JsonArray;
        var domArr = (obj["Domain"] ?? obj["domain"]) as JsonArray;
        var ipArr = (obj["Ip"] ?? obj["ip"]) as JsonArray;

        bool hasProc = procArr != null && procArr.Count > 0;
        bool hasDom = domArr != null && domArr.Count > 0;
        bool hasIp = ipArr != null && ipArr.Count > 0;

        if (hasProc && !hasDom && !hasIp) return true;

        if (ipArr != null)
        {
            foreach (var it in ipArr)
            {
                string? s = it?.GetValue<string>()?.Trim();
                if (string.Equals(s, "geoip:private", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        if (domArr != null)
        {
            foreach (var it in domArr)
            {
                string? s = it?.GetValue<string>()?.Trim();
                if (string.Equals(s, "geosite:private", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        return false;
    }

    private static string GenerateNumericRuleId()
    {
        Span<byte> buf = stackalloc byte[8];
        RandomNumberGenerator.Fill(buf);
        ulong v = BitConverter.ToUInt64(buf) % 9_000_000_000_000_000_000UL + 1_000_000_000_000_000_000UL;
        return v.ToString();
    }

    public static (bool Ok, string Message) SyncManagedRulesToV2RayNRoutingAndRestart(
        string v2raynDir,
        List<string> forceProxy,
        List<string> forceDirect)
    {
        if (string.IsNullOrWhiteSpace(v2raynDir) || !Directory.Exists(v2raynDir))
            return (false, L10n.T("未配置有效的 v2rayN 目录", "Valid v2rayN directory is not configured."));

        string dbPath = Path.Combine(v2raynDir, "guiConfigs", "guiNDB.db");
        string exePath = Path.Combine(v2raynDir, "v2rayN.exe");
        if (!File.Exists(dbPath) || !File.Exists(exePath))
            return (false, L10n.T("未找到 v2rayN 数据库或主程序", "v2rayN database or executable not found."));

        try
        {
            var v2Procs = Process.GetProcessesByName("v2rayN");
            foreach (var p in v2Procs)
            {
                try { p.CloseMainWindow(); } catch { }
            }
            foreach (var p in v2Procs)
            {
                try
                {
                    if (!p.HasExited && !p.WaitForExit(3000))
                    {
                        p.Kill(entireProcessTree: true);
                        p.WaitForExit(2000);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }

            string normDir = Path.GetFullPath(v2raynDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            foreach (var coreName in new[] { "sing-box", "xray" })
            {
                foreach (var p in Process.GetProcessesByName(coreName))
                {
                    try
                    {
                        string? modPath = p.MainModule?.FileName;
                        if (!string.IsNullOrEmpty(modPath) &&
                            Path.GetFullPath(modPath).StartsWith(normDir, StringComparison.OrdinalIgnoreCase))
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(1500);
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }

            Thread.Sleep(350);

            string routingRemarks = "";
            using (var con = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                con.Open();
                using var tx = con.BeginTransaction();

                string routingId = "";
                string ruleSetJson = "";
                using (var selCmd = con.CreateCommand())
                {
                    selCmd.Transaction = tx;
                    selCmd.CommandText =
                        "SELECT id, remarks, ruleSet FROM RoutingItem " +
                        "WHERE COALESCE(locked, 0) = 0 AND COALESCE(IsActive, 0) != 0 " +
                        "LIMIT 1";
                    using var r = selCmd.ExecuteReader();
                    if (r.Read())
                    {
                        routingId = r.IsDBNull(0) ? "" : (r.GetValue(0)?.ToString()?.Trim() ?? "");
                        routingRemarks = r.IsDBNull(1) ? "" : (r.GetValue(1)?.ToString()?.Trim() ?? "");
                        ruleSetJson = r.IsDBNull(2) ? "" : (r.GetValue(2)?.ToString() ?? "");
                    }
                }

                if (string.IsNullOrEmpty(routingId))
                    return (false, L10n.T("未找到当前激活的 v2rayN 路由规则", "No active v2rayN routing item found."));

                JsonArray arr;
                try
                {
                    arr = JsonNode.Parse(string.IsNullOrWhiteSpace(ruleSetJson) ? "[]" : ruleSetJson) as JsonArray
                          ?? new JsonArray();
                }
                catch
                {
                    arr = new JsonArray();
                }

                var kept = new List<JsonNode?>();
                foreach (var node in arr)
                {
                    if (node is JsonObject obj)
                    {
                        string rem = (obj["Remarks"] ?? obj["remarks"])?.GetValue<string>()?.Trim() ?? "";
                        if (rem.Equals(ManagedProxyRemark, StringComparison.OrdinalIgnoreCase) ||
                            rem.Equals(ManagedDirectRemark, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }
                    kept.Add(node?.DeepClone());
                }

                int insertIdx = 0;
                while (insertIdx < kept.Count && kept[insertIdx] is JsonObject leadObj && IsLeadingProtectedRule(leadObj))
                {
                    insertIdx++;
                }

                var proxyTokens = forceProxy
                    .Select(NormalizeRoutingDomainToken)
                    .Where(d => !string.IsNullOrEmpty(d))
                    .Cast<string>()
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Select(d => $"domain:{d}")
                    .ToList();

                var directTokens = forceDirect
                    .Select(NormalizeRoutingDomainToken)
                    .Where(d => !string.IsNullOrEmpty(d))
                    .Cast<string>()
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Select(d => $"domain:{d}")
                    .ToList();

                var newArr = new JsonArray();
                for (int i = 0; i < insertIdx; i++)
                    newArr.Add(kept[i]);

                if (proxyTokens.Count > 0)
                {
                    var domArr = new JsonArray();
                    foreach (var tok in proxyTokens) domArr.Add(tok);
                    newArr.Add(new JsonObject
                    {
                        ["Id"] = GenerateNumericRuleId(),
                        ["OutboundTag"] = "proxy",
                        ["Domain"] = domArr,
                        ["Enabled"] = true,
                        ["Remarks"] = ManagedProxyRemark
                    });
                }

                if (directTokens.Count > 0)
                {
                    var domArr = new JsonArray();
                    foreach (var tok in directTokens) domArr.Add(tok);
                    newArr.Add(new JsonObject
                    {
                        ["Id"] = GenerateNumericRuleId(),
                        ["OutboundTag"] = "direct",
                        ["Domain"] = domArr,
                        ["Enabled"] = true,
                        ["Remarks"] = ManagedDirectRemark
                    });
                }

                for (int i = insertIdx; i < kept.Count; i++)
                    newArr.Add(kept[i]);

                using var updCmd = con.CreateCommand();
                updCmd.Transaction = tx;
                updCmd.CommandText = "UPDATE RoutingItem SET ruleSet = $rs, ruleNum = $rn WHERE id = $id";
                updCmd.Parameters.AddWithValue("$rs", newArr.ToJsonString());
                updCmd.Parameters.AddWithValue("$rn", newArr.Count);
                updCmd.Parameters.AddWithValue("$id", routingId);
                updCmd.ExecuteNonQuery();

                tx.Commit();
            }

            Process.Start(new ProcessStartInfo(exePath)
            {
                UseShellExecute = true,
                WorkingDirectory = v2raynDir
            });

            return (true, string.IsNullOrEmpty(routingRemarks) ? "ok" : routingRemarks);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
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

    public static List<FirewallRuleInfo> ListFirewallRules()
    {
        var result = new List<FirewallRuleInfo>();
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
                result.Add(new FirewallRuleInfo(
                    name,
                    (bool)rule.Enabled,
                    (string)(rule.ApplicationName ?? ""),
                    ifaces));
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
        if (proc.ExitCode != 0)
            throw new Exception(L10n.T($"PowerShell 退出码: {proc.ExitCode}", $"PowerShell exited with code: {proc.ExitCode}"));
    }

    public static (bool Ok, string Message) AddFirewallRule(string programPath, List<string> interfaces, bool enabled = true)
    {
        string prog = programPath.Trim().Trim('"', '\'');
        if (string.IsNullOrWhiteSpace(prog) || !prog.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return (false, L10n.T("请输入有效的 .exe 程序路径", "Please enter a valid .exe program path."));

        var cleanIfaces = interfaces
            .Where(s => !string.IsNullOrWhiteSpace(s) && !s.Equals("Any", StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (cleanIfaces.Count == 0)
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
                rule.Interfaces = cleanIfaces.Cast<object>().ToArray();
                rule.Profiles = 0x7fffffff; // All
                rule.Enabled = enabled;
                policy.Rules.Add(rule);
            }
            else
            {
                string ifArr = "@(" + string.Join(",", cleanIfaces.Select(PsQuote)) + ")";
                string enVal = enabled ? "True" : "False";
                string ps =
                    $"Remove-NetFirewallRule -DisplayName {PsQuote(ruleName)} -ErrorAction SilentlyContinue; " +
                    $"New-NetFirewallRule -DisplayName {PsQuote(ruleName)} -Direction Outbound -Action Block -Protocol UDP " +
                    $"-Enabled {enVal} -Program {PsQuote(prog)} -InterfaceAlias {ifArr} -Profile Any | Out-Null";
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

    public static (bool Ok, List<string> UpdatedRules) SetFirewallRulesEnabled(
        IEnumerable<string> ruleNames, bool enabled, bool allowUac = false)
    {
        var valid = ruleNames
            .Where(n => !string.IsNullOrWhiteSpace(n) && n.StartsWith(FwPrefix, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (valid.Count == 0) return (true, []);
        if (!allowUac && !IsAdmin()) return (false, []);

        try
        {
            if (IsAdmin())
            {
                var updated = new List<string>();
                dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
                foreach (var name in valid)
                {
                    try
                    {
                        dynamic rule = policy.Rules.Item(name);
                        if ((bool)rule.Enabled != enabled)
                            rule.Enabled = enabled;
                        updated.Add(name);
                    }
                    catch { }
                }
                return (true, updated);
            }
            else
            {
                string val = enabled ? "True" : "False";
                string ps = string.Join("; ",
                    valid.Select(n => $"Set-NetFirewallRule -DisplayName {PsQuote(n)} -Enabled {val} -ErrorAction SilentlyContinue"));
                RunElevatedPowerShell(ps);
                return (true, valid);
            }
        }
        catch
        {
            return (false, []);
        }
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

    /// <summary>
    /// 将缺失的在线物理网卡并入现有 V2Helper_NoPhysUDP_* 规则：
    /// 1) 保留暂时离线的历史物理网卡（不洗掉），只剔除 TUN 网卡和 Any；
    /// 2) 管理员模式下原地更新 COM rule.Interfaces，保留每条规则原有的 Enabled 状态。
    /// </summary>
    public static (List<string> AddedRules, List<string> Programs) SyncNewInterfacesToExistingRules(
        IEnumerable<string> newInterfaces,
        IEnumerable<string> tunInterfaces,
        IEnumerable<string> tunKeywords,
        bool allowUac = false)
    {
        var addedRules = new List<string>();
        var touchedPrograms = new List<string>();

        var newList = newInterfaces
            .Where(s => !string.IsNullOrWhiteSpace(s) && !s.Equals("Any", StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (newList.Count == 0) return (addedRules, touchedPrograms);
        if (!allowUac && !IsAdmin()) return (addedRules, touchedPrograms);

        var tunSet = new HashSet<string>(
            tunInterfaces.Where(s => !string.IsNullOrWhiteSpace(s)),
            StringComparer.OrdinalIgnoreCase);
        var kwList = tunKeywords.Where(k => !string.IsNullOrWhiteSpace(k)).ToList();

        var existingRules = ListFirewallRules();
        if (existingRules.Count == 0) return (addedRules, touchedPrograms);

        var updates = new List<(FirewallRuleInfo Rule, List<string> MergedIfaces)>();
        foreach (var r in existingRules)
        {
            if (string.IsNullOrWhiteSpace(r.Program)) continue;

            var mergedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var nic in r.Interfaces)
            {
                if (string.IsNullOrWhiteSpace(nic)) continue;
                if (nic.Equals("Any", StringComparison.OrdinalIgnoreCase)) continue;
                if (tunSet.Contains(nic)) continue;
                if (kwList.Any(k => nic.Contains(k, StringComparison.OrdinalIgnoreCase))) continue;
                mergedSet.Add(nic);
            }

            int beforeCount = mergedSet.Count;
            foreach (var nic in newList) mergedSet.Add(nic);
            if (mergedSet.Count == beforeCount || mergedSet.Count == 0) continue;

            var merged = mergedSet.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            updates.Add((r, merged));
        }

        if (updates.Count == 0) return (addedRules, touchedPrograms);

        if (IsAdmin())
        {
            try
            {
                dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
                foreach (var (r, merged) in updates)
                {
                    bool updated = false;
                    try
                    {
                        dynamic comRule = policy.Rules.Item(r.Name);
                        comRule.Interfaces = merged.Cast<object>().ToArray();
                        updated = true;
                    }
                    catch
                    {
                        var (ok, _) = AddFirewallRule(r.Program, merged, r.Enabled);
                        updated = ok;
                    }

                    if (updated)
                    {
                        addedRules.Add(r.Name);
                        touchedPrograms.Add(Path.GetFileName(r.Program));
                    }
                }
            }
            catch { }
        }
        else if (allowUac)
        {
            var cmds = new List<string>();
            foreach (var (r, merged) in updates)
            {
                string ifArr = "@(" + string.Join(",", merged.Select(PsQuote)) + ")";
                string enVal = r.Enabled ? "True" : "False";
                cmds.Add(
                    $"Remove-NetFirewallRule -DisplayName {PsQuote(r.Name)} -ErrorAction SilentlyContinue; " +
                    $"New-NetFirewallRule -DisplayName {PsQuote(r.Name)} -Direction Outbound -Action Block -Protocol UDP " +
                    $"-Enabled {enVal} -Program {PsQuote(r.Program)} -InterfaceAlias {ifArr} -Profile Any | Out-Null");
            }
            try
            {
                RunElevatedPowerShell(string.Join("; ", cmds));
                foreach (var (r, _) in updates)
                {
                    addedRules.Add(r.Name);
                    touchedPrograms.Add(Path.GetFileName(r.Program));
                }
            }
            catch { }
        }

        return (addedRules, touchedPrograms);
    }
}
