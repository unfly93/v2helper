using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace V2Helper;

public static class L10n
{
    public static bool IsZh { get; } =
        CultureInfo.CurrentUICulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase);

    public static string T(string zh, string en) => IsZh ? zh : en;
}

public class AppConfig
{
    [JsonPropertyName("v2rayn_dir")] public string V2RayNDir { get; set; } = "";
    [JsonPropertyName("log_dir")] public string LogDir { get; set; } = "";
    [JsonPropertyName("log_prefix")] public string LogPrefix { get; set; } = "Vaccess_";
    [JsonPropertyName("geosite_path")] public string GeositePath { get; set; } = "";
    [JsonPropertyName("geosite_tags")] public List<string> GeositeTags { get; set; } = ["CN", "APPLE-CN"];
    [JsonPropertyName("proxy_host")] public string ProxyHost { get; set; } = "127.0.0.1";
    [JsonPropertyName("proxy_port")] public int ProxyPort { get; set; } = 10808;
    [JsonPropertyName("listen_host")] public string ListenHost { get; set; } = "127.0.0.1";
    [JsonPropertyName("listen_port")] public int ListenPort { get; set; } = 18080;
    [JsonPropertyName("tun_keywords")] public List<string> TunKeywords { get; set; } = ["tun", "wintun", "sing", "v2ray", "xray", "utun"];
    [JsonPropertyName("open_browser_on_start")] public bool OpenBrowserOnStart { get; set; } = false;
    [JsonPropertyName("auto_toggle_udp_with_tun")] public bool AutoToggleUdpWithTun { get; set; } = true;
    [JsonPropertyName("tun_udp_allow_delay_ms")] public int TunUdpAllowDelayMs { get; set; } = 2500;
    [JsonPropertyName("auto_paused_fw_rules")] public List<string> AutoPausedFwRules { get; set; } = [];
    [JsonPropertyName("auto_disable_tun_with_apps")] public bool AutoDisableTunWithApps { get; set; } = true;
    [JsonPropertyName("tun_conflict_apps")] public List<string> TunConflictApps { get; set; } = ["uu.exe"];
    [JsonPropertyName("tun_conflict_nic_keywords")] public List<string> TunConflictNicKeywords { get; set; } = ["uu", "netease", "leigod", "qiyou", "xunyou", "biubiu"];
    [JsonPropertyName("xray_stats_url")] public string XrayStatsUrl { get; set; } = "";
    [JsonPropertyName("default_non_tun_proxy_mode")] public string DefaultNonTunProxyMode { get; set; } = "sysproxy";
    [JsonPropertyName("sys_proxy_unchanged")] public bool SysProxyUnchanged { get; set; } = false;
}

public class RulesData
{
    [JsonPropertyName("force_proxy")] public List<string> ForceProxy { get; set; } = [];
    [JsonPropertyName("force_direct")] public List<string> ForceDirect { get; set; } = [];
}

public record LogEntry(
    [property: JsonPropertyName("time")] string Time,
    [property: JsonPropertyName("proto")] string Proto,
    [property: JsonPropertyName("host")] string Host,
    [property: JsonPropertyName("port")] string Port,
    [property: JsonPropertyName("inbound")] string Inbound,
    [property: JsonPropertyName("outbound")] string Outbound,
    [property: JsonPropertyName("raw")] string Raw = "",
    [property: JsonPropertyName("parsed")] bool Parsed = true,
    [property: JsonPropertyName("level")] string Level = "info",
    [property: JsonPropertyName("source")] string Source = "");

public record LogStreamEvent(string EventType, LogEntry? Entry = null, string? File = null);

public record LogFileInfo(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("size")] long Size,
    [property: JsonPropertyName("updated_at_ms")] long UpdatedAtMs,
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("is_today")] bool IsToday,
    [property: JsonPropertyName("is_active")] bool IsActive);

public class HelperState
{
    private const long MaxLogBytes = 10 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    private static readonly Regex AccessRegex = new(
        @"(?<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+.*?accepted\s+(?:(?<proto>tcp|udp|https?):)?(?://)?(?<host>\[[0-9a-fA-F:]+\]|[a-zA-Z0-9\.\-]+)(?::(?<port>\d+))?(?:/\S*)?(?:\s+\[(?<inbound>[^\]]+?)\s*(?:->|>>)\s*(?<outbound>[^\]]+)\])?",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ErrorRegex = new(
        @"(?<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+.*?(?:taking detour \[(?<outbound>[^\]]+)\]|(?<default>default route))\s+for\s+\[(?<proto>tcp|udp):(?<host>\[[0-9a-fA-F:]+\]|[a-zA-Z0-9\.\-]+):(?<port>\d+)\]",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public string BaseDir { get; }
    public string ConfigPath => Path.Combine(BaseDir, "config.json");
    public string RulesPath => Path.Combine(BaseDir, "rules.json");
    public string UiIndexPath => Path.Combine(BaseDir, "ui", "index.html");

    public AppConfig Cfg { get; }
    public RulesData Rules { get; }
    public int ChinaCount { get; private set; }
    private int _bfM;
    private int _bfK;
    private string _bfB64 = "";
    private int _configVersion;

    // 锁顺序约定：始终先获取 _fwLock 再获取 _lock，绝不在 _lock 内执行 COM / PowerShell 防火墙操作
    private readonly object _lock = new();
    private readonly object _fwLock = new();
    private readonly SemaphoreSlim _syncGate = new(1, 1);

    public int PacVersion { get; private set; } = 1;
    public string PacScript { get; private set; } = "";
    public double PacSizeKb { get; private set; }
    public bool ManualPaused { get; set; }
    public bool TunActive { get; private set; }
    public List<string> TunInterfaces { get; private set; } = [];
    public List<string> ConflictInterfaces { get; private set; } = [];
    public List<string> ConnectedInterfaces { get; private set; } = [];
    private List<string> _conflictAppsRunning = [];
    private bool _conflictTunSuspended;
    private long _lastConflictActionTick;
    private int _v2OpBusy;
    private static readonly Regex LogDateTokenRegex = new(@"\d{4}-\d{2}-\d{2}", RegexOptions.Compiled);

    public LogAlertService AlertService { get; } = new();
    public LatencyProbeService LatencyProbe { get; } = new();
    public XrayStatsService XrayStats { get; } = new();

    public string CurrentMode { get; private set; } = "INIT";
    public string SysProxyMode { get; private set; } = "clear";
    private bool _lastTunForProxy;
    private bool _tunProxyBaselineInit;
    private bool _manualClearOverride;
    public string CurrentLogFile { get; private set; } = "";
    public long CurrentLogUpdatedAtMs { get; private set; }
    private string _selectedLogFile = "";
    private int _logSwitchVersion;

    private HashSet<string> _lastPhysicalInterfaces = new(StringComparer.OrdinalIgnoreCase);
    private bool _physicalBaselineInitialized;
    private string _lastSyncSig = "";
    private long _lastSyncTick;
    private long? _tunUpSinceTick;
    private bool _tunPauseApplied;
    private List<string> _autoPausedFwRules = [];
    private readonly List<string> _pendingFwNotices = [];

    private readonly Queue<LogEntry> _logs = new();
    private readonly ConcurrentDictionary<Guid, Channel<LogStreamEvent>> _subscribers = new();
    public CancellationTokenSource Cts { get; } = new();

    private string _v2RoutingRemarks = "";
    private List<string> _v2ExtProxy = [];
    private List<string> _v2ExtDirect = [];
    private List<string> _v2ManagedProxy = [];
    private List<string> _v2ManagedDirect = [];
    private string _lastGuiDbSig = "";

    public string UiUrl => $"http://{Cfg.ListenHost}:{Cfg.ListenPort}/";
    public string PacUrl => $"http://{Cfg.ListenHost}:{Cfg.ListenPort}/proxy.pac?v={PacVersion}";

    public HelperState()
    {
        BaseDir = AppContext.BaseDirectory;
        if (!File.Exists(ConfigPath))
            File.WriteAllText(ConfigPath, JsonSerializer.Serialize(new AppConfig(), JsonOpts));
        Cfg = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(ConfigPath)) ?? new AppConfig();
        Cfg.TunUdpAllowDelayMs = Math.Clamp(Cfg.TunUdpAllowDelayMs, 500, 15000);
        _autoPausedFwRules = (Cfg.AutoPausedFwRules ?? [])
            .Where(n => !string.IsNullOrWhiteSpace(n) && n.StartsWith(SystemServices.FwPrefix, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (string.IsNullOrWhiteSpace(Cfg.V2RayNDir) &&
            string.IsNullOrWhiteSpace(Cfg.LogDir) &&
            string.IsNullOrWhiteSpace(Cfg.GeositePath))
        {
            string detected = SystemServices.DetectV2RayNDir();
            if (!string.IsNullOrWhiteSpace(detected))
            {
                Cfg.V2RayNDir = detected;
                SaveConfig();
            }
        }

        if (!File.Exists(RulesPath))
            File.WriteAllText(RulesPath, JsonSerializer.Serialize(new RulesData(), JsonOpts));
        Rules = JsonSerializer.Deserialize<RulesData>(File.ReadAllText(RulesPath)) ?? new RulesData();

        RefreshV2RayNRoutingDomains(rebuildPacIfChanged: false, force: true);
        ReloadGeoSite(applyRegistry: false);
    }

    public string ResolveLogDir()
    {
        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(Cfg.LogDir)) return Cfg.LogDir;
            if (!string.IsNullOrWhiteSpace(Cfg.V2RayNDir)) return Path.Combine(Cfg.V2RayNDir, "guiLogs");
            return "";
        }
    }

    public string ResolveGeositePath()
    {
        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(Cfg.GeositePath)) return Cfg.GeositePath;
            if (!string.IsNullOrWhiteSpace(Cfg.V2RayNDir)) return Path.Combine(Cfg.V2RayNDir, "bin", "geosite.dat");
            return "";
        }
    }

    private void SaveConfig()
    {
        lock (_lock)
        {
            Cfg.AutoPausedFwRules = _autoPausedFwRules.ToList();
            File.WriteAllText(ConfigPath, JsonSerializer.Serialize(Cfg, JsonOpts));
        }
    }

    public void ReloadGeoSite(bool applyRegistry = true)
    {
        List<string> suffix = ["cn", "baidu.com", "qq.com", "taobao.com", "jd.com", "bilibili.com", "zhihu.com", "douyin.com", "163.com", "weibo.com"];
        List<string> full = [];
        string datPath = ResolveGeositePath();
        if (!string.IsNullOrWhiteSpace(datPath) && File.Exists(datPath))
        {
            try { (suffix, full) = GeoSiteAndBloom.ParseGeoSiteDat(datPath, Cfg.GeositeTags); }
            catch { }
        }
        var (m, k, b64) = GeoSiteAndBloom.BuildBloomFilter(suffix, full);
        lock (_lock)
        {
            ChinaCount = suffix.Count + full.Count;
            _bfM = m;
            _bfK = k;
            _bfB64 = b64;
        }
        RebuildPac(applyRegistry);
    }

    public (bool Ok, string Message) UpdateV2RayNDir(string rawDir)
    {
        string dir = rawDir.Trim().Trim('"', '\'');
        if (dir.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            dir = Path.GetDirectoryName(dir) ?? "";
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            return (false, L10n.T("目录不存在，请检查路径", "Directory does not exist. Please check the path."));

        lock (_lock)
        {
            Cfg.V2RayNDir = dir;
            Cfg.LogDir = "";
            Cfg.GeositePath = "";
            SaveConfig();
            _configVersion++;
        }
        ReloadGeoSite(applyRegistry: true);
        return (true, L10n.T("已保存并热重载 geosite 与日志监听", "Saved and reloaded geosite and log tailing."));
    }

    public object ConfigDto()
    {
        lock (_lock)
        {
            string logDir = ResolveLogDir();
            string geoPath = ResolveGeositePath();
            return new
            {
                v2rayn_dir = Cfg.V2RayNDir,
                log_dir = logDir,
                geosite_path = geoPath,
                log_dir_exists = !string.IsNullOrWhiteSpace(logDir) && Directory.Exists(logDir),
                geosite_exists = !string.IsNullOrWhiteSpace(geoPath) && File.Exists(geoPath),
                auto_toggle_udp_with_tun = Cfg.AutoToggleUdpWithTun,
                tun_udp_allow_delay_ms = Cfg.TunUdpAllowDelayMs,
                auto_disable_tun_with_apps = Cfg.AutoDisableTunWithApps,
                tun_conflict_apps = Cfg.TunConflictApps.ToList(),
                tun_conflict_nic_keywords = Cfg.TunConflictNicKeywords.ToList()
            };
        }
    }

    public List<string> PhysicalInterfaces()
    {
        lock (_lock)
        {
            var excluded = new HashSet<string>(TunInterfaces.Concat(ConflictInterfaces), StringComparer.OrdinalIgnoreCase);
            return ConnectedInterfaces.Where(i => !excluded.Contains(i)).ToList();
        }
    }

    public void SetConflictTunConfig(bool? enabled, List<string>? apps, List<string>? nicKeywords)
    {
        lock (_lock)
        {
            if (enabled.HasValue)
            {
                Cfg.AutoDisableTunWithApps = enabled.Value;
                if (!enabled.Value) _conflictTunSuspended = false;
            }
            if (apps != null)
            {
                Cfg.TunConflictApps = apps
                    .Select(a => Path.GetFileName((a ?? "").Trim().Trim('"', '\'')))
                    .Where(a => !string.IsNullOrWhiteSpace(a))
                    .Select(a => a.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? a.ToLowerInvariant() : a.ToLowerInvariant() + ".exe")
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }
            if (nicKeywords != null)
            {
                Cfg.TunConflictNicKeywords = nicKeywords
                    .Select(k => (k ?? "").Trim().ToLowerInvariant())
                    .Where(k => !string.IsNullOrWhiteSpace(k))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }
            SaveConfig();
        }
        RefreshInterfacesAndSync();
    }

    public string ResolveV2RayNDir()
    {
        string dir;
        lock (_lock) dir = Cfg.V2RayNDir;
        return string.IsNullOrWhiteSpace(dir) ? SystemServices.DetectV2RayNDir() : dir;
    }

    public (bool Ok, string Message) ToggleV2RayNTunManual()
    {
        if (Interlocked.CompareExchange(ref _v2OpBusy, 1, 0) != 0)
            return (false, L10n.T("正在执行 v2rayN 操作，请稍候", "v2rayN operation is already in progress."));
        try
        {
            string dir = ResolveV2RayNDir();
            bool targetTun;
            lock (_lock) targetTun = !TunActive;
            var (ok, msg) = SystemServices.SetV2RayNTunAndRestart(dir, targetTun);
            if (ok)
            {
                lock (_lock)
                {
                    _conflictTunSuspended = false;
                    _lastConflictActionTick = Environment.TickCount64;
                }
            }
            return (ok, msg);
        }
        finally
        {
            Interlocked.Exchange(ref _v2OpBusy, 0);
        }
    }

    public (bool Ok, string Message) SwitchV2RayNNodeManual(string indexId, string subId)
    {
        if (Interlocked.CompareExchange(ref _v2OpBusy, 1, 0) != 0)
            return (false, L10n.T("正在执行 v2rayN 操作，请稍候", "v2rayN operation is already in progress."));
        try
        {
            string dir = ResolveV2RayNDir();
            var (ok, msg) = SystemServices.SwitchV2RayNNodeAndRestart(dir, indexId, subId);
            if (ok)
            {
                lock (_lock) _lastConflictActionTick = Environment.TickCount64;
            }
            return (ok, msg);
        }
        finally
        {
            Interlocked.Exchange(ref _v2OpBusy, 0);
        }
    }

    public (bool Ok, string Message) SwitchV2RayNRoutingManual(string routingId)
    {
        if (Interlocked.CompareExchange(ref _v2OpBusy, 1, 0) != 0)
            return (false, L10n.T("正在执行 v2rayN 操作，请稍候", "v2rayN operation is already in progress."));
        try
        {
            string dir = ResolveV2RayNDir();
            var (ok, msg) = SystemServices.SwitchV2RayNRoutingAndRestart(dir, routingId);
            if (ok)
            {
                lock (_lock) _lastConflictActionTick = Environment.TickCount64;
            }
            return (ok, msg);
        }
        finally
        {
            Interlocked.Exchange(ref _v2OpBusy, 0);
        }
    }

    public List<string> ConsumeFwNotices()
    {
        lock (_lock)
        {
            var copy = _pendingFwNotices.ToList();
            _pendingFwNotices.Clear();
            return copy;
        }
    }

    private void AddFwNotice(string msg)
    {
        lock (_lock)
        {
            _pendingFwNotices.Add(msg);
            if (_pendingFwNotices.Count > 10)
                _pendingFwNotices.RemoveRange(0, _pendingFwNotices.Count - 10);
        }
    }

    private void RemoveFromAutoPaused(string ruleName)
    {
        lock (_lock)
        {
            int removed = _autoPausedFwRules.RemoveAll(n => n.Equals(ruleName, StringComparison.OrdinalIgnoreCase));
            if (removed > 0) SaveConfig();
        }
    }

    public bool PauseEnabledFwRulesForTun(bool allowUac = false)
    {
        lock (_fwLock)
        {
            if (!allowUac && !SystemServices.IsAdmin()) return false;

            var enabledNames = SystemServices.ListFirewallRules()
                .Where(r => r.Enabled && r.Name.StartsWith(SystemServices.FwPrefix, StringComparison.OrdinalIgnoreCase))
                .Select(r => r.Name)
                .ToList();

            if (enabledNames.Count > 0)
            {
                var (ok, paused) = SystemServices.SetFirewallRulesEnabled(enabledNames, enabled: false, allowUac: allowUac);
                if (!ok) return false;

                lock (_lock)
                {
                    _autoPausedFwRules = _autoPausedFwRules
                        .Concat(paused)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    _tunPauseApplied = true;
                    SaveConfig();
                }

                AddFwNotice(L10n.T(
                    $"TUN 模式已稳定开启，已自动暂停 {paused.Count} 条物理网卡 UDP 拦截规则（关 TUN 后立即恢复）",
                    $"TUN active confirmed; auto-paused {paused.Count} physical-NIC UDP block rule(s) (auto-restores when TUN stops)"));
            }
            else
            {
                lock (_lock) _tunPauseApplied = true;
            }
            return true;
        }
    }

    public bool RestoreAutoPausedFwRules(string reason = "tun_off", bool allowUac = false)
    {
        lock (_fwLock)
        {
            List<string> toRestore;
            lock (_lock) toRestore = _autoPausedFwRules.ToList();

            if (toRestore.Count == 0)
            {
                lock (_lock) _tunPauseApplied = false;
                return true;
            }

            if (!allowUac && !SystemServices.IsAdmin()) return false;

            var (ok, restored) = SystemServices.SetFirewallRulesEnabled(toRestore, enabled: true, allowUac: allowUac);
            if (!ok) return false;

            lock (_lock)
            {
                _autoPausedFwRules.Clear();
                _tunPauseApplied = false;
                SaveConfig();
            }

            if (reason == "tun_off" && restored.Count > 0)
            {
                AddFwNotice(L10n.T(
                    $"检测到 TUN 已关闭，已立即恢复 {restored.Count} 条物理网卡 UDP 拦截规则",
                    $"TUN turned off; immediately restored {restored.Count} physical-NIC UDP block rule(s)"));
            }
            return true;
        }
    }

    public void SetAutoToggleUdp(bool enabled, int? delayMs = null)
    {
        lock (_lock)
        {
            Cfg.AutoToggleUdpWithTun = enabled;
            if (delayMs.HasValue)
                Cfg.TunUdpAllowDelayMs = Math.Clamp(delayMs.Value, 500, 15000);
            SaveConfig();

            if (enabled && TunActive)
            {
                _tunUpSinceTick = Environment.TickCount64;
                _tunPauseApplied = false;
            }
            else if (!enabled)
            {
                _tunUpSinceTick = null;
            }
        }

        if (!enabled)
            RestoreAutoPausedFwRules("toggle_off", allowUac: true);
    }

    public (bool Ok, string Message) AddFirewallRuleManaged(string program, List<string> nics)
    {
        lock (_fwLock)
        {
            bool createPaused;
            lock (_lock) createPaused = Cfg.AutoToggleUdpWithTun && TunActive && _tunPauseApplied;

            var (ok, msg) = SystemServices.AddFirewallRule(program, nics, enabled: !createPaused);
            if (ok)
            {
                if (createPaused)
                {
                    lock (_lock)
                    {
                        if (!_autoPausedFwRules.Contains(msg, StringComparer.OrdinalIgnoreCase))
                        {
                            _autoPausedFwRules.Add(msg);
                            SaveConfig();
                        }
                    }
                }
                else
                {
                    RemoveFromAutoPaused(msg);
                }
            }
            return (ok, msg);
        }
    }

    public (bool Ok, string Message) ToggleFirewallRuleManaged(string name, bool enabled)
    {
        lock (_fwLock)
        {
            var (ok, msg) = SystemServices.ToggleFirewallRule(name, enabled);
            if (ok) RemoveFromAutoPaused(name);
            return (ok, msg);
        }
    }

    public (bool Ok, string Message) DeleteFirewallRuleManaged(string name)
    {
        lock (_fwLock)
        {
            var (ok, msg) = SystemServices.DeleteFirewallRule(name);
            if (ok) RemoveFromAutoPaused(name);
            return (ok, msg);
        }
    }

    public object FirewallDto()
    {
        List<string> pausedList;
        bool autoToggle;
        int delayMs;
        lock (_lock)
        {
            pausedList = _autoPausedFwRules.ToList();
            autoToggle = Cfg.AutoToggleUdpWithTun;
            delayMs = Cfg.TunUdpAllowDelayMs;
        }
        var pausedSet = new HashSet<string>(pausedList, StringComparer.OrdinalIgnoreCase);

        var rules = SystemServices.ListFirewallRules().Select(r => new
        {
            name = r.Name,
            enabled = r.Enabled,
            program = r.Program,
            interfaces = r.Interfaces,
            auto_paused = !r.Enabled && pausedSet.Contains(r.Name)
        }).ToList();

        return new
        {
            is_admin = SystemServices.IsAdmin(),
            physical_interfaces = PhysicalInterfaces(),
            rules,
            notices = ConsumeFwNotices(),
            auto_toggle_udp_with_tun = autoToggle,
            tun_udp_allow_delay_ms = delayMs,
            udp_auto_paused = pausedSet.Count > 0,
            auto_paused_fw_rules = pausedList,
            detected_browsers = SystemServices.DetectBrowsers()
        };
    }

    public void RefreshV2RayNRoutingDomains(bool rebuildPacIfChanged, bool force = false)
    {
        string dir = ResolveV2RayNDir();
        string dbPath = string.IsNullOrWhiteSpace(dir) ? "" : Path.Combine(dir, "guiConfigs", "guiNDB.db");
        string sig = "";
        if (!string.IsNullOrEmpty(dbPath) && File.Exists(dbPath))
        {
            try
            {
                var fi = new FileInfo(dbPath);
                sig = $"{dbPath}|{fi.LastWriteTimeUtc.Ticks}|{fi.Length}";
                string wal = dbPath + "-wal";
                if (File.Exists(wal))
                {
                    var wfi = new FileInfo(wal);
                    sig += $"|{wfi.LastWriteTimeUtc.Ticks}|{wfi.Length}";
                }
            }
            catch { }
        }

        lock (_lock)
        {
            if (!force && sig == _lastGuiDbSig) return;
        }

        var active = SystemServices.ReadActiveV2RayNRoutingDomains(dir);
        bool extChanged;
        lock (_lock)
        {
            _lastGuiDbSig = sig;
            extChanged =
                !_v2ExtProxy.SequenceEqual(active.ExternalProxyDomains, StringComparer.OrdinalIgnoreCase) ||
                !_v2ExtDirect.SequenceEqual(active.ExternalDirectDomains, StringComparer.OrdinalIgnoreCase);

            _v2RoutingRemarks = active.RoutingRemarks;
            _v2ExtProxy = active.ExternalProxyDomains;
            _v2ExtDirect = active.ExternalDirectDomains;
            _v2ManagedProxy = active.ManagedProxyDomains;
            _v2ManagedDirect = active.ManagedDirectDomains;
        }

        if (extChanged && rebuildPacIfChanged)
            RebuildPac(applyRegistry: true);
    }

    public (bool Ok, string Message) SyncRulesToV2RayNManual()
    {
        if (Interlocked.CompareExchange(ref _v2OpBusy, 1, 0) != 0)
            return (false, L10n.T("正在执行 v2rayN 操作，请稍候", "v2rayN operation is already in progress."));
        try
        {
            List<string> fp;
            List<string> fd;
            lock (_lock)
            {
                fp = Rules.ForceProxy.ToList();
                fd = Rules.ForceDirect.ToList();
            }

            string dir = ResolveV2RayNDir();
            var (ok, msg) = SystemServices.SyncManagedRulesToV2RayNRoutingAndRestart(dir, fp, fd);
            if (ok)
            {
                lock (_lock) _lastConflictActionTick = Environment.TickCount64;
                RefreshV2RayNRoutingDomains(rebuildPacIfChanged: true, force: true);
            }
            return (ok, msg);
        }
        finally
        {
            Interlocked.Exchange(ref _v2OpBusy, 0);
        }
    }

    public void RebuildPac(bool applyRegistry = true)
    {
        lock (_lock)
        {
            PacVersion++;
            var mergedProxy = Rules.ForceProxy
                .Concat(_v2ExtProxy)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var proxySet = new HashSet<string>(mergedProxy, StringComparer.OrdinalIgnoreCase);
            var mergedDirect = Rules.ForceDirect
                .Concat(_v2ExtDirect)
                .Where(d => !proxySet.Contains(d))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            PacScript = GeoSiteAndBloom.BuildPacScript(
                Cfg.ProxyHost, Cfg.ProxyPort, mergedProxy, mergedDirect, _bfM, _bfK, _bfB64);
            PacSizeKb = Encoding.UTF8.GetByteCount(PacScript) / 1024.0;
            if (applyRegistry && SysProxyMode == "pac")
                SystemServices.SetSystemPac(PacUrl);
        }
    }

    public void RefreshInterfacesAndSync(bool forceApply = false)
    {
        if (!_syncGate.Wait(0)) return;
        try
        {
            var infos = SystemServices.GetConnectedInterfaceInfos();
            List<string> kws, conflictNicKws, conflictAppsCfg;
            bool autoConflictEnabled;
            string v2Dir;
            lock (_lock)
            {
                kws = Cfg.TunKeywords.ToList();
                conflictNicKws = (Cfg.TunConflictNicKeywords ?? []).ToList();
                conflictAppsCfg = (Cfg.TunConflictApps ?? []).ToList();
                autoConflictEnabled = Cfg.AutoDisableTunWithApps;
                v2Dir = Cfg.V2RayNDir;
            }
            var connected = infos.Select(i => i.Name).ToList();
            var conflictNics = infos.Where(i => SystemServices.IsConflictNic(i, conflictNicKws)).Select(i => i.Name).ToList();
            var tuns = infos.Where(i => SystemServices.IsTunInterface(i, kws, conflictNicKws)).Select(i => i.Name).ToList();
            var excludedSet = new HashSet<string>(tuns.Concat(conflictNics), StringComparer.OrdinalIgnoreCase);
            var physical = connected.Where(n => !excludedSet.Contains(n)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            bool tunNow = tuns.Count > 0;
            var runningConflictApps = SystemServices.ListRunningConflictApps(conflictAppsCfg);

            List<string> nicsToSync = [];
            bool isStartupSync = false;
            bool needRestoreUdp = false;
            bool needPauseUdp = false;

            long now = Environment.TickCount64;
            lock (_lock)
            {
                ConnectedInterfaces = connected;
                TunInterfaces = tuns;
                ConflictInterfaces = conflictNics;
                TunActive = tunNow;
                _conflictAppsRunning = runningConflictApps;

                var physSet = new HashSet<string>(physical, StringComparer.OrdinalIgnoreCase);
                if (!_physicalBaselineInitialized)
                {
                    _physicalBaselineInitialized = true;
                    // 启动首次即核对并补齐当前在线物理网卡，避免上次规则漏绑新网卡
                    if (physical.Count > 0)
                    {
                        nicsToSync = physical.ToList();
                        isStartupSync = true;
                    }
                }
                else
                {
                    var newlyAdded = physical.Where(n => !_lastPhysicalInterfaces.Contains(n)).ToList();
                    if (newlyAdded.Count > 0)
                    {
                        string sig = string.Join("|", newlyAdded.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                                     + "::"
                                     + string.Join("|", physical.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
                        if (sig != _lastSyncSig || (now - _lastSyncTick) > 6000)
                        {
                            _lastSyncSig = sig;
                            _lastSyncTick = now;
                            nicsToSync = newlyAdded;
                        }
                    }
                }
                _lastPhysicalInterfaces = physSet;

                // 非对称延迟状态机：关 TUN 0 延迟立即恢复；开 TUN 延迟确认后再放行
                if (!tunNow)
                {
                    _tunUpSinceTick = null;
                    _tunPauseApplied = false;
                    if (_autoPausedFwRules.Count > 0)
                        needRestoreUdp = true;
                }
                else if (Cfg.AutoToggleUdpWithTun)
                {
                    _tunUpSinceTick ??= now;
                    if (!_tunPauseApplied && (now - _tunUpSinceTick.Value) >= Cfg.TunUdpAllowDelayMs)
                        needPauseUdp = true;
                }
                else
                {
                    _tunUpSinceTick = null;
                    if (_autoPausedFwRules.Count > 0)
                        needRestoreUdp = true;
                }
            }

            // 1) 优先恢复被暂停的 UDP 拦截（关 TUN 0 延迟，最高优先级）
            if (needRestoreUdp)
                RestoreAutoPausedFwRules("tun_off", allowUac: false);

            // 2) 启动补齐或新物理网卡增量补建（保留离线物理网卡与原 Enabled 状态）
            if (nicsToSync.Count > 0)
            {
                List<string> addedRules;
                List<string> programs;
                lock (_fwLock)
                {
                    (addedRules, programs) = SystemServices.SyncNewInterfacesToExistingRules(
                        nicsToSync, tuns.Concat(conflictNics), kws.Concat(conflictNicKws), allowUac: false);
                }

                if (addedRules.Count > 0)
                {
                    string nicsText = string.Join(", ", nicsToSync);
                    string progsText = string.Join(", ", programs.Distinct(StringComparer.OrdinalIgnoreCase));
                    string msg = isStartupSync
                        ? L10n.T(
                            $"启动自检发现物理网卡 [{nicsText}] 未覆盖，已自动为 {progsText} 补齐 UDP 防火墙规则",
                            $"Startup check found uncovered physical NIC(s) [{nicsText}]; updated UDP firewall rules for {progsText}")
                        : L10n.T(
                            $"检测到新物理网卡 [{nicsText}]，已自动为 {progsText} 补建 UDP 防火墙规则",
                            $"Detected new physical NIC(s) [{nicsText}]; auto-updated UDP firewall rules for {progsText}");
                    AddFwNotice(msg);
                }
            }

            // 3) 开 TUN 稳定满延迟窗口后放行托管 UDP 拦截规则
            if (needPauseUdp)
                PauseEnabledFwRulesForTun(allowUac: false);

            // 4) 冲突程序（如加速器）联动：启动前为 TUN 则自动暂关，全部退出后恢复开启
            if (autoConflictEnabled)
            {
                bool shouldDisableTun = false;
                bool shouldRestoreTun = false;
                lock (_lock)
                {
                    if (runningConflictApps.Count > 0)
                    {
                        if (!_conflictTunSuspended && (now - _lastConflictActionTick) > 8000)
                            shouldDisableTun = true;
                    }
                    else if (_conflictTunSuspended && (now - _lastConflictActionTick) > 5000)
                    {
                        shouldRestoreTun = true;
                    }
                }

                if (shouldDisableTun)
                {
                    string targetDir = string.IsNullOrWhiteSpace(v2Dir) ? SystemServices.DetectV2RayNDir() : v2Dir;
                    bool isTunOn = tunNow || SystemServices.ReadV2RayNTunEnabled(targetDir) == true;
                    if (isTunOn && !string.IsNullOrWhiteSpace(targetDir))
                    {
                        var (ok, _) = SystemServices.SetV2RayNTunAndRestart(targetDir, enableTun: false);
                        if (ok)
                        {
                            lock (_lock)
                            {
                                _conflictTunSuspended = true;
                                _lastConflictActionTick = Environment.TickCount64;
                            }
                            string appText = string.Join(", ", runningConflictApps);
                            string fallbackLabel = NormalizeNonTunMode(Cfg.DefaultNonTunProxyMode) == "pac"
                                ? L10n.T("PAC 分流", "PAC mode")
                                : L10n.T($"系统代理 ({Cfg.ProxyPort})", $"system proxy ({Cfg.ProxyPort})");
                            AddFwNotice(L10n.T(
                                $"检测到 {appText} 启动，已自动关闭 v2rayN TUN 模式并切换为{fallbackLabel}（退出后恢复 TUN）",
                                $"Detected {appText}; auto-disabled v2rayN TUN and switched to {fallbackLabel} (restores TUN on exit)"));
                        }
                    }
                }
                else if (shouldRestoreTun)
                {
                    string targetDir = string.IsNullOrWhiteSpace(v2Dir) ? SystemServices.DetectV2RayNDir() : v2Dir;
                    if (!string.IsNullOrWhiteSpace(targetDir))
                    {
                        var (ok, _) = SystemServices.SetV2RayNTunAndRestart(targetDir, enableTun: true);
                        if (ok)
                        {
                            lock (_lock)
                            {
                                _conflictTunSuspended = false;
                                _lastConflictActionTick = Environment.TickCount64;
                            }
                            AddFwNotice(L10n.T(
                                "冲突程序已全部退出，已自动恢复开启 v2rayN TUN 模式并清除系统代理",
                                "All conflict apps exited; auto-restored v2rayN TUN mode and cleared system proxy"));
                        }
                    }
                }
            }

            SyncMode(forceApply);
        }
        finally
        {
            _syncGate.Release();
        }
    }

    private static string NormalizeNonTunMode(string? raw)
    {
        string m = (raw ?? "").Trim().ToLowerInvariant();
        return m == "pac" ? "pac" : "sysproxy";
    }

    public void SetSystemProxyModeManual(string rawMode)
    {
        string m = (rawMode ?? "").Trim().ToLowerInvariant();
        if (m != "clear" && m != "sysproxy" && m != "pac" && m != "unchanged")
            m = "sysproxy";

        lock (_lock)
        {
            if (m == "unchanged")
            {
                Cfg.SysProxyUnchanged = true;
                ManualPaused = false;
                _manualClearOverride = false;
                SysProxyMode = "unchanged";
                CurrentMode = TunActive ? "TUN" : "UNCHANGED";
                SaveConfig();
                return;
            }

            Cfg.SysProxyUnchanged = false;
            if (m == "clear")
            {
                ManualPaused = true;
                _manualClearOverride = true;
                SysProxyMode = "clear";
                CurrentMode = TunActive ? "TUN" : "CLEAR";
                SaveConfig();
                SystemServices.ClearSystemProxy();
            }
            else if (m == "sysproxy")
            {
                ManualPaused = false;
                _manualClearOverride = false;
                Cfg.DefaultNonTunProxyMode = "sysproxy";
                SysProxyMode = "sysproxy";
                CurrentMode = TunActive ? "TUN" : "SYSPROXY";
                SaveConfig();
                SystemServices.SetSystemFixedProxy(Cfg.ProxyHost, Cfg.ProxyPort);
            }
            else if (m == "pac")
            {
                ManualPaused = false;
                _manualClearOverride = false;
                Cfg.DefaultNonTunProxyMode = "pac";
                SysProxyMode = "pac";
                CurrentMode = TunActive ? "TUN" : "PAC";
                SaveConfig();
                SystemServices.SetSystemPac(PacUrl);
            }
        }
    }

    public void CleanupSystemProxyOnExit()
    {
        bool unchanged;
        lock (_lock) unchanged = Cfg.SysProxyUnchanged || SysProxyMode == "unchanged";
        if (!unchanged)
            SystemServices.ClearSystemProxy();
    }

    public void SyncMode(bool forceApply = false)
    {
        lock (_lock)
        {
            if (Cfg.SysProxyUnchanged)
            {
                SysProxyMode = "unchanged";
                CurrentMode = TunActive ? "TUN" : "UNCHANGED";
                return;
            }

            bool tunChanged = !_tunProxyBaselineInit || TunActive != _lastTunForProxy;
            if (tunChanged)
            {
                _manualClearOverride = false;
                ManualPaused = false;
                _lastTunForProxy = TunActive;
                _tunProxyBaselineInit = true;
            }

            string targetSys;
            if (TunActive)
            {
                targetSys = tunChanged ? "clear" : (SysProxyMode is "sysproxy" or "pac" ? SysProxyMode : "clear");
            }
            else if (_manualClearOverride || ManualPaused)
            {
                targetSys = "clear";
            }
            else
            {
                targetSys = NormalizeNonTunMode(Cfg.DefaultNonTunProxyMode);
            }

            string targetMode = TunActive ? "TUN" : targetSys switch
            {
                "sysproxy" => "SYSPROXY",
                "pac" => "PAC",
                _ => "CLEAR"
            };

            if (targetSys != SysProxyMode || targetMode != CurrentMode || forceApply)
            {
                SysProxyMode = targetSys;
                CurrentMode = targetMode;
                if (targetSys == "sysproxy")
                    SystemServices.SetSystemFixedProxy(Cfg.ProxyHost, Cfg.ProxyPort);
                else if (targetSys == "pac")
                    SystemServices.SetSystemPac(PacUrl);
                else
                    SystemServices.ClearSystemProxy();
            }
        }
    }

    private static string NormalizeDomain(string raw)
    {
        string s = raw.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(s)) return "";
        if (s.Contains("://") && Uri.TryCreate(s, UriKind.Absolute, out var uri))
            s = uri.Host;
        else
            s = s.Split('/')[0].Split(':')[0];
        return s.Trim('.');
    }

    public (bool Ok, string Domain) AddRule(string listName, string rawDomain)
    {
        string dom = NormalizeDomain(rawDomain);
        if (string.IsNullOrEmpty(dom) || (listName != "force_proxy" && listName != "force_direct"))
            return (false, L10n.T("无效的域名或规则类型", "Invalid domain or rule type"));

        lock (_lock)
        {
            var target = listName == "force_proxy" ? Rules.ForceProxy : Rules.ForceDirect;
            var other = listName == "force_proxy" ? Rules.ForceDirect : Rules.ForceProxy;
            other.Remove(dom);
            if (!target.Contains(dom)) target.Insert(0, dom);
            File.WriteAllText(RulesPath, JsonSerializer.Serialize(Rules, JsonOpts));
            RebuildPac(applyRegistry: true);
        }
        return (true, dom);
    }

    public bool RemoveRule(string listName, string rawDomain)
    {
        string dom = NormalizeDomain(rawDomain);
        if (listName != "force_proxy" && listName != "force_direct") return false;
        lock (_lock)
        {
            var target = listName == "force_proxy" ? Rules.ForceProxy : Rules.ForceDirect;
            if (!target.Remove(dom)) return false;
            File.WriteAllText(RulesPath, JsonSerializer.Serialize(Rules, JsonOpts));
            RebuildPac(applyRegistry: true);
            return true;
        }
    }

    public (Guid Id, List<LogEntry> Snapshot, Channel<LogStreamEvent> Channel) SubscribeLogs()
    {
        var ch = Channel.CreateBounded<LogStreamEvent>(new BoundedChannelOptions(300) { FullMode = BoundedChannelFullMode.DropOldest });
        var id = Guid.NewGuid();
        List<LogEntry> snap;
        lock (_lock)
        {
            snap = _logs.ToList();
            _subscribers[id] = ch;
        }
        return (id, snap, ch);
    }

    public void UnsubscribeLogs(Guid id) => _subscribers.TryRemove(id, out _);

    private void PushLog(LogEntry entry)
    {
        lock (_lock)
        {
            _logs.Enqueue(entry);
            while (_logs.Count > 800) _logs.Dequeue();
        }
        var ev = new LogStreamEvent("log", entry);
        foreach (var ch in _subscribers.Values) ch.Writer.TryWrite(ev);
    }

    private void BroadcastLogReset(string fileName)
    {
        lock (_lock) _logs.Clear();
        var ev = new LogStreamEvent("reset", File: fileName);
        foreach (var ch in _subscribers.Values) ch.Writer.TryWrite(ev);
    }

    private static string ClassifyLogFileKind(string fileName)
    {
        if (fileName.StartsWith("Verror_", StringComparison.OrdinalIgnoreCase)) return "error";
        if (fileName.StartsWith("Vaccess_", StringComparison.OrdinalIgnoreCase)) return "access";
        return "shell";
    }

    public List<LogFileInfo> ListLogFiles()
    {
        string logDir = ResolveLogDir();
        if (string.IsNullOrWhiteSpace(logDir) || !Directory.Exists(logDir))
            return [];

        string activeName;
        lock (_lock) activeName = string.IsNullOrEmpty(CurrentLogFile) ? "" : Path.GetFileName(CurrentLogFile);

        try
        {
            var rawFiles = Directory.EnumerateFiles(logDir)
                .Where(f => f.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) ||
                            f.EndsWith(".log", StringComparison.OrdinalIgnoreCase))
                .Select(f =>
                {
                    try
                    {
                        var fi = new FileInfo(f);
                        return (FullPath: f, fi.Name, fi.Length, fi.LastWriteTimeUtc);
                    }
                    catch { return (FullPath: "", Name: "", Length: 0L, LastWriteTimeUtc: DateTime.MinValue); }
                })
                .Where(x => !string.IsNullOrEmpty(x.Name))
                .OrderByDescending(x => x.LastWriteTimeUtc)
                .Take(40)
                .ToList();

            string latestDate = "";
            foreach (var f in rawFiles)
            {
                var dm = LogDateTokenRegex.Match(f.Name);
                if (dm.Success && string.CompareOrdinal(dm.Value, latestDate) > 0)
                    latestDate = dm.Value;
            }
            string todayStr = DateTime.Now.ToString("yyyy-MM-dd");
            string refDate = !string.IsNullOrEmpty(latestDate) ? latestDate : todayStr;

            return rawFiles.Select(f =>
            {
                bool isToday = f.Name.Contains(refDate, StringComparison.OrdinalIgnoreCase) ||
                               f.Name.Contains(todayStr, StringComparison.OrdinalIgnoreCase);
                long updatedMs = f.LastWriteTimeUtc == DateTime.MinValue
                    ? 0
                    : new DateTimeOffset(DateTime.SpecifyKind(f.LastWriteTimeUtc, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
                return new LogFileInfo(
                    f.Name,
                    f.Length,
                    updatedMs,
                    ClassifyLogFileKind(f.Name),
                    isToday,
                    !string.IsNullOrEmpty(activeName) && f.Name.Equals(activeName, StringComparison.OrdinalIgnoreCase));
            }).ToList();
        }
        catch
        {
            return [];
        }
    }

    public object ListLogFilesDto()
    {
        string selected;
        string currentName;
        long updatedMs;
        lock (_lock)
        {
            selected = _selectedLogFile;
            currentName = string.IsNullOrEmpty(CurrentLogFile) ? "" : Path.GetFileName(CurrentLogFile);
            updatedMs = CurrentLogUpdatedAtMs;
        }
        return new
        {
            auto_follow = string.IsNullOrEmpty(selected),
            selected,
            current = currentName,
            updated_at_ms = updatedMs,
            log_dir = ResolveLogDir(),
            files = ListLogFiles()
        };
    }

    public (bool Ok, string Message, string Selected) SelectLogFile(string? rawName)
    {
        string req = (rawName ?? "").Trim();
        if (string.IsNullOrEmpty(req) || req.Equals("auto", StringComparison.OrdinalIgnoreCase))
        {
            lock (_lock)
            {
                _selectedLogFile = "";
                _logSwitchVersion++;
            }
            BroadcastLogReset("");
            return (true, "auto", "");
        }

        string logDir = ResolveLogDir();
        if (string.IsNullOrWhiteSpace(logDir) || !Directory.Exists(logDir))
            return (false, L10n.T("日志目录不存在", "Log directory does not exist"), "");

        if (req.Equals("verror", StringComparison.OrdinalIgnoreCase))
        {
            string latestVerr = Directory.GetFiles(logDir, "Verror_*.txt")
                .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault() ?? "";
            if (string.IsNullOrEmpty(latestVerr))
                return (false, L10n.T("未找到 Verror 日志文件", "No Verror log file found"), "");
            req = Path.GetFileName(latestVerr);
        }

        string safeName = Path.GetFileName(req);
        if (!string.Equals(safeName, req, StringComparison.Ordinal) || req.Contains(".."))
            return (false, L10n.T("非法的日志文件名", "Invalid log filename"), "");

        string fullPath = Path.Combine(logDir, safeName);
        if (!File.Exists(fullPath))
            return (false, L10n.T("日志文件不存在", "Log file does not exist"), "");

        lock (_lock)
        {
            _selectedLogFile = safeName;
            _logSwitchVersion++;
        }
        BroadcastLogReset(safeName);
        return (true, "ok", safeName);
    }

    public (bool Ok, string Message) OpenLogDir()
    {
        string dir = ResolveLogDir();
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            return (false, L10n.T("日志目录不存在", "Log directory does not exist"));
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", dir) { UseShellExecute = true });
            return (true, dir);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static LogEntry? ParseLogLine(string line, string fileName, bool preferError)
    {
        if (string.IsNullOrWhiteSpace(line)) return null;

        string level = LogAlertService.ClassifyLevel(line);
        string source = string.IsNullOrWhiteSpace(fileName) ? "" : Path.GetFileName(fileName);

        Match TryAccess() => AccessRegex.Match(line);
        Match TryError() => ErrorRegex.Match(line);

        if (preferError)
        {
            var em = TryError();
            if (em.Success)
            {
                string outbound = em.Groups["outbound"].Success ? em.Groups["outbound"].Value.Trim() : "default";
                return new LogEntry(
                    em.Groups["time"].Value.Split(' ')[^1],
                    em.Groups["proto"].Value.ToUpperInvariant(),
                    em.Groups["host"].Value.Trim('[', ']'),
                    em.Groups["port"].Value,
                    "tun",
                    outbound,
                    line,
                    true,
                    level,
                    source);
            }

            var am = TryAccess();
            if (am.Success)
            {
                string proto = am.Groups["proto"].Success ? am.Groups["proto"].Value.ToUpperInvariant() : "HTTP";
                string port = am.Groups["port"].Success ? am.Groups["port"].Value : (proto == "HTTPS" ? "443" : "80");
                return new LogEntry(
                    am.Groups["time"].Value.Split(' ')[^1],
                    proto,
                    am.Groups["host"].Value.Trim('[', ']'),
                    port,
                    am.Groups["inbound"].Value.Trim(),
                    am.Groups["outbound"].Value.Trim(),
                    line,
                    true,
                    level,
                    source);
            }
        }
        else
        {
            var am = TryAccess();
            if (am.Success)
            {
                string proto = am.Groups["proto"].Success ? am.Groups["proto"].Value.ToUpperInvariant() : "HTTP";
                string port = am.Groups["port"].Success ? am.Groups["port"].Value : (proto == "HTTPS" ? "443" : "80");
                return new LogEntry(
                    am.Groups["time"].Value.Split(' ')[^1],
                    proto,
                    am.Groups["host"].Value.Trim('[', ']'),
                    port,
                    am.Groups["inbound"].Value.Trim(),
                    am.Groups["outbound"].Value.Trim(),
                    line,
                    true,
                    level,
                    source);
            }

            var em = TryError();
            if (em.Success)
            {
                string outbound = em.Groups["outbound"].Success ? em.Groups["outbound"].Value.Trim() : "default";
                return new LogEntry(
                    em.Groups["time"].Value.Split(' ')[^1],
                    em.Groups["proto"].Value.ToUpperInvariant(),
                    em.Groups["host"].Value.Trim('[', ']'),
                    em.Groups["port"].Value,
                    "tun",
                    outbound,
                    line,
                    true,
                    level,
                    source);
            }
        }

        // 未匹配正则时保留原始行兜底，严禁静默丢弃
        return new LogEntry(
            LogAlertService.ExtractTime(line),
            "RAW",
            "",
            "",
            "",
            "",
            line,
            false,
            level,
            source);
    }

    private static string ResolveLatestByPrefix(string logDir, string prefix)
    {
        if (string.IsNullOrWhiteSpace(logDir) || !Directory.Exists(logDir)) return "";
        try
        {
            return Directory.GetFiles(logDir, $"{prefix}*.txt")
                            .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
                            .FirstOrDefault() ?? "";
        }
        catch { return ""; }
    }

    public async Task RunLogTailLoopAsync()
    {
        string currentPath = "";
        string currentName = "";
        bool currentIsError = false;
        DateTime currentCreatedUtc = DateTime.MinValue;
        int seenCfgVer = -1;
        int seenSwitchVer = -1;
        FileStream? fs = null;
        StreamReader? sr = null;

        // 后台 Verror 告警监听器（在 PAC 模式下也能捕获 Xray 错误并触发托盘提示）
        string alertPath = "";
        DateTime alertCreatedUtc = DateTime.MinValue;
        FileStream? alertFs = null;
        StreamReader? alertSr = null;

        void CloseMain()
        {
            sr?.Dispose(); fs?.Dispose(); sr = null; fs = null;
        }

        void CloseAlert()
        {
            alertSr?.Dispose(); alertFs?.Dispose(); alertSr = null; alertFs = null;
        }

        try
        {
            while (!Cts.Token.IsCancellationRequested)
            {
                string logDir = ResolveLogDir();
                int cfgVer, switchVer;
                string selectedFile;
                string accessPrefix;
                bool tunNow;
                lock (_lock)
                {
                    cfgVer = _configVersion;
                    switchVer = _logSwitchVersion;
                    selectedFile = _selectedLogFile;
                    accessPrefix = Cfg.LogPrefix;
                    tunNow = TunActive;
                }

                if (cfgVer != seenCfgVer || switchVer != seenSwitchVer)
                {
                    bool cfgChanged = cfgVer != seenCfgVer;
                    seenCfgVer = cfgVer;
                    seenSwitchVer = switchVer;
                    CloseMain();
                    currentPath = "";
                    currentName = "";
                    currentCreatedUtc = DateTime.MinValue;
                    if (cfgChanged)
                    {
                        CloseAlert();
                        alertPath = "";
                        alertCreatedUtc = DateTime.MinValue;
                        BroadcastLogReset("");
                    }
                    lock (_lock)
                    {
                        CurrentLogFile = "";
                        CurrentLogUpdatedAtMs = 0;
                    }
                }

                string targetPath = "";
                bool wantError = tunNow;
                if (!string.IsNullOrEmpty(selectedFile) && !string.IsNullOrWhiteSpace(logDir))
                {
                    string manualCandidate = Path.Combine(logDir, selectedFile);
                    if (File.Exists(manualCandidate))
                    {
                        targetPath = manualCandidate;
                        wantError = selectedFile.StartsWith("Verror_", StringComparison.OrdinalIgnoreCase);
                    }
                    else
                    {
                        // 手动选中的文件被删除时自动回退到主日志跟踪
                        lock (_lock) _selectedLogFile = "";
                        selectedFile = "";
                    }
                }

                if (string.IsNullOrEmpty(targetPath))
                {
                    string prefix = tunNow ? "Verror_" : accessPrefix;
                    targetPath = ResolveLatestByPrefix(logDir, prefix);
                    wantError = tunNow;
                }

                if (!string.IsNullOrEmpty(targetPath) &&
                    (targetPath != currentPath || wantError != currentIsError || fs == null || sr == null))
                {
                    bool pathChanged = !targetPath.Equals(currentPath, StringComparison.OrdinalIgnoreCase);
                    CloseMain();
                    currentPath = targetPath;
                    currentName = Path.GetFileName(targetPath);
                    currentIsError = wantError;
                    if (pathChanged) BroadcastLogReset(currentName);

                    lock (_lock) CurrentLogFile = currentPath;
                    try
                    {
                        var fi = new FileInfo(currentPath);
                        currentCreatedUtc = fi.CreationTimeUtc;
                        lock (_lock)
                        {
                            CurrentLogUpdatedAtMs = new DateTimeOffset(DateTime.SpecifyKind(fi.LastWriteTimeUtc, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
                        }

                        fs = new FileStream(currentPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                        var tail = new Queue<string>();
                        while (await sr.ReadLineAsync() is { } line)
                        {
                            tail.Enqueue(line);
                            if (tail.Count > 200) tail.Dequeue();
                        }
                        foreach (var l in tail)
                        {
                            var item = ParseLogLine(l, currentName, currentIsError);
                            if (item != null) PushLog(item);
                        }
                    }
                    catch
                    {
                        CloseMain();
                    }
                }

                if (fs != null && sr != null && !string.IsNullOrEmpty(currentPath))
                {
                    try
                    {
                        var fi = new FileInfo(currentPath);
                        if (!fi.Exists)
                        {
                            CloseMain();
                            currentPath = "";
                        }
                        else
                        {
                            long len = fi.Length;
                            long updatedMs = new DateTimeOffset(DateTime.SpecifyKind(fi.LastWriteTimeUtc, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
                            lock (_lock) CurrentLogUpdatedAtMs = updatedMs;

                            if (len > MaxLogBytes)
                            {
                                try
                                {
                                    using var tf = new FileStream(currentPath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
                                    tf.SetLength(0);
                                    fs.Seek(0, SeekOrigin.Begin);
                                    sr.DiscardBufferedData();
                                    len = 0;
                                }
                                catch { }
                            }

                            if (fi.CreationTimeUtc != currentCreatedUtc && currentCreatedUtc != DateTime.MinValue)
                            {
                                CloseMain();
                                currentPath = "";
                            }
                            else
                            {
                                if (len < fs.Position)
                                {
                                    fs.Seek(0, SeekOrigin.Begin);
                                    sr.DiscardBufferedData();
                                }
                                while (await sr.ReadLineAsync() is { } line)
                                {
                                    var item = ParseLogLine(line, currentName, currentIsError);
                                    if (item != null) PushLog(item);
                                    AlertService.InspectLine(line, currentName, isInitialLoad: false);
                                }
                            }
                        }
                    }
                    catch
                    {
                        CloseMain();
                    }
                }

                // 后台单独监听最新 Verror_*.txt 的增量行，确保任何模式下错误都能触发托盘告警
                string latestVerror = ResolveLatestByPrefix(logDir, "Verror_");
                bool mainIsLatestVerror = !string.IsNullOrEmpty(latestVerror) &&
                                          latestVerror.Equals(currentPath, StringComparison.OrdinalIgnoreCase);

                if (string.IsNullOrEmpty(latestVerror) || mainIsLatestVerror)
                {
                    CloseAlert();
                    alertPath = "";
                    alertCreatedUtc = DateTime.MinValue;
                }
                else
                {
                    if (!latestVerror.Equals(alertPath, StringComparison.OrdinalIgnoreCase) || alertFs == null || alertSr == null)
                    {
                        CloseAlert();
                        alertPath = latestVerror;
                        try
                        {
                            var afi = new FileInfo(alertPath);
                            alertCreatedUtc = afi.CreationTimeUtc;
                            alertFs = new FileStream(alertPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                            alertFs.Seek(0, SeekOrigin.End);
                            alertSr = new StreamReader(alertFs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                        }
                        catch
                        {
                            CloseAlert();
                        }
                    }

                    if (alertFs != null && alertSr != null)
                    {
                        try
                        {
                            var afi = new FileInfo(alertPath);
                            if (!afi.Exists || (alertCreatedUtc != DateTime.MinValue && afi.CreationTimeUtc != alertCreatedUtc))
                            {
                                CloseAlert();
                                alertPath = "";
                            }
                            else
                            {
                                if (afi.Length < alertFs.Position)
                                {
                                    alertFs.Seek(0, SeekOrigin.Begin);
                                    alertSr.DiscardBufferedData();
                                }
                                string alertName = Path.GetFileName(alertPath);
                                while (await alertSr.ReadLineAsync() is { } aLine)
                                {
                                    AlertService.InspectLine(aLine, alertName, isInitialLoad: false);
                                }
                            }
                        }
                        catch
                        {
                            CloseAlert();
                        }
                    }
                }

                await Task.Delay(350, Cts.Token);
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            CloseMain();
            CloseAlert();
        }
    }

    public object StatusDto()
    {
        lock (_lock)
        {
            bool pendingAllow = Cfg.AutoToggleUdpWithTun && TunActive && !_tunPauseApplied && _tunUpSinceTick.HasValue;
            return new
            {
                mode = CurrentMode,
                sys_proxy_mode = SysProxyMode,
                default_non_tun_proxy_mode = NormalizeNonTunMode(Cfg.DefaultNonTunProxyMode),
                manual_paused = ManualPaused,
                tun_active = TunActive,
                tun_interfaces = TunInterfaces.ToList(),
                connected_interfaces = ConnectedInterfaces.ToList(),
                pac_version = PacVersion,
                pac_size_kb = Math.Round(PacSizeKb, 1),
                pac_url = PacUrl,
                // 保持 "(未检测到日志)" 作为固定标识，由前端 ui/index.html 按所选语言渲染
                log_file = string.IsNullOrEmpty(CurrentLogFile) ? "(未检测到日志)" : Path.GetFileName(CurrentLogFile),
                log_file_updated_ms = CurrentLogUpdatedAtMs,
                log_auto_follow = string.IsNullOrEmpty(_selectedLogFile),
                latest_alert = AlertService.GetLatestAlert(),
                alert_count = AlertService.Count,
                xray_stats = XrayStats.ToDto(),
                auto_toggle_udp_with_tun = Cfg.AutoToggleUdpWithTun,
                tun_udp_allow_delay_ms = Cfg.TunUdpAllowDelayMs,
                udp_auto_paused = _autoPausedFwRules.Count > 0,
                auto_paused_fw_rules = _autoPausedFwRules.ToList(),
                tun_udp_pending_allow = pendingAllow,
                auto_disable_tun_with_apps = Cfg.AutoDisableTunWithApps,
                tun_conflict_apps = Cfg.TunConflictApps.ToList(),
                tun_conflict_nic_keywords = Cfg.TunConflictNicKeywords.ToList(),
                conflict_apps_running = _conflictAppsRunning.ToList(),
                conflict_app_active = _conflictAppsRunning.Count > 0,
                conflict_tun_suspended = _conflictTunSuspended
            };
        }
    }

    public object RulesDto()
    {
        lock (_lock)
        {
            var fpSet = new HashSet<string>(Rules.ForceProxy, StringComparer.OrdinalIgnoreCase);
            var fdSet = new HashSet<string>(Rules.ForceDirect, StringComparer.OrdinalIgnoreCase);
            var mpSet = new HashSet<string>(_v2ManagedProxy, StringComparer.OrdinalIgnoreCase);
            var mdSet = new HashSet<string>(_v2ManagedDirect, StringComparer.OrdinalIgnoreCase);
            bool inSync = fpSet.SetEquals(mpSet) && fdSet.SetEquals(mdSet);

            return new
            {
                force_proxy = Rules.ForceProxy.ToList(),
                force_direct = Rules.ForceDirect.ToList(),
                china_count = ChinaCount,
                v2rayn_routing_name = _v2RoutingRemarks,
                v2rayn_external_proxy = _v2ExtProxy.ToList(),
                v2rayn_external_direct = _v2ExtDirect.ToList(),
                v2rayn_in_sync = inSync
            };
        }
    }
}

internal static class Program
{
    private static bool TryRelaunchAsAdmin()
    {
        if (SystemServices.IsAdmin()) return false;
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath)) return false;
            var psi = new ProcessStartInfo(exePath)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppContext.BaseDirectory
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }

    [STAThread]
    private static void Main()
    {
        if (TryRelaunchAsAdmin())
            return;

        using var mutex = new Mutex(true, @"Global\v2helper_single_instance", out bool createdNew);
        if (!createdNew)
        {
            SystemServices.OpenInBrowser("http://127.0.0.1:18080/");
            return;
        }

        ApplicationConfiguration.Initialize();
        var uiSync = new WindowsFormsSynchronizationContext();
        SynchronizationContext.SetSynchronizationContext(uiSync);
        using var appContext = new ApplicationContext();

        var state = new HelperState();
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            state.XrayStats.MarkStaleAndFlush();
            state.XrayStats.Dispose();
            state.RestoreAutoPausedFwRules("process_exit", allowUac: false);
            state.CleanupSystemProxyOnExit();
        };

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://{state.Cfg.ListenHost}:{state.Cfg.ListenPort}");
        var app = builder.Build();

        NotifyIcon? tray = null;
        int shuttingDown = 0;

        void ShutdownAll()
        {
            if (Interlocked.Exchange(ref shuttingDown, 1) == 1) return;
            state.Cts.Cancel();
            state.XrayStats.MarkStaleAndFlush();
            state.XrayStats.Dispose();
            state.RestoreAutoPausedFwRules("shutdown", allowUac: false);
            state.CleanupSystemProxyOnExit();
            _ = app.StopAsync();
            uiSync.Post(_ =>
            {
                if (tray != null)
                {
                    tray.Visible = false;
                    tray.Dispose();
                    tray = null;
                }
                appContext.ExitThread();
            }, null);
        }

        app.MapGet("/", async ctx => await ServeIndex(ctx, state));
        app.MapGet("/index.html", async ctx => await ServeIndex(ctx, state));
        app.MapGet("/proxy.pac", async ctx =>
        {
            ctx.Response.ContentType = "application/x-ns-proxy-autoconfig; charset=utf-8";
            ctx.Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
            await ctx.Response.WriteAsync(state.PacScript);
        });
        app.MapGet("/api/status", () => Results.Json(state.StatusDto()));
        app.MapGet("/api/rules", () => Results.Json(state.RulesDto()));
        app.MapGet("/api/config", () => Results.Json(state.ConfigDto()));
        app.MapGet("/api/stats", () => Results.Json(state.XrayStats.ToDto()));
        app.MapGet("/api/alerts", () => Results.Json(new { alerts = state.AlertService.GetRecentAlerts() }));
        app.MapPost("/api/alerts/clear", () =>
        {
            state.AlertService.ClearAlerts();
            return Results.Json(new { ok = true });
        });
        app.MapGet("/api/latency", () => Results.Json(state.LatencyProbe.ToDto()));
        app.MapPost("/api/latency/test", () =>
        {
            _ = Task.Run(() => state.LatencyProbe.ProbeAllAsync(
                state.ResolveV2RayNDir(),
                state.Cfg.ProxyHost,
                state.Cfg.ProxyPort,
                force: true,
                state.Cts.Token));
            return Results.Json(new { ok = true, probing = true });
        });
        app.MapGet("/api/logs/files", () => Results.Json(state.ListLogFilesDto()));
        app.MapPost("/api/logs/select", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(ctx.Request.Body);
            var (ok, msg, selected) = state.SelectLogFile(body?.GetValueOrDefault("file"));
            return Results.Json(new { ok, message = msg, selected, files = state.ListLogFilesDto() }, statusCode: ok ? 200 : 400);
        });
        app.MapPost("/api/logs/open-dir", () =>
        {
            var (ok, msg) = state.OpenLogDir();
            return Results.Json(new { ok, message = msg }, statusCode: ok ? 200 : 400);
        });
        app.MapGet("/api/detect-v2rayn", () =>
        {
            string dir = SystemServices.DetectV2RayNDir();
            return Results.Json(new { ok = !string.IsNullOrWhiteSpace(dir), dir });
        });
        app.MapGet("/api/firewall", () => Results.Json(state.FirewallDto()));
        app.MapGet("/api/processes", () => Results.Json(new { processes = SystemServices.ListRunningProcesses() }));
        app.MapGet("/api/logs/stream", async ctx =>
        {
            ctx.Response.ContentType = "text/event-stream; charset=utf-8";
            ctx.Response.Headers.CacheControl = "no-cache";
            var (id, snap, ch) = state.SubscribeLogs();
            try
            {
                foreach (var item in snap)
                {
                    await ctx.Response.WriteAsync($"data: {JsonSerializer.Serialize(item)}\n\n", ctx.RequestAborted);
                }
                await ctx.Response.Body.FlushAsync(ctx.RequestAborted);

                var ct = ctx.RequestAborted;
                while (!ct.IsCancellationRequested)
                {
                    var readTask = ch.Reader.WaitToReadAsync(ct).AsTask();
                    var delayTask = Task.Delay(15000, ct);
                    var done = await Task.WhenAny(readTask, delayTask);
                    if (done == delayTask)
                    {
                        await ctx.Response.WriteAsync(": ping\n\n", ct);
                        await ctx.Response.Body.FlushAsync(ct);
                        continue;
                    }
                    if (!await readTask) break;
                    while (ch.Reader.TryRead(out var ev))
                    {
                        if (ev.EventType == "reset")
                        {
                            string resetJson = JsonSerializer.Serialize(new { file = ev.File ?? "" });
                            await ctx.Response.WriteAsync($"event: reset\ndata: {resetJson}\n\n", ct);
                        }
                        else if (ev.Entry != null)
                        {
                            await ctx.Response.WriteAsync($"data: {JsonSerializer.Serialize(ev.Entry)}\n\n", ct);
                        }
                    }
                    await ctx.Response.Body.FlushAsync(ct);
                }
            }
            catch { }
            finally { state.UnsubscribeLogs(id); }
        });

        app.MapPost("/api/config", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(ctx.Request.Body);
            var (ok, msg) = state.UpdateV2RayNDir(body?.GetValueOrDefault("v2rayn_dir") ?? "");
            return Results.Json(new { ok, message = msg, config = state.ConfigDto() }, statusCode: ok ? 200 : 400);
        });
        app.MapPost("/api/rules", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(ctx.Request.Body);
            var (ok, msg) = state.AddRule(body?.GetValueOrDefault("list") ?? "", body?.GetValueOrDefault("domain") ?? "");
            return Results.Json(new { ok, domain = msg, pac_version = state.PacVersion }, statusCode: ok ? 200 : 400);
        });
        app.MapDelete("/api/rules", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(ctx.Request.Body);
            bool ok = state.RemoveRule(body?.GetValueOrDefault("list") ?? "", body?.GetValueOrDefault("domain") ?? "");
            return Results.Json(new { ok, pac_version = state.PacVersion });
        });
        app.MapPost("/api/rules/sync-v2rayn", () =>
        {
            var (ok, msg) = state.SyncRulesToV2RayNManual();
            return Results.Json(new { ok, message = msg, rules = state.RulesDto() }, statusCode: ok ? 200 : 400);
        });
        app.MapPost("/api/mode", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, JsonElement>>(ctx.Request.Body);
            bool paused = body != null && body.TryGetValue("paused", out var v) && v.GetBoolean();
            state.SetSystemProxyModeManual(paused ? "clear" : state.Cfg.DefaultNonTunProxyMode);
            return Results.Json(state.StatusDto());
        });
        app.MapPost("/api/sysproxy", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(ctx.Request.Body);
            state.SetSystemProxyModeManual(body?.GetValueOrDefault("mode") ?? "sysproxy");
            return Results.Json(state.StatusDto());
        });
        app.MapPost("/api/firewall", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<JsonElement>(ctx.Request.Body);
            string prog = body.TryGetProperty("program", out var p) ? p.GetString() ?? "" : "";
            var nics = body.TryGetProperty("interfaces", out var i)
                ? i.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x != "").ToList()
                : [];
            var (ok, msg) = state.AddFirewallRuleManaged(prog, nics);
            return Results.Json(new { ok, message = msg }, statusCode: ok ? 200 : 400);
        });
        app.MapPost("/api/firewall/auto-toggle", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<JsonElement>(ctx.Request.Body);
            bool enabled = !body.TryGetProperty("enabled", out var e) || e.GetBoolean();
            int? delayMs = body.TryGetProperty("delay_ms", out var d) && d.ValueKind == JsonValueKind.Number && d.TryGetInt32(out int ms)
                ? ms
                : null;
            state.SetAutoToggleUdp(enabled, delayMs);
            return Results.Json(new { ok = true, status = state.StatusDto() });
        });
        app.MapPost("/api/conflict-tun", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<JsonElement>(ctx.Request.Body);
            bool? enabled = body.TryGetProperty("enabled", out var e) && (e.ValueKind == JsonValueKind.True || e.ValueKind == JsonValueKind.False)
                ? e.GetBoolean()
                : null;
            List<string>? apps = body.TryGetProperty("apps", out var a) && a.ValueKind == JsonValueKind.Array
                ? a.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x != "").ToList()
                : null;
            List<string>? nicKws = body.TryGetProperty("nic_keywords", out var n) && n.ValueKind == JsonValueKind.Array
                ? n.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x != "").ToList()
                : null;
            state.SetConflictTunConfig(enabled, apps, nicKws);
            return Results.Json(new { ok = true, status = state.StatusDto(), config = state.ConfigDto() });
        });
        app.MapPut("/api/firewall", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<JsonElement>(ctx.Request.Body);
            string name = body.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
            bool enabled = body.TryGetProperty("enabled", out var e) && e.GetBoolean();
            var (ok, msg) = state.ToggleFirewallRuleManaged(name, enabled);
            return Results.Json(new { ok, message = msg }, statusCode: ok ? 200 : 400);
        });
        app.MapDelete("/api/firewall", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(ctx.Request.Body);
            var (ok, msg) = state.DeleteFirewallRuleManaged(body?.GetValueOrDefault("name") ?? "");
            return Results.Json(new { ok, message = msg }, statusCode: ok ? 200 : 400);
        });
        app.MapPost("/api/shutdown", () =>
        {
            _ = Task.Delay(200).ContinueWith(_ => ShutdownAll());
            return Results.Json(new { ok = true });
        });

        state.RefreshInterfacesAndSync(forceApply: true);
        NetworkChange.NetworkAddressChanged += (_, _) => state.RefreshInterfacesAndSync();
        _ = Task.Run(async () =>
        {
            while (!state.Cts.Token.IsCancellationRequested)
            {
                await Task.Delay(1000, state.Cts.Token).ContinueWith(_ => { });
                if (!state.Cts.Token.IsCancellationRequested)
                {
                    state.RefreshInterfacesAndSync();
                    state.RefreshV2RayNRoutingDomains(rebuildPacIfChanged: true);
                }
            }
        });
        _ = Task.Run(() => state.RunLogTailLoopAsync());
        _ = Task.Run(() => state.XrayStats.RunLoopAsync(
            () => state.ResolveV2RayNDir(),
            () => state.Cfg.XrayStatsUrl,
            () => state.TunActive,
            () => state.ManualPaused,
            state.Cts.Token));
        _ = app.RunAsync();

        string errorLogUrl = state.UiUrl + "?tab=logs&level=error&file=verror";
        var menu = new ContextMenuStrip();
        var nodeSep = new ToolStripSeparator();
        var routingSep = new ToolStripSeparator();
        var sysProxyClearItem = new ToolStripMenuItem(
            L10n.T("清除系统代理", "Clear System Proxy"),
            null,
            (_, _) => state.SetSystemProxyModeManual("clear"));
        var sysProxyFixedItem = new ToolStripMenuItem(
            L10n.T($"系统代理 ({state.Cfg.ProxyPort})", $"System Proxy ({state.Cfg.ProxyPort})"),
            null,
            (_, _) => state.SetSystemProxyModeManual("sysproxy"));
        var sysProxyPacItem = new ToolStripMenuItem(
            L10n.T("PAC 分流", "PAC Proxy"),
            null,
            (_, _) => state.SetSystemProxyModeManual("pac"));
        var sysProxyUnchangedItem = new ToolStripMenuItem(
            L10n.T("不改变系统代理", "Unchanged System Proxy"),
            null,
            (_, _) => state.SetSystemProxyModeManual("unchanged"));
        var proxySep = new ToolStripSeparator();
        var recentAlertItem = new ToolStripMenuItem("", null, (_, _) => SystemServices.OpenInBrowser(errorLogUrl))
        {
            Visible = false
        };
        var testLatencyItem = new ToolStripMenuItem(
            L10n.T("测全部真延迟", "Test All True Delay"),
            null,
            (_, _) => _ = Task.Run(() => state.LatencyProbe.ProbeAllAsync(
                state.ResolveV2RayNDir(),
                state.Cfg.ProxyHost,
                state.Cfg.ProxyPort,
                force: true,
                state.Cts.Token)));
        var tunItem = new ToolStripMenuItem(
            L10n.T("开启 TUN 模式", "Enable TUN Mode"),
            null,
            (_, _) => _ = Task.Run(() => state.ToggleV2RayNTunManual()));
        var openItem = new ToolStripMenuItem(
            L10n.T("打开控制台 (浏览器)", "Open Console (Browser)"),
            null,
            (_, _) => SystemServices.OpenInBrowser(state.UiUrl));
        var exitSep = new ToolStripSeparator();
        var exitItem = new ToolStripMenuItem(
            L10n.T("安全退出", "Safe Exit"),
            null,
            (_, _) => ShutdownAll());

        menu.Items.AddRange([
            nodeSep,
            routingSep,
            sysProxyClearItem,
            sysProxyFixedItem,
            sysProxyPacItem,
            sysProxyUnchangedItem,
            proxySep,
            recentAlertItem,
            testLatencyItem,
            tunItem,
            openItem,
            exitSep,
            exitItem
        ]);

        var dynamicNodeItems = new List<ToolStripItem>();
        var nodeMenuItems = new List<(ToolStripMenuItem Item, V2NodeInfo Node)>();
        List<string> lastNodeIds = [];
        static string EscMenu(string s) => s.Replace("&", "&&");

        void UpdateTestLatencyMenuItem()
        {
            if (state.LatencyProbe.IsProbing)
            {
                var (done, total) = state.LatencyProbe.Progress;
                testLatencyItem.Text = total > 0
                    ? L10n.T($"正在测真延迟 ({done}/{total})...", $"Testing true delay ({done}/{total})...")
                    : L10n.T("正在测真延迟...", "Testing true delay...");
                testLatencyItem.Enabled = false;
            }
            else
            {
                testLatencyItem.Text = L10n.T("测全部真延迟", "Test All True Delay");
                testLatencyItem.Enabled = true;
            }
        }

        void UpdateRecentAlertMenuItem()
        {
            var latest = state.AlertService.GetLatestAlert();
            if (latest == null)
            {
                recentAlertItem.Visible = false;
                return;
            }
            string countSuffix = latest.Count > 1 ? $" (x{latest.Count})" : "";
            string text = $"{L10n.T("最近告警", "Latest Alert")}: {latest.Summary}{countSuffix}";
            if (text.Length > 72) text = text[..69] + "...";
            recentAlertItem.Text = EscMenu(text);
            recentAlertItem.Visible = true;
        }

        void RebuildTopLevelNodes()
        {
            foreach (var old in dynamicNodeItems)
            {
                menu.Items.Remove(old);
                old.Dispose();
            }
            dynamicNodeItems.Clear();
            nodeMenuItems.Clear();

            var (currentId, nodes) = SystemServices.ListV2RayNNodes(state.ResolveV2RayNDir());
            state.LatencyProbe.SeedFromV2RayNDelays(nodes);
            lastNodeIds = nodes.Select(n => n.IndexId).ToList();
            var toInsert = new List<ToolStripItem>();

            if (nodes.Count == 0)
            {
                toInsert.Add(new ToolStripMenuItem(L10n.T("未检测到节点", "No nodes found")) { Enabled = false });
            }
            else
            {
                var groups = new List<(string Name, List<V2NodeInfo> Items)>();
                var groupMap = new Dictionary<string, List<V2NodeInfo>>(StringComparer.OrdinalIgnoreCase);
                foreach (var n in nodes)
                {
                    string gname = string.IsNullOrWhiteSpace(n.SubRemarks) ? L10n.T("默认分组", "Default") : n.SubRemarks;
                    if (!groupMap.TryGetValue(gname, out var list))
                    {
                        list = [];
                        groupMap[gname] = list;
                        groups.Add((gname, list));
                    }
                    list.Add(n);
                }

                ToolStripMenuItem MakeNodeItem(V2NodeInfo n)
                {
                    string suffix = state.LatencyProbe.FormatTraySuffix(n.IndexId);
                    var item = new ToolStripMenuItem(EscMenu(n.Remarks + suffix), null, (_, _) =>
                        _ = Task.Run(() => state.SwitchV2RayNNodeManual(n.IndexId, n.SubId)))
                    {
                        Checked = !string.IsNullOrEmpty(currentId) &&
                                  n.IndexId.Equals(currentId, StringComparison.OrdinalIgnoreCase),
                        Tag = n
                    };
                    nodeMenuItems.Add((item, n));
                    return item;
                }

                if (groups.Count <= 1 || nodes.Count <= 25)
                {
                    foreach (var n in nodes.Take(40))
                        toInsert.Add(MakeNodeItem(n));
                }
                else
                {
                    foreach (var (gname, items) in groups)
                    {
                        var sub = new ToolStripMenuItem(EscMenu(gname))
                        {
                            Checked = !string.IsNullOrEmpty(currentId) &&
                                      items.Any(n => n.IndexId.Equals(currentId, StringComparison.OrdinalIgnoreCase))
                        };
                        foreach (var n in items.Take(40))
                            sub.DropDownItems.Add(MakeNodeItem(n));
                        toInsert.Add(sub);
                    }
                }
            }

            for (int i = 0; i < toInsert.Count; i++)
            {
                menu.Items.Insert(i, toInsert[i]);
                dynamicNodeItems.Add(toInsert[i]);
            }
        }

        var dynamicRoutingItems = new List<ToolStripItem>();

        void RebuildRoutingMenu()
        {
            foreach (var old in dynamicRoutingItems)
            {
                menu.Items.Remove(old);
                old.Dispose();
            }
            dynamicRoutingItems.Clear();

            int insertIdx = menu.Items.IndexOf(nodeSep) + 1;
            var (currentRoutingId, routings) = SystemServices.ListV2RayNRoutings(state.ResolveV2RayNDir());
            if (routings.Count == 0)
            {
                var emptyItem = new ToolStripMenuItem(L10n.T("未检测到路由规则", "No routing rules found")) { Enabled = false };
                menu.Items.Insert(insertIdx, emptyItem);
                dynamicRoutingItems.Add(emptyItem);
                return;
            }

            foreach (var r in routings)
            {
                var rItem = new ToolStripMenuItem(EscMenu(r.Remarks), null, (_, _) =>
                    _ = Task.Run(() => state.SwitchV2RayNRoutingManual(r.Id)))
                {
                    Checked = !string.IsNullOrEmpty(currentRoutingId) &&
                              r.Id.Equals(currentRoutingId, StringComparison.OrdinalIgnoreCase)
                };
                menu.Items.Insert(insertIdx++, rItem);
                dynamicRoutingItems.Add(rItem);
            }
        }

        state.LatencyProbe.LatencyUpdated += () =>
        {
            uiSync.Post(_ =>
            {
                if (Volatile.Read(ref shuttingDown) == 1) return;
                UpdateTestLatencyMenuItem();
                if (menu.Visible)
                {
                    foreach (var (item, node) in nodeMenuItems)
                    {
                        if (!item.IsDisposed)
                        {
                            string suffix = state.LatencyProbe.FormatTraySuffix(node.IndexId);
                            item.Text = EscMenu(node.Remarks + suffix);
                        }
                    }
                }
            }, null);
        };

        state.AlertService.AlertTriggered += alert =>
        {
            uiSync.Post(_ =>
            {
                if (Volatile.Read(ref shuttingDown) == 1 || tray == null) return;
                UpdateRecentAlertMenuItem();
                try
                {
                    tray.ShowBalloonTip(
                        4500,
                        L10n.T("v2helper 错误告警", "v2helper Error Alert"),
                        alert.Summary,
                        ToolTipIcon.Warning);
                }
                catch { }
            }, null);
        };

        state.AlertService.AlertsCleared += () =>
        {
            uiSync.Post(_ =>
            {
                if (Volatile.Read(ref shuttingDown) == 1) return;
                UpdateRecentAlertMenuItem();
            }, null);
        };

        menu.Opening += (_, _) =>
        {
            RebuildTopLevelNodes();
            RebuildRoutingMenu();
            UpdateRecentAlertMenuItem();
            UpdateTestLatencyMenuItem();
            tunItem.Text = state.TunActive
                ? L10n.T("关闭 TUN 模式", "Disable TUN Mode")
                : L10n.T("开启 TUN 模式", "Enable TUN Mode");
            sysProxyClearItem.Checked = state.SysProxyMode == "clear";
            sysProxyFixedItem.Checked = state.SysProxyMode == "sysproxy";
            sysProxyPacItem.Checked = state.SysProxyMode == "pac";
            sysProxyUnchangedItem.Checked = state.SysProxyMode == "unchanged";

            // 严禁阻塞 UI 线程：菜单展开先用缓存渲染，后台按需触发真延迟刷新
            if (state.LatencyProbe.NeedsBackgroundRefresh(lastNodeIds))
            {
                _ = Task.Run(() => state.LatencyProbe.ProbeAllAsync(
                    state.ResolveV2RayNDir(),
                    state.Cfg.ProxyHost,
                    state.Cfg.ProxyPort,
                    force: false,
                    state.Cts.Token));
            }
        };
        RebuildTopLevelNodes();
        RebuildRoutingMenu();
        UpdateRecentAlertMenuItem();
        UpdateTestLatencyMenuItem();

        tray = new NotifyIcon
        {
            Icon = CreateTrayIcon(),
            Text = "v2helper",
            ContextMenuStrip = menu,
            Visible = true
        };
        tray.DoubleClick += (_, _) => SystemServices.OpenInBrowser(state.UiUrl);
        tray.BalloonTipClicked += (_, _) => SystemServices.OpenInBrowser(errorLogUrl);

        if (state.Cfg.OpenBrowserOnStart)
            SystemServices.OpenInBrowser(state.UiUrl);

        Application.Run(appContext);
        state.XrayStats.MarkStaleAndFlush();
        state.XrayStats.Dispose();
        state.RestoreAutoPausedFwRules("exit", allowUac: false);
        state.CleanupSystemProxyOnExit();
    }

    private static async Task ServeIndex(HttpContext ctx, HelperState state)
    {
        if (!File.Exists(state.UiIndexPath)) { ctx.Response.StatusCode = 404; return; }
        ctx.Response.ContentType = "text/html; charset=utf-8";
        ctx.Response.Headers.CacheControl = "no-store";
        await ctx.Response.SendFileAsync(state.UiIndexPath);
    }

    private static Icon CreateTrayIcon()
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        using var bg = new SolidBrush(Color.FromArgb(15, 23, 42));
        using var border = new Pen(Color.FromArgb(56, 189, 248), 2.5f);
        using var vPen = new Pen(Color.FromArgb(34, 197, 94), 2.8f);
        g.FillEllipse(bg, 2, 2, 28, 28);
        g.DrawEllipse(border, 2, 2, 28, 28);
        g.DrawLines(vPen, [new Point(9, 11), new Point(16, 23), new Point(23, 11)]);
        return Icon.FromHandle(bmp.GetHicon());
    }
}
