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
using Microsoft.Web.WebView2.WinForms;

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
    [property: JsonPropertyName("outbound")] string Outbound);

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

    private readonly object _lock = new();
    private readonly SemaphoreSlim _syncGate = new(1, 1);
    public int PacVersion { get; private set; } = 1;
    public string PacScript { get; private set; } = "";
    public double PacSizeKb { get; private set; }
    public bool ManualPaused { get; set; }
    public bool TunActive { get; private set; }
    public List<string> TunInterfaces { get; private set; } = [];
    public List<string> ConnectedInterfaces { get; private set; } = [];
    public string CurrentMode { get; private set; } = "INIT";
    public string CurrentLogFile { get; private set; } = "";

    private HashSet<string> _lastPhysicalInterfaces = new(StringComparer.OrdinalIgnoreCase);
    private bool _physicalBaselineInitialized;
    private string _lastSyncSig = "";
    private long _lastSyncTick;
    private readonly List<string> _pendingFwNotices = [];

    private readonly Queue<LogEntry> _logs = new();
    private readonly ConcurrentDictionary<Guid, Channel<LogEntry>> _subscribers = new();
    public CancellationTokenSource Cts { get; } = new();

    public string UiUrl => $"http://{Cfg.ListenHost}:{Cfg.ListenPort}/";
    public string PacUrl => $"http://{Cfg.ListenHost}:{Cfg.ListenPort}/proxy.pac?v={PacVersion}";

    public HelperState()
    {
        BaseDir = AppContext.BaseDirectory;
        if (!File.Exists(ConfigPath))
            File.WriteAllText(ConfigPath, JsonSerializer.Serialize(new AppConfig(), JsonOpts));
        Cfg = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(ConfigPath)) ?? new AppConfig();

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
        File.WriteAllText(ConfigPath, JsonSerializer.Serialize(Cfg, JsonOpts));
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
                geosite_exists = !string.IsNullOrWhiteSpace(geoPath) && File.Exists(geoPath)
            };
        }
    }

    public List<string> PhysicalInterfaces()
    {
        lock (_lock)
        {
            var tuns = new HashSet<string>(TunInterfaces, StringComparer.OrdinalIgnoreCase);
            return ConnectedInterfaces.Where(i => !tuns.Contains(i)).ToList();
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

    public void RebuildPac(bool applyRegistry = true)
    {
        lock (_lock)
        {
            PacVersion++;
            PacScript = GeoSiteAndBloom.BuildPacScript(
                Cfg.ProxyHost, Cfg.ProxyPort, Rules.ForceProxy, Rules.ForceDirect, _bfM, _bfK, _bfB64);
            PacSizeKb = Encoding.UTF8.GetByteCount(PacScript) / 1024.0;
            if (applyRegistry && CurrentMode == "PAC")
                SystemServices.SetSystemPac(PacUrl);
        }
    }

    public void RefreshInterfacesAndSync(bool forceApply = false)
    {
        if (!_syncGate.Wait(0)) return;
        try
        {
            var connected = SystemServices.GetConnectedInterfaces();
            var kws = Cfg.TunKeywords.Select(k => k.ToLowerInvariant()).ToList();
            var tuns = connected.Where(n => kws.Any(k => n.ToLowerInvariant().Contains(k))).ToList();
            var tunSet = new HashSet<string>(tuns, StringComparer.OrdinalIgnoreCase);
            var physical = connected.Where(n => !tunSet.Contains(n)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            List<string> newlyAddedNics = [];
            bool shouldSync = false;

            lock (_lock)
            {
                ConnectedInterfaces = connected;
                TunInterfaces = tuns;
                TunActive = tuns.Count > 0;

                var physSet = new HashSet<string>(physical, StringComparer.OrdinalIgnoreCase);
                if (!_physicalBaselineInitialized)
                {
                    _physicalBaselineInitialized = true;
                }
                else
                {
                    newlyAddedNics = physical.Where(n => !_lastPhysicalInterfaces.Contains(n)).ToList();
                }
                _lastPhysicalInterfaces = physSet;

                if (newlyAddedNics.Count > 0)
                {
                    string sig = string.Join("|", newlyAddedNics.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                                 + "::"
                                 + string.Join("|", physical.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
                    long now = Environment.TickCount64;
                    if (sig != _lastSyncSig || (now - _lastSyncTick) > 6000)
                    {
                        _lastSyncSig = sig;
                        _lastSyncTick = now;
                        shouldSync = true;
                    }
                }
            }

            if (shouldSync && newlyAddedNics.Count > 0)
            {
                var (addedRules, programs) = SystemServices.SyncNewInterfacesToExistingRules(newlyAddedNics, physical);
                if (addedRules.Count > 0)
                {
                    string nicsText = string.Join(", ", newlyAddedNics);
                    string progsText = string.Join(", ", programs.Distinct(StringComparer.OrdinalIgnoreCase));
                    string msg = L10n.T(
                        $"检测到新物理网卡 [{nicsText}]，已自动为 {progsText} 补建 UDP 防火墙规则",
                        $"Detected new physical NIC(s) [{nicsText}]; auto-updated UDP firewall rules for {progsText}");
                    lock (_lock) _pendingFwNotices.Add(msg);
                }
            }

            SyncMode(forceApply);
        }
        finally
        {
            _syncGate.Release();
        }
    }

    public void SyncMode(bool forceApply = false)
    {
        lock (_lock)
        {
            string target = ManualPaused ? "PAUSED" : (TunActive ? "TUN" : "PAC");
            if (target != CurrentMode || forceApply)
            {
                CurrentMode = target;
                if (target == "PAC") SystemServices.SetSystemPac(PacUrl);
                else SystemServices.ClearSystemPac();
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

    public (Guid Id, List<LogEntry> Snapshot, Channel<LogEntry> Channel) SubscribeLogs()
    {
        var ch = Channel.CreateBounded<LogEntry>(new BoundedChannelOptions(200) { FullMode = BoundedChannelFullMode.DropOldest });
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
            while (_logs.Count > 500) _logs.Dequeue();
        }
        foreach (var ch in _subscribers.Values) ch.Writer.TryWrite(entry);
    }

    private static LogEntry? ParseLogLine(string line, bool isErrorLog)
    {
        if (isErrorLog)
        {
            var m = ErrorRegex.Match(line);
            if (!m.Success) return null;
            string outbound = m.Groups["outbound"].Success ? m.Groups["outbound"].Value.Trim() : "default";
            return new LogEntry(
                m.Groups["time"].Value.Split(' ')[^1],
                m.Groups["proto"].Value.ToUpperInvariant(),
                m.Groups["host"].Value.Trim('[', ']'),
                m.Groups["port"].Value,
                "tun",
                outbound);
        }
        else
        {
            var m = AccessRegex.Match(line);
            if (!m.Success) return null;
            string proto = m.Groups["proto"].Success ? m.Groups["proto"].Value.ToUpperInvariant() : "HTTP";
            string port = m.Groups["port"].Success ? m.Groups["port"].Value : (proto == "HTTPS" ? "443" : "80");
            return new LogEntry(
                m.Groups["time"].Value.Split(' ')[^1],
                proto,
                m.Groups["host"].Value.Trim('[', ']'),
                port,
                m.Groups["inbound"].Value.Trim(),
                m.Groups["outbound"].Value.Trim());
        }
    }

    public async Task RunLogTailLoopAsync()
    {
        string currentPath = "";
        bool currentIsError = false;
        int seenCfgVer = -1;
        FileStream? fs = null;
        StreamReader? sr = null;

        try
        {
            while (!Cts.Token.IsCancellationRequested)
            {
                bool wantError = TunActive;
                string prefix = wantError ? "Verror_" : Cfg.LogPrefix;
                string logDir = ResolveLogDir();
                int cfgVer;
                lock (_lock) cfgVer = _configVersion;

                string latest = "";
                if (!string.IsNullOrWhiteSpace(logDir) && Directory.Exists(logDir))
                {
                    latest = Directory.GetFiles(logDir, $"{prefix}*.txt")
                                      .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
                                      .FirstOrDefault() ?? "";
                }

                if (cfgVer != seenCfgVer)
                {
                    seenCfgVer = cfgVer;
                    sr?.Dispose(); fs?.Dispose(); sr = null; fs = null;
                    currentPath = "";
                    lock (_lock) CurrentLogFile = "";
                }

                if (!string.IsNullOrEmpty(latest) && (latest != currentPath || wantError != currentIsError))
                {
                    sr?.Dispose(); fs?.Dispose(); sr = null; fs = null;
                    currentPath = latest;
                    currentIsError = wantError;
                    lock (_lock) CurrentLogFile = currentPath;
                    try
                    {
                        fs = new FileStream(currentPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        sr = new StreamReader(fs, Encoding.UTF8);
                        var tail = new Queue<string>();
                        while (await sr.ReadLineAsync() is { } line)
                        {
                            tail.Enqueue(line);
                            if (tail.Count > 100) tail.Dequeue();
                        }
                        foreach (var l in tail)
                        {
                            var item = ParseLogLine(l, currentIsError);
                            if (item != null) PushLog(item);
                        }
                    }
                    catch { sr?.Dispose(); fs?.Dispose(); sr = null; fs = null; }
                }

                if (fs != null && sr != null)
                {
                    try
                    {
                        long len = new FileInfo(currentPath).Length;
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
                        if (len < fs.Position)
                        {
                            fs.Seek(0, SeekOrigin.Begin);
                            sr.DiscardBufferedData();
                        }
                        while (await sr.ReadLineAsync() is { } line)
                        {
                            var item = ParseLogLine(line, currentIsError);
                            if (item != null) PushLog(item);
                        }
                    }
                    catch { sr?.Dispose(); fs?.Dispose(); sr = null; fs = null; currentPath = ""; }
                }

                await Task.Delay(350, Cts.Token);
            }
        }
        catch (OperationCanceledException) { }
        finally { sr?.Dispose(); fs?.Dispose(); }
    }

    public object StatusDto()
    {
        lock (_lock)
        {
            return new
            {
                mode = CurrentMode,
                manual_paused = ManualPaused,
                tun_active = TunActive,
                tun_interfaces = TunInterfaces,
                connected_interfaces = ConnectedInterfaces,
                pac_version = PacVersion,
                pac_size_kb = Math.Round(PacSizeKb, 1),
                pac_url = PacUrl,
                // 保持 "(未检测到日志)" 作为固定标识，由前端 ui/index.html 按所选语言渲染
                log_file = string.IsNullOrEmpty(CurrentLogFile) ? "(未检测到日志)" : Path.GetFileName(CurrentLogFile)
            };
        }
    }

    public object RulesDto()
    {
        lock (_lock)
        {
            return new
            {
                force_proxy = Rules.ForceProxy.ToList(),
                force_direct = Rules.ForceDirect.ToList(),
                china_count = ChinaCount
            };
        }
    }
}

public class MainForm : Form
{
    private WebView2? _webView;
    private readonly string _url;
    private bool _allowClose;
    private bool _initializing;

    public MainForm(string url)
    {
        _url = url;
        Text = L10n.T("v2helper 控制台", "v2helper Console");
        Width = 1120;
        Height = 760;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(15, 23, 42);
    }

    public async Task OpenConsoleAsync()
    {
        Show();
        Activate();
        if (_webView != null || _initializing) return;

        _initializing = true;
        try
        {
            var wv = new WebView2 { Dock = DockStyle.Fill };
            Controls.Add(wv);
            _webView = wv;
            await wv.EnsureCoreWebView2Async();
            wv.Source = new Uri(_url);
        }
        catch
        {
            ReleaseWebView();
            Process.Start(new ProcessStartInfo(_url) { UseShellExecute = true });
            Hide();
        }
        finally
        {
            _initializing = false;
        }
    }

    private void ReleaseWebView()
    {
        if (_webView == null) return;
        Controls.Remove(_webView);
        _webView.Dispose();
        _webView = null;
    }

    public void ForceClose()
    {
        _allowClose = true;
        ReleaseWebView();
        Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowClose && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            ReleaseWebView();
            return;
        }
        ReleaseWebView();
        base.OnFormClosing(e);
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
            Process.Start(new ProcessStartInfo("http://127.0.0.1:18080/") { UseShellExecute = true });
            return;
        }

        ApplicationConfiguration.Initialize();
        var state = new HelperState();
        AppDomain.CurrentDomain.ProcessExit += (_, _) => SystemServices.ClearSystemPac();

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://{state.Cfg.ListenHost}:{state.Cfg.ListenPort}");
        var app = builder.Build();

        MainForm? mainForm = null;
        NotifyIcon? tray = null;

        void ShutdownAll()
        {
            state.Cts.Cancel();
            SystemServices.ClearSystemPac();
            _ = app.StopAsync();
            if (mainForm != null && !mainForm.IsDisposed)
                mainForm.BeginInvoke(() => { tray?.Dispose(); mainForm.ForceClose(); Application.Exit(); });
            else
                Application.Exit();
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
        app.MapGet("/api/detect-v2rayn", () =>
        {
            string dir = SystemServices.DetectV2RayNDir();
            return Results.Json(new { ok = !string.IsNullOrWhiteSpace(dir), dir });
        });
        app.MapGet("/api/firewall", () => Results.Json(new
        {
            is_admin = SystemServices.IsAdmin(),
            physical_interfaces = state.PhysicalInterfaces(),
            rules = SystemServices.ListFirewallRules(),
            notices = state.ConsumeFwNotices()
        }));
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
                await foreach (var item in ch.Reader.ReadAllAsync(ctx.RequestAborted))
                {
                    await ctx.Response.WriteAsync($"data: {JsonSerializer.Serialize(item)}\n\n", ctx.RequestAborted);
                    await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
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
        app.MapPost("/api/mode", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, JsonElement>>(ctx.Request.Body);
            state.ManualPaused = body != null && body.TryGetValue("paused", out var v) && v.GetBoolean();
            state.SyncMode(forceApply: true);
            return Results.Json(state.StatusDto());
        });
        app.MapPost("/api/firewall", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<JsonElement>(ctx.Request.Body);
            string prog = body.TryGetProperty("program", out var p) ? p.GetString() ?? "" : "";
            var nics = body.TryGetProperty("interfaces", out var i)
                ? i.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x != "").ToList()
                : [];
            var (ok, msg) = SystemServices.AddFirewallRule(prog, nics);
            return Results.Json(new { ok, message = msg }, statusCode: ok ? 200 : 400);
        });
        app.MapPut("/api/firewall", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<JsonElement>(ctx.Request.Body);
            string name = body.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
            bool enabled = body.TryGetProperty("enabled", out var e) && e.GetBoolean();
            var (ok, msg) = SystemServices.ToggleFirewallRule(name, enabled);
            return Results.Json(new { ok, message = msg }, statusCode: ok ? 200 : 400);
        });
        app.MapDelete("/api/firewall", async (HttpContext ctx) =>
        {
            var body = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(ctx.Request.Body);
            var (ok, msg) = SystemServices.DeleteFirewallRule(body?.GetValueOrDefault("name") ?? "");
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
                await Task.Delay(4000, state.Cts.Token).ContinueWith(_ => { });
                if (!state.Cts.Token.IsCancellationRequested) state.RefreshInterfacesAndSync();
            }
        });
        _ = Task.Run(() => state.RunLogTailLoopAsync());
        _ = app.RunAsync();

        mainForm = new MainForm(state.UiUrl);
        var menu = new ContextMenuStrip();
        var openItem = new ToolStripMenuItem(
            L10n.T("打开控制台", "Open Console"),
            null,
            (_, _) => _ = mainForm.OpenConsoleAsync());
        var browserItem = new ToolStripMenuItem(
            L10n.T("在浏览器中打开", "Open in Browser"),
            null,
            (_, _) => Process.Start(new ProcessStartInfo(state.UiUrl) { UseShellExecute = true }));
        var pauseItem = new ToolStripMenuItem(
            L10n.T("暂停 PAC", "Pause PAC"),
            null,
            (_, _) =>
            {
                state.ManualPaused = !state.ManualPaused;
                state.SyncMode(forceApply: true);
            });
        menu.Opening += (_, _) =>
            pauseItem.Text = state.ManualPaused
                ? L10n.T("恢复自动 PAC", "Resume Auto PAC")
                : L10n.T("暂停 PAC", "Pause PAC");
        var exitItem = new ToolStripMenuItem(
            L10n.T("安全退出", "Safe Exit"),
            null,
            (_, _) => ShutdownAll());
        menu.Items.AddRange([openItem, browserItem, pauseItem, new ToolStripSeparator(), exitItem]);

        tray = new NotifyIcon
        {
            Icon = CreateTrayIcon(),
            Text = "v2helper",
            ContextMenuStrip = menu,
            Visible = true
        };
        tray.DoubleClick += (_, _) => _ = mainForm.OpenConsoleAsync();

        if (state.Cfg.OpenBrowserOnStart)
            _ = mainForm.OpenConsoleAsync();

        Application.Run();
        SystemServices.ClearSystemPac();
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
