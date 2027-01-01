using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace V2Helper;

public sealed class XrayStatsService : IDisposable
{
    public const string SharedMemoryName = @"Local\v2helper_xray_stats_v1";
    private const uint ShmMagic = 0x56325354; // "V2ST"
    private const uint ShmVersion = 1;
    private const uint ShmSize = 4096;
    private const int ShmHeaderSize = 16;
    private const int MaxJsonBytes = (int)ShmSize - ShmHeaderSize - 1;
    private const int PollIntervalMs = 750;
    private const long StaleAfterFailMs = 2500;

    private const uint PAGE_READWRITE = 0x04;
    private const uint FILE_MAP_ALL_ACCESS = 0xF001F;
    private const uint SDDL_REVISION_1 = 1;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSDRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileMappingW(
        IntPtr hFile,
        IntPtr lpFileMappingAttributes,
        uint flProtect,
        uint dwMaximumSizeHigh,
        uint dwMaximumSizeLow,
        string lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr MapViewOfFile(
        IntPtr hFileMappingObject,
        uint dwDesiredAccess,
        uint dwFileOffsetHigh,
        uint dwFileOffsetLow,
        UIntPtr dwNumberOfBytesToMap);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UnmapViewOfFile(IntPtr lpBaseAddress);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public string SnapshotJsonPath { get; }

    private readonly HttpClient _http;
    private readonly object _lock = new();
    private readonly object _shmLock = new();

    private IntPtr _shmHandle = IntPtr.Zero;
    private IntPtr _shmView = IntPtr.Zero;
    private uint _shmSeq;
    private int _disposed;

    private string _cachedConfigPath = "";
    private DateTime _cachedConfigMtime = DateTime.MinValue;
    private long _cachedConfigLen;
    private string _cachedMetricsUrl = "";

    private long _prevUp;
    private long _prevDown;
    private long _prevSampleTick;
    private bool _hasBaseline;
    private long _lastGoodTick;

    private long _proxyUpBps;
    private long _proxyDownBps;
    private string _mode = "STALE";
    private long _timestampMs;
    private bool _stale = true;
    private bool _connected;
    private string _metricsUrl = "";
    private string _matchedTag = "";
    private string _note = "init";

    public XrayStatsService()
    {
        SnapshotJsonPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "v2helper",
            "xray_stats.json");

        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2)
        };
        _http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMilliseconds(900)
        };

        InitSharedMemory();
        PublishSnapshot(0, 0, "STALE", stale: true, connected: false, metricsUrl: "", matchedTag: "", note: "init");
    }

    private void InitSharedMemory()
    {
        IntPtr sd = IntPtr.Zero;
        IntPtr saPtr = IntPtr.Zero;
        try
        {
            // 允许中完整性 explorer.exe（Authenticated Users）以只读打开，即使 v2helper 以管理员运行
            const string sddl = "D:(A;;GA;;;BA)(A;;GR;;;AU)";
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out sd, out _))
            {
                var sa = new SECURITY_ATTRIBUTES
                {
                    nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                    lpSecurityDescriptor = sd,
                    bInheritHandle = false
                };
                saPtr = Marshal.AllocHGlobal(Marshal.SizeOf<SECURITY_ATTRIBUTES>());
                Marshal.StructureToPtr(sa, saPtr, false);
            }

            _shmHandle = CreateFileMappingW(InvalidHandleValue, saPtr, PAGE_READWRITE, 0, ShmSize, SharedMemoryName);
            if (_shmHandle == IntPtr.Zero && saPtr != IntPtr.Zero)
            {
                _shmHandle = CreateFileMappingW(InvalidHandleValue, IntPtr.Zero, PAGE_READWRITE, 0, ShmSize, SharedMemoryName);
            }

            if (_shmHandle != IntPtr.Zero)
            {
                _shmView = MapViewOfFile(_shmHandle, FILE_MAP_ALL_ACCESS, 0, 0, (UIntPtr)ShmSize);
            }
        }
        catch { }
        finally
        {
            if (saPtr != IntPtr.Zero) Marshal.FreeHGlobal(saPtr);
            if (sd != IntPtr.Zero) LocalFree(sd);
        }
    }

    public async Task RunLoopAsync(
        Func<string> getV2RayNDir,
        Func<string> getOverrideUrl,
        Func<bool> isTunActive,
        Func<bool> isManualPaused,
        CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                string metricsUrl = ResolveMetricsUrl(getV2RayNDir(), getOverrideUrl());
                if (string.IsNullOrEmpty(metricsUrl))
                {
                    _hasBaseline = false;
                    PublishSnapshot(0, 0, "STALE", stale: true, connected: false, metricsUrl: "", matchedTag: "", note: "stats_disabled");
                }
                else
                {
                    try
                    {
                        using var resp = await _http.GetAsync(metricsUrl, ct);
                        resp.EnsureSuccessStatusCode();
                        string json = await resp.Content.ReadAsStringAsync(ct);

                        if (TryExtractProxyBytes(json, out long upTotal, out long downTotal, out string matchedTag))
                        {
                            long nowTick = Environment.TickCount64;
                            long upBps = 0;
                            long downBps = 0;

                            if (_hasBaseline && upTotal >= _prevUp && downTotal >= _prevDown)
                            {
                                double elapsedSec = (nowTick - _prevSampleTick) / 1000.0;
                                if (elapsedSec >= 0.05)
                                {
                                    upBps = (long)Math.Max(0, Math.Round((upTotal - _prevUp) / elapsedSec));
                                    downBps = (long)Math.Max(0, Math.Round((downTotal - _prevDown) / elapsedSec));
                                }
                            }

                            _prevUp = upTotal;
                            _prevDown = downTotal;
                            _prevSampleTick = nowTick;
                            _hasBaseline = true;
                            _lastGoodTick = nowTick;

                            string mode = isTunActive() ? "TUN" : (isManualPaused() ? "IDLE" : "XRAY");
                            PublishSnapshot(upBps, downBps, mode, stale: false, connected: true, metricsUrl, matchedTag, note: "ok");
                        }
                        else
                        {
                            _hasBaseline = false;
                            PublishSnapshot(0, 0, "STALE", stale: true, connected: true, metricsUrl, matchedTag: "none", note: "no_stats_field");
                        }
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        break;
                    }
                    catch
                    {
                        _hasBaseline = false;
                        long nowTick = Environment.TickCount64;
                        if (_lastGoodTick == 0 || (nowTick - _lastGoodTick) >= StaleAfterFailMs)
                        {
                            PublishSnapshot(0, 0, "STALE", stale: true, connected: false, metricsUrl, matchedTag: "", note: "disconnected");
                        }
                    }
                }

                await Task.Delay(PollIntervalMs, ct);
            }
        }
        catch (OperationCanceledException) { }
    }

    public void MarkStaleAndFlush()
    {
        PublishSnapshot(0, 0, "STALE", stale: true, connected: false, _metricsUrl, matchedTag: "", note: "stopped");
    }

    public object ToDto()
    {
        lock (_lock)
        {
            return new
            {
                proxy_up_bps = _proxyUpBps,
                proxy_down_bps = _proxyDownBps,
                mode = _mode,
                timestamp_ms = _timestampMs,
                stale = _stale,
                connected = _connected,
                metrics_url = _metricsUrl,
                matched_tag = _matchedTag,
                note = _note,
                shm_name = SharedMemoryName,
                json_path = SnapshotJsonPath
            };
        }
    }

    private string ResolveMetricsUrl(string v2raynDir, string overrideUrl)
    {
        if (!string.IsNullOrWhiteSpace(overrideUrl))
        {
            string u = overrideUrl.Trim();
            if (!u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                u = "http://" + u;
            }
            if (!u.Contains("/debug/vars", StringComparison.OrdinalIgnoreCase) &&
                Uri.TryCreate(u, UriKind.Absolute, out var uri) &&
                (string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/"))
            {
                u = u.TrimEnd('/') + "/debug/vars";
            }
            return u;
        }

        if (string.IsNullOrWhiteSpace(v2raynDir)) return "";
        string cfgPath = Path.Combine(v2raynDir, "binConfigs", "config.json");
        if (!File.Exists(cfgPath)) return "";

        try
        {
            var fi = new FileInfo(cfgPath);
            if (!string.IsNullOrEmpty(_cachedMetricsUrl) &&
                cfgPath.Equals(_cachedConfigPath, StringComparison.OrdinalIgnoreCase) &&
                fi.LastWriteTimeUtc == _cachedConfigMtime &&
                fi.Length == _cachedConfigLen)
            {
                return _cachedMetricsUrl;
            }

            string text = File.ReadAllText(cfgPath, Encoding.UTF8);
            var root = JsonNode.Parse(text) as JsonObject;
            string? listen = (root?["metrics"] as JsonObject)?["listen"]?.GetValue<string>()?.Trim();
            string url = !string.IsNullOrWhiteSpace(listen) ? $"http://{listen}/debug/vars" : "";

            _cachedConfigPath = cfgPath;
            _cachedConfigMtime = fi.LastWriteTimeUtc;
            _cachedConfigLen = fi.Length;
            _cachedMetricsUrl = url;
            return url;
        }
        catch
        {
            return _cachedMetricsUrl;
        }
    }

    private static bool TryExtractProxyBytes(string json, out long uplink, out long downlink, out string matchedTag)
    {
        uplink = 0;
        downlink = 0;
        matchedTag = "none";
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("stats", out var statsEl) || statsEl.ValueKind != JsonValueKind.Object)
            return false;
        if (!statsEl.TryGetProperty("outbound", out var outEl) || outEl.ValueKind != JsonValueKind.Object)
            return false;

        if (outEl.TryGetProperty("proxy", out var proxyEl) && proxyEl.ValueKind == JsonValueKind.Object)
        {
            uplink = ReadInt64(proxyEl, "uplink");
            downlink = ReadInt64(proxyEl, "downlink");
            matchedTag = "outbound:proxy";
            return true;
        }

        var matched = new List<string>();
        foreach (var prop in outEl.EnumerateObject())
        {
            string tag = prop.Name;
            if (tag.Equals("direct", StringComparison.OrdinalIgnoreCase) ||
                tag.Equals("block", StringComparison.OrdinalIgnoreCase) ||
                tag.Equals("api", StringComparison.OrdinalIgnoreCase) ||
                tag.Equals("dns-out", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (prop.Value.ValueKind == JsonValueKind.Object)
            {
                uplink += ReadInt64(prop.Value, "uplink");
                downlink += ReadInt64(prop.Value, "downlink");
                matched.Add(tag);
            }
        }
        matchedTag = matched.Count > 0 ? $"outbound:sum({string.Join(",", matched)})" : "none";
        return matched.Count > 0;
    }

    private static long ReadInt64(JsonElement obj, string propName)
    {
        if (!obj.TryGetProperty(propName, out var el)) return 0;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out long v)) return v;
        return 0;
    }

    private void PublishSnapshot(long upBps, long downBps, string mode, bool stale, bool connected, string metricsUrl, string matchedTag, string note)
    {
        long tsMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_lock)
        {
            _proxyUpBps = upBps;
            _proxyDownBps = downBps;
            _mode = mode;
            _timestampMs = tsMs;
            _stale = stale;
            _connected = connected;
            _metricsUrl = metricsUrl;
            _matchedTag = matchedTag;
            _note = note;
        }

        string payload = JsonSerializer.Serialize(new
        {
            proxy_up_bps = upBps,
            proxy_down_bps = downBps,
            mode,
            timestamp_ms = tsMs,
            stale
        });
        byte[] utf8 = Encoding.UTF8.GetBytes(payload);

        WriteSharedMemory(utf8);
        WriteAtomicJsonFile(utf8);
    }

    private void WriteSharedMemory(byte[] utf8)
    {
        if (_shmView == IntPtr.Zero || utf8.Length > MaxJsonBytes) return;
        lock (_shmLock)
        {
            if (_shmView == IntPtr.Zero) return;
            try
            {
                uint seqStart = _shmSeq + 1; // odd = writing
                if ((seqStart & 1u) == 0u) seqStart++;
                uint seqEnd = seqStart + 1; // even = stable

                Marshal.WriteInt32(_shmView, 0, unchecked((int)ShmMagic));
                Marshal.WriteInt32(_shmView, 4, unchecked((int)ShmVersion));
                Marshal.WriteInt32(_shmView, 8, unchecked((int)seqStart));
                Thread.MemoryBarrier();

                Marshal.WriteInt32(_shmView, 12, utf8.Length);
                Marshal.Copy(utf8, 0, IntPtr.Add(_shmView, ShmHeaderSize), utf8.Length);
                Marshal.WriteByte(_shmView, ShmHeaderSize + utf8.Length, 0);
                Thread.MemoryBarrier();

                Marshal.WriteInt32(_shmView, 8, unchecked((int)seqEnd));
                _shmSeq = seqEnd;
            }
            catch { }
        }
    }

    private void WriteAtomicJsonFile(byte[] utf8)
    {
        try
        {
            string? dir = Path.GetDirectoryName(SnapshotJsonPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            string tmp = SnapshotJsonPath + ".tmp";
            File.WriteAllBytes(tmp, utf8);
            File.Move(tmp, SnapshotJsonPath, overwrite: true);
        }
        catch { }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        MarkStaleAndFlush();
        lock (_shmLock)
        {
            if (_shmView != IntPtr.Zero)
            {
                UnmapViewOfFile(_shmView);
                _shmView = IntPtr.Zero;
            }
            if (_shmHandle != IntPtr.Zero)
            {
                CloseHandle(_shmHandle);
                _shmHandle = IntPtr.Zero;
            }
        }
        _http.Dispose();
    }
}
