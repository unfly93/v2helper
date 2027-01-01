using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;

namespace V2Helper;

public record NodeLatencyEntry(
    [property: JsonPropertyName("index_id")] string IndexId,
    [property: JsonPropertyName("latency_ms")] int? LatencyMs,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("updated_at_ms")] long UpdatedAtMs,
    [property: JsonPropertyName("source")] string Source = "probe");

internal sealed record FullNodeProfile(
    string IndexId,
    int ConfigType,
    string Address,
    int Port,
    string Id,
    int AlterId,
    string Security,
    string Network,
    string Remarks,
    string HeaderType,
    string RequestHost,
    string Path,
    string StreamSecurity,
    string AllowInsecure,
    string Flow,
    string Sni,
    string Alpn,
    string Fingerprint,
    string PublicKey,
    string ShortId,
    string SpiderX,
    string Password,
    string Username,
    string Extra,
    string Finalmask,
    string ProtoExtra,
    string TransportExtra);

public sealed class LatencyProbeService
{
    public const long StaleThresholdMs = 180_000;
    private const long AutoRefreshAgeMs = 120_000;
    private const int PerNodeTimeoutMs = 4500;
    private const int MaxConcurrency = 6;
    private const string DefaultPingUrl = "http://www.gstatic.com/generate_204";

    private readonly ConcurrentDictionary<string, NodeLatencyEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private int _probing;
    private int _doneCount;
    private int _totalCount;
    private volatile string _lastProbeError = "";

    public bool IsProbing => Volatile.Read(ref _probing) == 1;
    public (int Done, int Total) Progress => (Volatile.Read(ref _doneCount), Volatile.Read(ref _totalCount));
    public string LastProbeError => _lastProbeError;
    public event Action? LatencyUpdated;

    public NodeLatencyEntry? GetEntry(string indexId)
    {
        if (string.IsNullOrWhiteSpace(indexId)) return null;
        return _cache.TryGetValue(indexId, out var entry) ? entry : null;
    }

    public void SeedFromV2RayNDelays(IEnumerable<V2NodeInfo> nodes)
    {
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (var node in nodes)
        {
            if (string.IsNullOrWhiteSpace(node.IndexId) || node.DbDelayMs is not > 0)
                continue;

            int delayMs = node.DbDelayMs.Value;
            _cache.AddOrUpdate(
                node.IndexId,
                _ => new NodeLatencyEntry(node.IndexId, delayMs, "ok", nowMs, "v2rayn"),
                (_, existing) =>
                {
                    if (string.Equals(existing.Source, "probe", StringComparison.OrdinalIgnoreCase))
                        return existing;
                    if (existing.LatencyMs == delayMs &&
                        string.Equals(existing.Status, "ok", StringComparison.OrdinalIgnoreCase))
                        return existing;
                    return new NodeLatencyEntry(node.IndexId, delayMs, "ok", nowMs, "v2rayn");
                });
        }
    }

    public string FormatTraySuffix(string indexId)
    {
        var entry = GetEntry(indexId);
        if (entry == null) return "";

        bool isHistory = string.Equals(entry.Source, "v2rayn", StringComparison.OrdinalIgnoreCase);
        if (isHistory && string.Equals(entry.Status, "ok", StringComparison.OrdinalIgnoreCase) && entry.LatencyMs.HasValue)
            return $" [{entry.LatencyMs.Value}ms]";

        bool stale = (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - entry.UpdatedAtMs) >= StaleThresholdMs;
        if (string.Equals(entry.Status, "ok", StringComparison.OrdinalIgnoreCase) && entry.LatencyMs.HasValue)
        {
            return stale
                ? $" [{entry.LatencyMs.Value}ms·{L10n.T("旧", "stale")}]"
                : $" [{entry.LatencyMs.Value}ms]";
        }

        if (string.Equals(entry.Status, "timeout", StringComparison.OrdinalIgnoreCase))
        {
            return stale
                ? $" [{L10n.T("超时·旧", "Timeout·stale")}]"
                : $" [{L10n.T("超时", "Timeout")}]";
        }

        if (string.Equals(entry.Status, "error", StringComparison.OrdinalIgnoreCase))
        {
            return stale
                ? $" [{L10n.T("失败·旧", "Err·stale")}]"
                : $" [{L10n.T("失败", "Err")}]";
        }

        return "";
    }

    public bool NeedsBackgroundRefresh(IEnumerable<string> nodeIds)
    {
        if (IsProbing) return false;
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        bool hasAny = false;
        foreach (var id in nodeIds)
        {
            if (string.IsNullOrWhiteSpace(id)) continue;
            hasAny = true;
            if (!_cache.TryGetValue(id, out var entry)) return true;
            if ((nowMs - entry.UpdatedAtMs) >= AutoRefreshAgeMs) return true;
        }
        return !hasAny ? false : _cache.IsEmpty;
    }

    public async Task ProbeAllAsync(
        string v2raynDir,
        string proxyHost,
        int proxyPort,
        bool force,
        CancellationToken ct)
    {
        if (Interlocked.CompareExchange(ref _probing, 1, 0) != 0)
            return;

        string tmpCfgPath = "";
        Process? tempXray = null;

        try
        {
            if (string.IsNullOrWhiteSpace(v2raynDir) || !Directory.Exists(v2raynDir))
                return;

            string pingUrl = DefaultPingUrl;
            var (currentId, profiles) = LoadProfiles(v2raynDir);
            if (profiles.Count == 0)
                return;

            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var targets = profiles
                .Where(p => force || !_cache.TryGetValue(p.IndexId, out var e) || (nowMs - e.UpdatedAtMs) >= AutoRefreshAgeMs)
                .ToList();

            if (targets.Count == 0)
                return;

            Volatile.Write(ref _doneCount, 0);
            Volatile.Write(ref _totalCount, targets.Count);
            LatencyUpdated?.Invoke();

            var activeNode = targets.FirstOrDefault(p =>
                !string.IsNullOrEmpty(currentId) &&
                p.IndexId.Equals(currentId, StringComparison.OrdinalIgnoreCase));

            using var gate = new SemaphoreSlim(MaxConcurrency, MaxConcurrency);
            var tasks = new List<Task>();
            string xrayExe = Path.Combine(v2raynDir, "bin", "xray", "xray.exe");
            bool hasXray = File.Exists(xrayExe);

            if (hasXray)
            {
                var mappings = new List<(FullNodeProfile Profile, int Port, JsonObject Outbound)>();
                var listeners = new List<TcpListener>();
                try
                {
                    foreach (var profile in targets)
                    {
                        var outbound = BuildXrayOutbound(profile);
                        if (outbound == null)
                        {
                            if (activeNode != null && profile.IndexId.Equals(activeNode.IndexId, StringComparison.OrdinalIgnoreCase))
                            {
                                tasks.Add(RunSingleProbeAsync(profile.IndexId, proxyHost, proxyPort, pingUrl, gate, ct));
                            }
                            else
                            {
                                string reason = $"unsupported node configType={profile.ConfigType} ({profile.Remarks})";
                                if (string.IsNullOrEmpty(_lastProbeError))
                                    _lastProbeError = reason;
                                Trace.WriteLine($"[LatencyProbe] {reason}");
                                RecordResult(profile.IndexId, null, "error");
                            }
                            continue;
                        }

                        var listener = new TcpListener(IPAddress.Loopback, 0);
                        listener.Start();
                        int localPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                        listeners.Add(listener);
                        mappings.Add((profile, localPort, outbound));
                    }
                }
                finally
                {
                    foreach (var l in listeners)
                    {
                        try { l.Stop(); } catch { }
                    }
                }

                if (mappings.Count > 0)
                {
                    tmpCfgPath = Path.Combine(Path.GetTempPath(), $"v2helper_ping_{Environment.ProcessId}_{Guid.NewGuid():N}.json");
                    string cfgJson = BuildTempXrayConfigJson(mappings);
                    await File.WriteAllTextAsync(tmpCfgPath, cfgJson, new UTF8Encoding(false), ct);

                    var psi = new ProcessStartInfo(xrayExe)
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        WorkingDirectory = Path.GetDirectoryName(xrayExe) ?? v2raynDir
                    };
                    psi.ArgumentList.Add("run");
                    psi.ArgumentList.Add("-c");
                    psi.ArgumentList.Add(tmpCfgPath);

                    tempXray = Process.Start(psi);
                    if (tempXray != null)
                    {
                        var stderrLines = new List<string>();
                        var errLock = new object();
                        void CaptureLine(string? data)
                        {
                            if (string.IsNullOrWhiteSpace(data)) return;
                            lock (errLock)
                            {
                                if (stderrLines.Count < 20) stderrLines.Add(data.Trim());
                            }
                        }
                        tempXray.OutputDataReceived += (_, e) => CaptureLine(e.Data);
                        tempXray.ErrorDataReceived += (_, e) => CaptureLine(e.Data);
                        tempXray.BeginOutputReadLine();
                        tempXray.BeginErrorReadLine();

                        bool readyFirst = await WaitPortReadyAsync(mappings[0].Port, tempXray, 2500, ct);
                        bool readyLast = readyFirst && (mappings.Count == 1 || await WaitPortReadyAsync(mappings[^1].Port, tempXray, 2500, ct));
                        if (readyFirst && readyLast)
                        {
                            _lastProbeError = "";
                            foreach (var m in mappings)
                            {
                                tasks.Add(RunSingleProbeAsync(m.Profile.IndexId, "127.0.0.1", m.Port, pingUrl, gate, ct));
                            }
                        }
                        else
                        {
                            string detail;
                            lock (errLock) detail = string.Join(" | ", stderrLines);
                            _lastProbeError = string.IsNullOrEmpty(detail)
                                ? $"temp xray ports not ready (first={mappings[0].Port}, last={mappings[^1].Port}, exited={tempXray.HasExited})"
                                : detail;
                            Trace.WriteLine($"[LatencyProbe] {_lastProbeError}");
                            foreach (var m in mappings)
                            {
                                RecordResult(m.Profile.IndexId, null, "error");
                            }
                        }
                    }
                    else
                    {
                        _lastProbeError = "failed to start temporary xray.exe process";
                        Trace.WriteLine($"[LatencyProbe] {_lastProbeError}");
                        foreach (var m in mappings)
                        {
                            RecordResult(m.Profile.IndexId, null, "error");
                        }
                    }
                }
            }
            else if (activeNode != null)
            {
                _lastProbeError = $"xray.exe not found: {xrayExe}";
                Trace.WriteLine($"[LatencyProbe] {_lastProbeError}");
                tasks.Add(RunSingleProbeAsync(activeNode.IndexId, proxyHost, proxyPort, pingUrl, gate, ct));
                foreach (var p in targets)
                {
                    if (!p.IndexId.Equals(activeNode.IndexId, StringComparison.OrdinalIgnoreCase))
                        RecordResult(p.IndexId, null, "error");
                }
            }
            else
            {
                _lastProbeError = $"xray.exe not found: {xrayExe}";
                Trace.WriteLine($"[LatencyProbe] {_lastProbeError}");
                foreach (var p in targets)
                    RecordResult(p.IndexId, null, "error");
            }

            if (tasks.Count > 0)
                await Task.WhenAll(tasks);
        }
        catch (OperationCanceledException) { }
        catch { }
        finally
        {
            if (tempXray != null)
            {
                try
                {
                    if (!tempXray.HasExited)
                    {
                        tempXray.Kill(entireProcessTree: true);
                        tempXray.WaitForExit(1500);
                    }
                }
                catch { }
                finally { tempXray.Dispose(); }
            }

            if (!string.IsNullOrEmpty(tmpCfgPath))
            {
                try { if (File.Exists(tmpCfgPath)) File.Delete(tmpCfgPath); } catch { }
            }

            Volatile.Write(ref _probing, 0);
            LatencyUpdated?.Invoke();
        }
    }

    public object ToDto()
    {
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var items = _cache.Values
            .OrderBy(x => x.IndexId, StringComparer.OrdinalIgnoreCase)
            .Select(x => new
            {
                index_id = x.IndexId,
                latency_ms = x.LatencyMs,
                status = x.Status,
                updated_at_ms = x.UpdatedAtMs,
                source = x.Source,
                stale = (nowMs - x.UpdatedAtMs) >= StaleThresholdMs
            })
            .ToList();

        return new
        {
            probing = IsProbing,
            done = Volatile.Read(ref _doneCount),
            total = Volatile.Read(ref _totalCount),
            stale_threshold_ms = StaleThresholdMs,
            last_error = _lastProbeError,
            items
        };
    }

    private void RecordResult(string indexId, int? latencyMs, string status, string source = "probe")
    {
        _cache[indexId] = new NodeLatencyEntry(
            indexId,
            latencyMs,
            status,
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            source);
        Interlocked.Increment(ref _doneCount);
        LatencyUpdated?.Invoke();
    }

    private async Task RunSingleProbeAsync(
        string indexId,
        string proxyHost,
        int proxyPort,
        string pingUrl,
        SemaphoreSlim gate,
        CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            using var handler = new SocketsHttpHandler
            {
                Proxy = new WebProxy($"http://{proxyHost}:{proxyPort}"),
                UseProxy = true,
                AllowAutoRedirect = false,
                UseCookies = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(1),
                ConnectTimeout = TimeSpan.FromMilliseconds(PerNodeTimeoutMs)
            };
            using var http = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromMilliseconds(PerNodeTimeoutMs)
            };

            // 第 1 次请求仅用于预热（建立代理通道与远端 TLS 握手），不计入最终延迟；
            // 失败或超时直接判定超时，不再发第 2 次。
            {
                using var req1 = new HttpRequestMessage(HttpMethod.Get, pingUrl);
                req1.Headers.TryAddWithoutValidation("User-Agent", "v2helper/1.0");
                using var resp1 = await http.SendAsync(req1, HttpCompletionOption.ResponseHeadersRead, ct);

                int code1 = (int)resp1.StatusCode;
                try { await resp1.Content.ReadAsByteArrayAsync(ct); } catch { }
                if (code1 < 200 || code1 >= 400)
                {
                    RecordResult(indexId, null, "timeout");
                    return;
                }
            }

            // 第 2 次请求正式计时：复用 keep-alive 连接，显式携带 Connection: close，
            // 并正常排空响应体走四次挥手关闭，避免触发 RST / wsarecv 日志刷屏。
            using var req2 = new HttpRequestMessage(HttpMethod.Get, pingUrl);
            req2.Headers.TryAddWithoutValidation("User-Agent", "v2helper/1.0");
            req2.Headers.ConnectionClose = true;
            var sw = Stopwatch.StartNew();
            using var resp2 = await http.SendAsync(req2, HttpCompletionOption.ResponseHeadersRead, ct);
            sw.Stop();

            int code2 = (int)resp2.StatusCode;
            try { await resp2.Content.ReadAsByteArrayAsync(ct); } catch { }
            if (code2 >= 200 && code2 < 400)
                RecordResult(indexId, Math.Max(1, (int)sw.ElapsedMilliseconds), "ok");
            else
                RecordResult(indexId, null, "timeout");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            RecordResult(indexId, null, "timeout");
        }
        catch (TimeoutException)
        {
            RecordResult(indexId, null, "timeout");
        }
        catch (HttpRequestException)
        {
            RecordResult(indexId, null, "timeout");
        }
        catch (IOException)
        {
            RecordResult(indexId, null, "timeout");
        }
        catch (SocketException)
        {
            RecordResult(indexId, null, "timeout");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            RecordResult(indexId, null, "error");
        }
        finally
        {
            gate.Release();
        }
    }

    private static async Task<bool> WaitPortReadyAsync(int port, Process proc, int maxWaitMs, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < maxWaitMs && !ct.IsCancellationRequested)
        {
            if (proc.HasExited) return false;
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, port, ct);
                return true;
            }
            catch
            {
                await Task.Delay(60, ct);
            }
        }
        return false;
    }

    private static (string CurrentId, List<FullNodeProfile> Profiles) LoadProfiles(string v2raynDir)
    {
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

        string tmpDb = Path.Combine(Path.GetTempPath(), $"v2helper_pingdb_{Environment.ProcessId}_{Guid.NewGuid():N}.db");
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

            var profiles = new List<FullNodeProfile>();
            using var con = new SqliteConnection($"Data Source={tmpDb};Mode=ReadOnly;Pooling=False");
            con.Open();

            var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var colCmd = con.CreateCommand())
            {
                colCmd.CommandText = "PRAGMA table_info(ProfileItem)";
                using var cr = colCmd.ExecuteReader();
                while (cr.Read())
                {
                    if (!cr.IsDBNull(1))
                        cols.Add(cr.GetString(1));
                }
            }

            if (cols.Count == 0 || !cols.Contains("indexId"))
                return (currentId, []);

            string Sel(string name, string fallback = "''") =>
                cols.Contains(name) ? name : $"{fallback} AS {name}";

            using var cmd = con.CreateCommand();
            cmd.CommandText =
                $"SELECT {Sel("indexId")}, {Sel("configType", "0")}, {Sel("address")}, {Sel("port", "0")}, " +
                $"{Sel("id")}, {Sel("alterId", "0")}, {Sel("security")}, {Sel("network")}, {Sel("remarks")}, " +
                $"{Sel("headerType")}, {Sel("requestHost")}, {Sel("path")}, {Sel("streamSecurity")}, " +
                $"{Sel("allowInsecure")}, {Sel("flow")}, {Sel("sni")}, {Sel("alpn")}, {Sel("fingerprint")}, " +
                $"{Sel("publicKey")}, {Sel("shortId")}, {Sel("spiderX")}, {Sel("Password")}, {Sel("Username")}, " +
                $"{Sel("Extra")}, {Sel("Finalmask")}, {Sel("ProtoExtra")}, {Sel("TransportExtra")} FROM ProfileItem";

            static string Str(SqliteDataReader r, int i) =>
                r.IsDBNull(i) ? "" : (r.GetValue(i)?.ToString()?.Trim() ?? "");

            static int Int(SqliteDataReader r, int i) =>
                !r.IsDBNull(i) && int.TryParse(r.GetValue(i)?.ToString(), out var v) ? v : 0;

            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                string idx = Str(r, 0);
                string addr = Str(r, 2);
                int port = Int(r, 3);
                if (string.IsNullOrEmpty(idx) || string.IsNullOrEmpty(addr) || port <= 0)
                    continue;

                profiles.Add(new FullNodeProfile(
                    IndexId: idx,
                    ConfigType: Int(r, 1),
                    Address: addr,
                    Port: port,
                    Id: Str(r, 4),
                    AlterId: Int(r, 5),
                    Security: Str(r, 6),
                    Network: Str(r, 7),
                    Remarks: Str(r, 8),
                    HeaderType: Str(r, 9),
                    RequestHost: Str(r, 10),
                    Path: Str(r, 11),
                    StreamSecurity: Str(r, 12),
                    AllowInsecure: Str(r, 13),
                    Flow: Str(r, 14),
                    Sni: Str(r, 15),
                    Alpn: Str(r, 16),
                    Fingerprint: Str(r, 17),
                    PublicKey: Str(r, 18),
                    ShortId: Str(r, 19),
                    SpiderX: Str(r, 20),
                    Password: Str(r, 21),
                    Username: Str(r, 22),
                    Extra: Str(r, 23),
                    Finalmask: Str(r, 24),
                    ProtoExtra: Str(r, 25),
                    TransportExtra: Str(r, 26)));
            }

            return (currentId, profiles);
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

    private static string BuildTempXrayConfigJson(List<(FullNodeProfile Profile, int Port, JsonObject Outbound)> mappings)
    {
        var inbounds = new JsonArray();
        var outbounds = new JsonArray();
        var rules = new JsonArray();

        for (int i = 0; i < mappings.Count; i++)
        {
            var (_, port, outbound) = mappings[i];
            string inTag = $"probe-in-{i}";
            string outTag = $"probe-out-{i}";
            outbound["tag"] = outTag;

            inbounds.Add(new JsonObject
            {
                ["tag"] = inTag,
                ["port"] = port,
                ["listen"] = "127.0.0.1",
                ["protocol"] = "http",
                ["settings"] = new JsonObject()
            });

            outbounds.Add(outbound);

            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray(inTag),
                ["outboundTag"] = outTag
            });
        }

        outbounds.Add(new JsonObject
        {
            ["tag"] = "direct",
            ["protocol"] = "freedom"
        });

        var root = new JsonObject
        {
            ["log"] = new JsonObject
            {
                ["loglevel"] = "error"
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["routing"] = new JsonObject
            {
                ["rules"] = rules
            }
        };

        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = false });
    }

    private static JsonObject? BuildXrayOutbound(FullNodeProfile p)
    {
        string secret = !string.IsNullOrEmpty(p.Id) ? p.Id : p.Password;
        bool allowInsecure = string.Equals(p.AllowInsecure, "true", StringComparison.OrdinalIgnoreCase) ||
                             p.AllowInsecure == "1";

        return p.ConfigType switch
        {
            5 => BuildVlessOutbound(p, secret, allowInsecure),
            7 => BuildHysteria2Outbound(p, secret, allowInsecure),
            1 => BuildVmessOutbound(p, secret, allowInsecure),
            3 => BuildShadowsocksOutbound(p, secret, allowInsecure),
            6 => BuildTrojanOutbound(p, secret, allowInsecure),
            4 => BuildSocksOutbound(p),
            10 => BuildHttpOutbound(p),
            _ => null
        };
    }

    private static JsonObject? ParseJsonObjectSafe(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        try { return JsonNode.Parse(raw) as JsonObject; }
        catch { return null; }
    }

    private static string GetJsonStr(JsonObject? obj, string key)
    {
        if (obj == null || !obj.TryGetPropertyValue(key, out var node) || node == null) return "";
        try { return node.GetValue<string>()?.Trim() ?? ""; }
        catch { return node.ToString().Trim(); }
    }

    private static int GetJsonInt(JsonObject? obj, string key)
    {
        if (obj == null || !obj.TryGetPropertyValue(key, out var node) || node == null) return 0;
        try { return node.GetValue<int>(); }
        catch { return int.TryParse(node.ToString(), out var v) ? v : 0; }
    }

    private static JsonObject BuildVlessOutbound(FullNodeProfile p, string id, bool allowInsecure)
    {
        var proto = ParseJsonObjectSafe(p.ProtoExtra);
        string encryption = !string.IsNullOrWhiteSpace(p.Security) ? p.Security : GetJsonStr(proto, "VlessEncryption");
        string flow = !string.IsNullOrWhiteSpace(p.Flow) ? p.Flow : GetJsonStr(proto, "Flow");

        // Xray 26+ 移除了 VLESS settings.vnext，要求使用扁平化的 settings（address/port/id/encryption/flow）
        var settings = new JsonObject
        {
            ["address"] = p.Address,
            ["port"] = p.Port,
            ["id"] = id,
            ["encryption"] = string.IsNullOrWhiteSpace(encryption) ? "none" : encryption
        };
        if (!string.IsNullOrWhiteSpace(flow))
            settings["flow"] = flow;

        return new JsonObject
        {
            ["protocol"] = "vless",
            ["settings"] = settings,
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure)
        };
    }

    private static JsonObject BuildHysteria2Outbound(FullNodeProfile p, string auth, bool allowInsecure)
    {
        var proto = ParseJsonObjectSafe(p.ProtoExtra);
        int upMbps = GetJsonInt(proto, "UpMbps");
        int downMbps = GetJsonInt(proto, "DownMbps");

        var tls = new JsonObject
        {
            ["serverName"] = string.IsNullOrWhiteSpace(p.Sni) ? p.Address : p.Sni
        };
        if (!string.IsNullOrWhiteSpace(p.Fingerprint))
            tls["fingerprint"] = p.Fingerprint;
        if (allowInsecure)
            tls["allowInsecure"] = true;
        if (!string.IsNullOrWhiteSpace(p.Alpn))
        {
            var alpns = new JsonArray();
            foreach (var a in p.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                alpns.Add(a);
            if (alpns.Count > 0) tls["alpn"] = alpns;
        }

        var hy = new JsonObject
        {
            ["version"] = 2,
            ["auth"] = auth
        };

        var stream = new JsonObject
        {
            ["network"] = "hysteria",
            ["security"] = "tls",
            ["tlsSettings"] = tls,
            ["hysteriaSettings"] = hy
        };

        if (!string.IsNullOrWhiteSpace(p.Finalmask))
        {
            try
            {
                var fm = JsonNode.Parse(p.Finalmask);
                if (fm != null) stream["finalmask"] = fm;
            }
            catch { }
        }
        else if (upMbps > 0 || downMbps > 0)
        {
            var quicParams = new JsonObject { ["congestion"] = "brutal" };
            if (upMbps > 0) quicParams["brutalUp"] = $"{upMbps}mbps";
            if (downMbps > 0) quicParams["brutalDown"] = $"{downMbps}mbps";
            stream["finalmask"] = new JsonObject
            {
                ["udp"] = new JsonArray(),
                ["quicParams"] = quicParams
            };
        }

        return new JsonObject
        {
            ["protocol"] = "hysteria",
            ["settings"] = new JsonObject
            {
                ["address"] = p.Address,
                ["port"] = p.Port,
                ["version"] = 2
            },
            ["streamSettings"] = stream
        };
    }

    private static JsonObject BuildVmessOutbound(FullNodeProfile p, string id, bool allowInsecure)
    {
        return new JsonObject
        {
            ["protocol"] = "vmess",
            ["settings"] = new JsonObject
            {
                ["vnext"] = new JsonArray(new JsonObject
                {
                    ["address"] = p.Address,
                    ["port"] = p.Port,
                    ["users"] = new JsonArray(new JsonObject
                    {
                        ["id"] = id,
                        ["alterId"] = p.AlterId,
                        ["security"] = string.IsNullOrWhiteSpace(p.Security) ? "auto" : p.Security
                    })
                })
            },
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure)
        };
    }

    private static JsonObject BuildShadowsocksOutbound(FullNodeProfile p, string password, bool allowInsecure)
    {
        return new JsonObject
        {
            ["protocol"] = "shadowsocks",
            ["settings"] = new JsonObject
            {
                ["servers"] = new JsonArray(new JsonObject
                {
                    ["address"] = p.Address,
                    ["port"] = p.Port,
                    ["method"] = string.IsNullOrWhiteSpace(p.Security) ? "aes-256-gcm" : p.Security,
                    ["password"] = password
                })
            },
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure)
        };
    }

    private static JsonObject BuildTrojanOutbound(FullNodeProfile p, string password, bool allowInsecure)
    {
        return new JsonObject
        {
            ["protocol"] = "trojan",
            ["settings"] = new JsonObject
            {
                ["servers"] = new JsonArray(new JsonObject
                {
                    ["address"] = p.Address,
                    ["port"] = p.Port,
                    ["password"] = password
                })
            },
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure)
        };
    }

    private static JsonObject BuildSocksOutbound(FullNodeProfile p)
    {
        var server = new JsonObject
        {
            ["address"] = p.Address,
            ["port"] = p.Port
        };
        if (!string.IsNullOrWhiteSpace(p.Username) || !string.IsNullOrWhiteSpace(p.Password) || !string.IsNullOrWhiteSpace(p.Id))
        {
            server["users"] = new JsonArray(new JsonObject
            {
                ["user"] = p.Username,
                ["pass"] = !string.IsNullOrWhiteSpace(p.Password) ? p.Password : p.Id
            });
        }
        return new JsonObject
        {
            ["protocol"] = "socks",
            ["settings"] = new JsonObject { ["servers"] = new JsonArray(server) }
        };
    }

    private static JsonObject BuildHttpOutbound(FullNodeProfile p)
    {
        var server = new JsonObject
        {
            ["address"] = p.Address,
            ["port"] = p.Port
        };
        if (!string.IsNullOrWhiteSpace(p.Username) || !string.IsNullOrWhiteSpace(p.Password) || !string.IsNullOrWhiteSpace(p.Id))
        {
            server["users"] = new JsonArray(new JsonObject
            {
                ["user"] = p.Username,
                ["pass"] = !string.IsNullOrWhiteSpace(p.Password) ? p.Password : p.Id
            });
        }
        return new JsonObject
        {
            ["protocol"] = "http",
            ["settings"] = new JsonObject { ["servers"] = new JsonArray(server) }
        };
    }

    private static JsonObject BuildStreamSettings(FullNodeProfile p, bool allowInsecure)
    {
        var tr = ParseJsonObjectSafe(p.TransportExtra);
        string reqHost = !string.IsNullOrWhiteSpace(p.RequestHost) ? p.RequestHost : GetJsonStr(tr, "Host");
        string path = !string.IsNullOrWhiteSpace(p.Path) ? p.Path : GetJsonStr(tr, "Path");
        string xhttpMode = !string.IsNullOrWhiteSpace(p.HeaderType) ? p.HeaderType : GetJsonStr(tr, "XhttpMode");
        string grpcSvc = !string.IsNullOrWhiteSpace(p.Path) ? p.Path : GetJsonStr(tr, "GrpcServiceName");
        string grpcMode = !string.IsNullOrWhiteSpace(p.HeaderType) ? p.HeaderType : GetJsonStr(tr, "GrpcMode");

        string net = string.IsNullOrWhiteSpace(p.Network) ? "raw" : p.Network.ToLowerInvariant();
        if (net == "tcp") net = "raw";
        if (net == "splithttp") net = "xhttp";

        var stream = new JsonObject { ["network"] = net };

        string sec = p.StreamSecurity.ToLowerInvariant();
        if (sec == "tls")
        {
            stream["security"] = "tls";
            var tls = new JsonObject();
            string sni = !string.IsNullOrWhiteSpace(p.Sni) ? p.Sni : (!string.IsNullOrWhiteSpace(reqHost) ? reqHost : p.Address);
            if (!string.IsNullOrWhiteSpace(sni)) tls["serverName"] = sni;
            if (!string.IsNullOrWhiteSpace(p.Fingerprint)) tls["fingerprint"] = p.Fingerprint;
            if (allowInsecure) tls["allowInsecure"] = true;
            if (!string.IsNullOrWhiteSpace(p.Alpn))
            {
                var alpns = new JsonArray();
                foreach (var a in p.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    alpns.Add(a);
                if (alpns.Count > 0) tls["alpn"] = alpns;
            }
            stream["tlsSettings"] = tls;
        }
        else if (sec == "reality")
        {
            stream["security"] = "reality";
            var reality = new JsonObject
            {
                ["serverName"] = !string.IsNullOrWhiteSpace(p.Sni) ? p.Sni : p.Address,
                ["fingerprint"] = string.IsNullOrWhiteSpace(p.Fingerprint) ? "chrome" : p.Fingerprint,
                ["publicKey"] = p.PublicKey,
                ["shortId"] = p.ShortId
            };
            if (!string.IsNullOrWhiteSpace(p.SpiderX)) reality["spiderX"] = p.SpiderX;
            stream["realitySettings"] = reality;
        }
        else
        {
            stream["security"] = "none";
        }

        if (net == "ws")
        {
            var ws = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(path) ? "/" : path };
            if (!string.IsNullOrWhiteSpace(reqHost))
                ws["headers"] = new JsonObject { ["Host"] = reqHost };
            stream["wsSettings"] = ws;
        }
        else if (net == "grpc")
        {
            stream["grpcSettings"] = new JsonObject
            {
                ["serviceName"] = grpcSvc,
                ["multiMode"] = string.Equals(grpcMode, "multi", StringComparison.OrdinalIgnoreCase)
            };
        }
        else if (net == "xhttp")
        {
            var xhttp = new JsonObject
            {
                ["path"] = string.IsNullOrWhiteSpace(path) ? "/" : path,
                ["mode"] = string.IsNullOrWhiteSpace(xhttpMode) ? "auto" : xhttpMode
            };
            if (!string.IsNullOrWhiteSpace(reqHost))
                xhttp["host"] = reqHost;
            string xhttpExtra = !string.IsNullOrWhiteSpace(p.Extra) ? p.Extra : GetJsonStr(tr, "XhttpExtra");
            if (!string.IsNullOrWhiteSpace(xhttpExtra))
            {
                try
                {
                    var ex = JsonNode.Parse(xhttpExtra);
                    if (ex != null) xhttp["extra"] = ex;
                }
                catch { }
            }
            stream["xhttpSettings"] = xhttp;
        }
        else if (net == "httpupgrade")
        {
            var hu = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(path) ? "/" : path };
            if (!string.IsNullOrWhiteSpace(reqHost)) hu["host"] = reqHost;
            stream["httpupgradeSettings"] = hu;
        }

        return stream;
    }
}
