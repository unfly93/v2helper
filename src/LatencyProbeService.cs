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
    [property: JsonPropertyName("updated_at_ms")] long UpdatedAtMs);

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
    string Finalmask);

public sealed class LatencyProbeService
{
    public const long StaleThresholdMs = 180_000;
    private const long AutoRefreshAgeMs = 120_000;
    private const int PerNodeTimeoutMs = 4500;
    private const int MaxConcurrency = 6;
    private const string DefaultPingUrl = "https://www.google.com/generate_204";

    private readonly ConcurrentDictionary<string, NodeLatencyEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private int _probing;
    private int _doneCount;
    private int _totalCount;

    public bool IsProbing => Volatile.Read(ref _probing) == 1;
    public (int Done, int Total) Progress => (Volatile.Read(ref _doneCount), Volatile.Read(ref _totalCount));
    public event Action? LatencyUpdated;

    public NodeLatencyEntry? GetEntry(string indexId)
    {
        if (string.IsNullOrWhiteSpace(indexId)) return null;
        return _cache.TryGetValue(indexId, out var entry) ? entry : null;
    }

    public string FormatTraySuffix(string indexId)
    {
        var entry = GetEntry(indexId);
        if (entry == null) return "";

        bool stale = (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - entry.UpdatedAtMs) >= StaleThresholdMs;
        if (string.Equals(entry.Status, "ok", StringComparison.OrdinalIgnoreCase) && entry.LatencyMs.HasValue)
        {
            return stale
                ? $" [{entry.LatencyMs.Value}ms·{L10n.T("旧", "stale")}]"
                : $" [{entry.LatencyMs.Value}ms]";
        }

        if (string.Equals(entry.Status, "timeout", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(entry.Status, "error", StringComparison.OrdinalIgnoreCase))
        {
            return stale
                ? $" [{L10n.T("超时·旧", "Timeout·stale")}]"
                : $" [{L10n.T("超时", "Timeout")}]";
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

            string pingUrl = ReadPingUrl(v2raynDir);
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

            var otherNodes = targets
                .Where(p => activeNode == null || !p.IndexId.Equals(activeNode.IndexId, StringComparison.OrdinalIgnoreCase))
                .ToList();

            using var gate = new SemaphoreSlim(MaxConcurrency, MaxConcurrency);
            var tasks = new List<Task>();

            if (activeNode != null)
            {
                tasks.Add(RunSingleProbeAsync(activeNode.IndexId, proxyHost, proxyPort, pingUrl, gate, ct));
            }

            if (otherNodes.Count > 0)
            {
                string xrayExe = Path.Combine(v2raynDir, "bin", "xray", "xray.exe");
                if (File.Exists(xrayExe))
                {
                    var mappings = new List<(FullNodeProfile Profile, int Port, JsonObject Outbound)>();
                    var listeners = new List<TcpListener>();
                    try
                    {
                        foreach (var profile in otherNodes)
                        {
                            var outbound = BuildXrayOutbound(profile);
                            if (outbound == null)
                            {
                                RecordResult(profile.IndexId, null, "error");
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
                            tempXray.OutputDataReceived += (_, _) => { };
                            tempXray.ErrorDataReceived += (_, _) => { };
                            tempXray.BeginOutputReadLine();
                            tempXray.BeginErrorReadLine();

                            bool ready = await WaitPortReadyAsync(mappings[0].Port, tempXray, 1500, ct);
                            if (ready)
                            {
                                foreach (var m in mappings)
                                {
                                    tasks.Add(RunSingleProbeAsync(m.Profile.IndexId, "127.0.0.1", m.Port, pingUrl, gate, ct));
                                }
                            }
                            else
                            {
                                foreach (var m in mappings)
                                {
                                    RecordResult(m.Profile.IndexId, null, "error");
                                }
                            }
                        }
                    }
                }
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
                stale = (nowMs - x.UpdatedAtMs) >= StaleThresholdMs
            })
            .ToList();

        return new
        {
            probing = IsProbing,
            done = Volatile.Read(ref _doneCount),
            total = Volatile.Read(ref _totalCount),
            stale_threshold_ms = StaleThresholdMs,
            items
        };
    }

    private void RecordResult(string indexId, int? latencyMs, string status)
    {
        _cache[indexId] = new NodeLatencyEntry(
            indexId,
            latencyMs,
            status,
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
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
                ConnectTimeout = TimeSpan.FromMilliseconds(PerNodeTimeoutMs)
            };
            using var http = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromMilliseconds(PerNodeTimeoutMs)
            };
            using var req = new HttpRequestMessage(HttpMethod.Get, pingUrl);
            req.Headers.TryAddWithoutValidation("User-Agent", "v2helper/1.0");

            var sw = Stopwatch.StartNew();
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            sw.Stop();

            int code = (int)resp.StatusCode;
            if (code >= 200 && code < 400)
                RecordResult(indexId, Math.Max(1, (int)sw.ElapsedMilliseconds), "ok");
            else
                RecordResult(indexId, null, "error");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            RecordResult(indexId, null, "timeout");
        }
        catch (TimeoutException)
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

    private static string ReadPingUrl(string v2raynDir)
    {
        string cfgPath = Path.Combine(v2raynDir, "guiConfigs", "guiNConfig.json");
        if (!File.Exists(cfgPath)) return DefaultPingUrl;
        try
        {
            var root = JsonNode.Parse(File.ReadAllText(cfgPath, Encoding.UTF8)) as JsonObject;
            var speed = (root?["SpeedTestItem"] ?? root?["speedTestItem"]) as JsonObject;
            string? url = (speed?["SpeedPingTestUrl"] ?? speed?["speedPingTestUrl"])?.GetValue<string>()?.Trim();
            if (!string.IsNullOrWhiteSpace(url) &&
                (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                 url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
            {
                return url;
            }
        }
        catch { }
        return DefaultPingUrl;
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
                $"{Sel("Extra")}, {Sel("Finalmask")} FROM ProfileItem";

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
                    Finalmask: Str(r, 24)));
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

        foreach (var (_, port, outbound) in mappings)
        {
            string inTag = $"mixed{port}";
            string outTag = $"proxy{port}";
            outbound["tag"] = outTag;

            inbounds.Add(new JsonObject
            {
                ["tag"] = inTag,
                ["port"] = port,
                ["listen"] = "127.0.0.1",
                ["protocol"] = "mixed",
                ["settings"] = new JsonObject
                {
                    ["auth"] = "noauth",
                    ["udp"] = true
                }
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
                ["loglevel"] = "none"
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

    private static JsonObject BuildVlessOutbound(FullNodeProfile p, string id, bool allowInsecure)
    {
        var user = new JsonObject
        {
            ["id"] = id,
            ["encryption"] = string.IsNullOrWhiteSpace(p.Security) ? "none" : p.Security
        };
        if (!string.IsNullOrWhiteSpace(p.Flow))
            user["flow"] = p.Flow;

        return new JsonObject
        {
            ["protocol"] = "vless",
            ["settings"] = new JsonObject
            {
                ["vnext"] = new JsonArray(new JsonObject
                {
                    ["address"] = p.Address,
                    ["port"] = p.Port,
                    ["users"] = new JsonArray(user)
                })
            },
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure),
            ["mux"] = new JsonObject { ["enabled"] = false, ["concurrency"] = -1 }
        };
    }

    private static JsonObject BuildHysteria2Outbound(FullNodeProfile p, string auth, bool allowInsecure)
    {
        var tls = new JsonObject
        {
            ["serverName"] = string.IsNullOrWhiteSpace(p.Sni) ? p.Address : p.Sni
        };
        if (allowInsecure)
            tls["allowInsecure"] = true;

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

        return new JsonObject
        {
            ["protocol"] = "hysteria",
            ["settings"] = new JsonObject
            {
                ["address"] = p.Address,
                ["port"] = p.Port,
                ["version"] = 2
            },
            ["streamSettings"] = stream,
            ["mux"] = new JsonObject { ["enabled"] = false }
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
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure),
            ["mux"] = new JsonObject { ["enabled"] = false }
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
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure),
            ["mux"] = new JsonObject { ["enabled"] = false }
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
            ["streamSettings"] = BuildStreamSettings(p, allowInsecure),
            ["mux"] = new JsonObject { ["enabled"] = false }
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
        string net = string.IsNullOrWhiteSpace(p.Network) ? "raw" : p.Network.ToLowerInvariant();
        if (net == "tcp") net = "raw";
        if (net == "splithttp") net = "xhttp";

        var stream = new JsonObject { ["network"] = net };

        string sec = p.StreamSecurity.ToLowerInvariant();
        if (sec == "tls")
        {
            stream["security"] = "tls";
            var tls = new JsonObject();
            string sni = !string.IsNullOrWhiteSpace(p.Sni) ? p.Sni : (!string.IsNullOrWhiteSpace(p.RequestHost) ? p.RequestHost : p.Address);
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
            var ws = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(p.Path) ? "/" : p.Path };
            if (!string.IsNullOrWhiteSpace(p.RequestHost))
                ws["headers"] = new JsonObject { ["Host"] = p.RequestHost };
            stream["wsSettings"] = ws;
        }
        else if (net == "grpc")
        {
            stream["grpcSettings"] = new JsonObject
            {
                ["serviceName"] = p.Path,
                ["multiMode"] = string.Equals(p.HeaderType, "multi", StringComparison.OrdinalIgnoreCase)
            };
        }
        else if (net == "xhttp")
        {
            var xhttp = new JsonObject
            {
                ["path"] = string.IsNullOrWhiteSpace(p.Path) ? "/" : p.Path,
                ["mode"] = string.IsNullOrWhiteSpace(p.HeaderType) ? "auto" : p.HeaderType
            };
            if (!string.IsNullOrWhiteSpace(p.RequestHost))
                xhttp["host"] = p.RequestHost;
            if (!string.IsNullOrWhiteSpace(p.Extra))
            {
                try
                {
                    var ex = JsonNode.Parse(p.Extra);
                    if (ex != null) xhttp["extra"] = ex;
                }
                catch { }
            }
            stream["xhttpSettings"] = xhttp;
        }
        else if (net == "httpupgrade")
        {
            var hu = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(p.Path) ? "/" : p.Path };
            if (!string.IsNullOrWhiteSpace(p.RequestHost)) hu["host"] = p.RequestHost;
            stream["httpupgradeSettings"] = hu;
        }

        return stream;
    }
}
