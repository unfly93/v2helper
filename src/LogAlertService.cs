using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace V2Helper;

public record LogAlertItem(
    [property: JsonPropertyName("time")] string Time,
    [property: JsonPropertyName("timestamp_ms")] long TimestampMs,
    [property: JsonPropertyName("summary")] string Summary,
    [property: JsonPropertyName("detail")] string Detail,
    [property: JsonPropertyName("source")] string Source,
    [property: JsonPropertyName("signature")] string Signature,
    [property: JsonPropertyName("count")] int Count);

public sealed class LogAlertService
{
    public const long SignatureCooldownMs = 45_000;
    public const long GlobalBalloonCooldownMs = 15_000;
    private const int MaxRecentAlerts = 20;

    private static readonly Regex SessionIdRegex = new(@"\[\d{5,}\]", RegexOptions.Compiled);
    private static readonly Regex TimestampRegex = new(@"^\d{4}[/-]\d{2}[/-]\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*", RegexOptions.Compiled);
    private static readonly Regex TimeOnlyRegex = new(@"(?<t>\d{2}:\d{2}:\d{2})", RegexOptions.Compiled);
    private static readonly Regex HostPortRegex = new(@"(?:tcp|udp):(?<host>\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.\-]+):(?<port>\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex EphemeralPortRegex = new(@":\d{2,5}\b", RegexOptions.Compiled);

    private readonly object _lock = new();
    private readonly Dictionary<string, long> _signatureLastTick = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<LogAlertItem> _recent = [];
    private long _lastGlobalBalloonTick;

    private static readonly string[] IgnoredNoisePatterns =
    [
        "find local process name"
    ];

    public event Action<LogAlertItem>? AlertTriggered;
    public event Action? AlertsCleared;

    public static bool IsIgnoredNoise(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return true;

        foreach (var pattern in IgnoredNoisePatterns)
        {
            if (line.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        // 忽略常见的无害 NXDOMAIN / DNS 回退噪音
        if ((line.Contains("app/dns: failed to lookup ip", StringComparison.OrdinalIgnoreCase) &&
             line.Contains("rcode: 3", StringComparison.OrdinalIgnoreCase)) ||
            (line.Contains("failed to resolve ip for:", StringComparison.OrdinalIgnoreCase) &&
             line.Contains("but continue due to USEIP", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private static bool IsExplicitInfoOrDebug(string line) =>
        ContainsAny(line, "[Info]", "[Debug]", "-INFO", "-DEBUG") &&
        !ContainsAny(line, "[Error]", "[Fatal]", "-ERROR", "-FATAL");

    public static string ClassifyLevel(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return "info";
        if (IsIgnoredNoise(line)) return "noise";
        if (IsExplicitInfoOrDebug(line)) return "info";

        if (ContainsAny(line,
                "[Error]", "-ERROR", "-FATAL", "[Fatal]",
                "failed to process outbound traffic",
                "failed to dial",
                "i/o timeout",
                "context deadline exceeded",
                "connection refused",
                "connection reset",
                "unexpected EOF",
                "broken pipe",
                "handshake failure",
                "all retry attempts failed"))
        {
            return "error";
        }

        if (ContainsAny(line, "[Warning]", "-WARN", "timeout", "failed to"))
            return "warn";

        return "info";
    }

    public static string ExtractTime(string line)
    {
        var m = TimeOnlyRegex.Match(line);
        return m.Success ? m.Groups["t"].Value : "";
    }

    public void InspectLine(string line, string sourceFile, bool isInitialLoad)
    {
        if (isInitialLoad || string.IsNullOrWhiteSpace(line)) return;

        // 忽略已知无害噪音（如 Xray 进程规则找不到本地进程名 / NXDOMAIN 回退）
        if (IsIgnoredNoise(line)) return;

        // [Info] / [Debug] 级别日志一律不触发托盘告警与顶部红条
        if (IsExplicitInfoOrDebug(line)) return;

        // 忽略普通访问日志行
        if (line.Contains(" accepted ", StringComparison.OrdinalIgnoreCase) &&
            !line.Contains("[Error]", StringComparison.OrdinalIgnoreCase) &&
            !line.Contains("failed", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!string.Equals(ClassifyLevel(line), "error", StringComparison.OrdinalIgnoreCase))
            return;

        string source = string.IsNullOrWhiteSpace(sourceFile) ? "log" : Path.GetFileName(sourceFile);
        string sourceTag = GetSourceTag(source);
        string category = DetectCategory(line);
        string hostPort = ExtractHostPort(line);
        string signature = BuildSignature(line, category, hostPort);
        string summary = BuildSummary(sourceTag, category, hostPort, line);
        string time = ExtractTime(line);
        if (string.IsNullOrEmpty(time))
            time = DateTime.Now.ToString("HH:mm:ss");
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long nowTick = Environment.TickCount64;
        string detail = line.Length > 320 ? line[..320] + "..." : line;

        LogAlertItem? toNotify = null;
        lock (_lock)
        {
            int existingIdx = _recent.FindIndex(a =>
                string.Equals(a.Signature, signature, StringComparison.OrdinalIgnoreCase) &&
                (nowMs - a.TimestampMs) <= SignatureCooldownMs);

            LogAlertItem updatedItem;
            if (existingIdx >= 0)
            {
                var prev = _recent[existingIdx];
                updatedItem = prev with
                {
                    Time = time,
                    TimestampMs = nowMs,
                    Detail = detail,
                    Count = prev.Count + 1
                };
                _recent.RemoveAt(existingIdx);
                _recent.Insert(0, updatedItem);
            }
            else
            {
                updatedItem = new LogAlertItem(time, nowMs, summary, detail, source, signature, 1);
                _recent.Insert(0, updatedItem);
                if (_recent.Count > MaxRecentAlerts)
                    _recent.RemoveRange(MaxRecentAlerts, _recent.Count - MaxRecentAlerts);
            }

            bool sigAllowed = !_signatureLastTick.TryGetValue(signature, out long lastSigTick) ||
                              (nowTick - lastSigTick) >= SignatureCooldownMs;
            bool globalAllowed = _lastGlobalBalloonTick == 0 ||
                                 (nowTick - _lastGlobalBalloonTick) >= GlobalBalloonCooldownMs;

            if (sigAllowed && globalAllowed)
            {
                _signatureLastTick[signature] = nowTick;
                _lastGlobalBalloonTick = nowTick;
                toNotify = updatedItem;

                if (_signatureLastTick.Count > 200)
                {
                    var staleKeys = _signatureLastTick
                        .Where(kv => (nowTick - kv.Value) > SignatureCooldownMs * 4)
                        .Select(kv => kv.Key)
                        .ToList();
                    foreach (var k in staleKeys) _signatureLastTick.Remove(k);
                }
            }
        }

        if (toNotify != null)
        {
            AlertTriggered?.Invoke(toNotify);
        }
    }

    public List<LogAlertItem> GetRecentAlerts()
    {
        lock (_lock) return _recent.ToList();
    }

    public LogAlertItem? GetLatestAlert()
    {
        lock (_lock) return _recent.Count > 0 ? _recent[0] : null;
    }

    public void ClearAlerts()
    {
        lock (_lock)
        {
            _recent.Clear();
        }
        AlertsCleared?.Invoke();
    }

    public int Count
    {
        get { lock (_lock) return _recent.Count; }
    }

    private static bool ContainsAny(string text, params string[] needles)
    {
        foreach (var needle in needles)
        {
            if (text.Contains(needle, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string GetSourceTag(string fileName)
    {
        if (fileName.StartsWith("Verror_", StringComparison.OrdinalIgnoreCase)) return "Verror";
        if (fileName.StartsWith("Vaccess_", StringComparison.OrdinalIgnoreCase)) return "Vaccess";
        return "Shell";
    }

    private static string DetectCategory(string line)
    {
        if (line.Contains("i/o timeout", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("context deadline exceeded", StringComparison.OrdinalIgnoreCase))
            return "timeout";
        if (line.Contains("connection refused", StringComparison.OrdinalIgnoreCase))
            return "conn_refused";
        if (line.Contains("connection reset", StringComparison.OrdinalIgnoreCase))
            return "conn_reset";
        if (line.Contains("unexpected EOF", StringComparison.OrdinalIgnoreCase))
            return "eof";
        if (line.Contains("broken pipe", StringComparison.OrdinalIgnoreCase))
            return "broken_pipe";
        if (line.Contains("handshake failure", StringComparison.OrdinalIgnoreCase))
            return "tls_handshake";
        if (line.Contains("no such host", StringComparison.OrdinalIgnoreCase))
            return "dns_nxdomain";
        if (line.Contains("failed to process outbound traffic", StringComparison.OrdinalIgnoreCase))
            return "outbound_fail";
        if (line.Contains("failed to dial", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("all retry attempts failed", StringComparison.OrdinalIgnoreCase))
            return "dial_fail";
        if (line.Contains("-FATAL", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("[Fatal]", StringComparison.OrdinalIgnoreCase))
            return "fatal";
        return "error";
    }

    private static string ExtractHostPort(string line)
    {
        var m = HostPortRegex.Match(line);
        if (!m.Success) return "";
        string host = m.Groups["host"].Value.Trim('[', ']');
        string port = m.Groups["port"].Value;
        return $"{host}:{port}";
    }

    private static string BuildSignature(string line, string category, string hostPort)
    {
        if (!string.IsNullOrEmpty(hostPort))
            return $"{category}|{hostPort}";

        string cleaned = TimestampRegex.Replace(line, "");
        cleaned = SessionIdRegex.Replace(cleaned, "");
        cleaned = EphemeralPortRegex.Replace(cleaned, "");
        cleaned = cleaned.Trim();
        if (cleaned.Length > 72) cleaned = cleaned[..72];
        return $"{category}|{cleaned}";
    }

    private static string BuildSummary(string sourceTag, string category, string hostPort, string line)
    {
        string summary;
        if (!string.IsNullOrEmpty(hostPort))
        {
            summary = $"[{sourceTag}] {category}: {hostPort}";
        }
        else
        {
            string body = TimestampRegex.Replace(line, "");
            body = SessionIdRegex.Replace(body, "").Trim();
            summary = $"[{sourceTag}] {body}";
        }

        if (summary.Length > 100)
            summary = summary[..97] + "...";
        return summary;
    }
}
