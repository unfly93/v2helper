using System.Text;
using System.Text.Json;

namespace V2Helper;

public static class GeoSiteAndBloom
{
    private static (ulong Value, int Pos) ReadVarint(byte[] buf, int pos)
    {
        ulong result = 0;
        int shift = 0;
        while (true)
        {
            byte b = buf[pos++];
            result |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) return (result, pos);
            shift += 7;
        }
    }

    private static int SkipField(byte[] buf, int pos, int wireType)
    {
        if (wireType == 0) return ReadVarint(buf, pos).Pos;
        if (wireType == 1) return pos + 8;
        if (wireType == 2)
        {
            var (len, nextPos) = ReadVarint(buf, pos);
            return nextPos + (int)len;
        }
        if (wireType == 5) return pos + 4;
        throw new InvalidDataException($"Unsupported wire type: {wireType}");
    }

    private static (int Type, string Value) ParseDomainMsg(byte[] buf, int start, int end)
    {
        int dType = 0;
        string value = "";
        int pos = start;
        while (pos < end)
        {
            var (tag, next) = ReadVarint(buf, pos);
            pos = next;
            int fieldNum = (int)(tag >> 3);
            int wireType = (int)(tag & 7);

            if (fieldNum == 1 && wireType == 0)
            {
                var (v, p) = ReadVarint(buf, pos);
                dType = (int)v;
                pos = p;
            }
            else if (fieldNum == 2 && wireType == 2)
            {
                var (len, p) = ReadVarint(buf, pos);
                value = Encoding.UTF8.GetString(buf, p, (int)len).Trim().ToLowerInvariant();
                pos = p + (int)len;
            }
            else
            {
                pos = SkipField(buf, pos, wireType);
            }
        }
        return (dType, value);
    }

    public static (List<string> Suffix, List<string> Full) ParseGeoSiteDat(string datPath, IEnumerable<string> targetTags)
    {
        byte[] data = File.ReadAllBytes(datPath);
        var targets = new HashSet<string>(targetTags.Select(t => t.ToUpperInvariant()));
        var suffixRaw = new HashSet<string>();
        var fullRaw = new HashSet<string>();

        int pos = 0, total = data.Length;
        while (pos < total)
        {
            var (tag, next) = ReadVarint(data, pos);
            pos = next;
            int fieldNum = (int)(tag >> 3);
            int wireType = (int)(tag & 7);

            if (fieldNum == 1 && wireType == 2)
            {
                var (entryLen, p) = ReadVarint(data, pos);
                pos = p;
                int entryEnd = pos + (int)entryLen;

                int ePos = pos;
                string countryCode = "";
                var domainSpans = new List<(int Start, int End)>();

                while (ePos < entryEnd)
                {
                    var (eTag, eNext) = ReadVarint(data, ePos);
                    ePos = eNext;
                    int eField = (int)(eTag >> 3);
                    int eWire = (int)(eTag & 7);

                    if (eField == 1 && eWire == 2)
                    {
                        var (sLen, sp) = ReadVarint(data, ePos);
                        countryCode = Encoding.UTF8.GetString(data, sp, (int)sLen).ToUpperInvariant();
                        ePos = sp + (int)sLen;
                    }
                    else if (eField == 2 && eWire == 2)
                    {
                        var (dLen, dp) = ReadVarint(data, ePos);
                        domainSpans.Add((dp, dp + (int)dLen));
                        ePos = dp + (int)dLen;
                    }
                    else
                    {
                        ePos = SkipField(data, ePos, eWire);
                    }
                }

                if (targets.Contains(countryCode))
                {
                    foreach (var (dStart, dEnd) in domainSpans)
                    {
                        var (dType, val) = ParseDomainMsg(data, dStart, dEnd);
                        if (string.IsNullOrEmpty(val)) continue;
                        string clean = val.TrimStart('.');
                        if (dType == 2) suffixRaw.Add(clean);
                        else if (dType == 3) fullRaw.Add(clean);
                    }
                }
                pos = entryEnd;
            }
            else
            {
                pos = SkipField(data, pos, wireType);
            }
        }

        var dedupSuffix = new HashSet<string>();
        foreach (var dom in suffixRaw.OrderBy(s => s.Count(c => c == '.')).ThenBy(s => s.Length))
        {
            var parts = dom.Split('.');
            bool covered = false;
            for (int i = 1; i < parts.Length; i++)
            {
                if (dedupSuffix.Contains(string.Join('.', parts[i..])))
                {
                    covered = true;
                    break;
                }
            }
            if (!covered) dedupSuffix.Add(dom);
        }

        var dedupFull = new HashSet<string>();
        foreach (var dom in fullRaw)
        {
            var parts = dom.Split('.');
            bool covered = false;
            for (int i = 0; i < parts.Length; i++)
            {
                if (dedupSuffix.Contains(string.Join('.', parts[i..])))
                {
                    covered = true;
                    break;
                }
            }
            if (!covered) dedupFull.Add(dom);
        }

        return (dedupSuffix.OrderBy(x => x).ToList(), dedupFull.OrderBy(x => x).ToList());
    }

    public static (int M, int K, string Base64Bits) BuildBloomFilter(
        IEnumerable<string> suffixList, IEnumerable<string> fullList, double fpRate = 0.0001)
    {
        var items = suffixList.Concat(fullList.Select(d => "=" + d)).ToList();
        int n = Math.Max(items.Count, 1);
        int m = Math.Max(64, (int)Math.Ceiling(-n * Math.Log(fpRate) / (Math.Log(2) * Math.Log(2))));
        int k = Math.Clamp((int)Math.Round((double)m / n * Math.Log(2)), 1, 16);
        byte[] bits = new byte[(m + 7) / 8];

        unchecked
        {
            foreach (var s in items)
            {
                uint h1 = 0x811c9dc5u;
                uint h2 = 0x9e3779b1u;
                foreach (char ch in s)
                {
                    uint c = ch;
                    h1 = (h1 ^ c) * 0x01000193u;
                    h2 = (h2 ^ c) * 0x85ebca6bu;
                }
                h2 ^= h2 >> 16;
                for (uint i = 0; i < (uint)k; i++)
                {
                    uint idx = (h1 + i * h2) % (uint)m;
                    bits[idx >> 3] |= (byte)(1 << (int)(idx & 7));
                }
            }
        }

        return (m, k, Convert.ToBase64String(bits));
    }

    public static string BuildPacScript(
        string proxyHost, int proxyPort,
        IEnumerable<string> forceProxy, IEnumerable<string> forceDirect,
        int bfM, int bfK, string bfB64)
    {
        var fp = forceProxy.Distinct().ToDictionary(d => d, _ => 1);
        var fd = forceDirect.Distinct().ToDictionary(d => d, _ => 1);
        string fpJson = JsonSerializer.Serialize(fp);
        string fdJson = JsonSerializer.Serialize(fd);

        return $$"""
        var PROXY = "PROXY {{proxyHost}}:{{proxyPort}};";
        var FORCE_PROXY = {{fpJson}};
        var FORCE_DIRECT = {{fdJson}};
        var BF_M = {{bfM}}, BF_K = {{bfK}};
        var BF_B64 = "{{bfB64}}";
        var BF_BITS = (function(b64) {
          var chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
          var lut = new Uint8Array(128);
          for (var i = 0; i < 64; i++) lut[chars.charCodeAt(i)] = i;
          var len = b64.length;
          var pad = b64.charCodeAt(len - 1) === 61 ? (b64.charCodeAt(len - 2) === 61 ? 2 : 1) : 0;
          var out = new Uint8Array((len * 3 / 4) - pad);
          var p = 0;
          for (var i = 0; i < len; i += 4) {
            var n = (lut[b64.charCodeAt(i)] << 18) | (lut[b64.charCodeAt(i + 1)] << 12) | (lut[b64.charCodeAt(i + 2)] << 6) | lut[b64.charCodeAt(i + 3)];
            out[p++] = (n >> 16) & 255;
            if (p < out.length) out[p++] = (n >> 8) & 255;
            if (p < out.length) out[p++] = n & 255;
          }
          return out;
        })(BF_B64);
        var LAN_RE = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.)/;
        function bfHas(s) {
          var h1 = 0x811c9dc5, h2 = 0x9e3779b1;
          for (var i = 0; i < s.length; i++) {
            var c = s.charCodeAt(i);
            h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
            h2 = Math.imul(h2 ^ c, 0x85ebca6b) >>> 0;
          }
          h2 = (h2 ^ (h2 >>> 16)) >>> 0;
          for (var i = 0; i < BF_K; i++) {
            var idx = ((h1 + Math.imul(i, h2)) >>> 0) % BF_M;
            if ((BF_BITS[idx >> 3] & (1 << (idx & 7))) === 0) return false;
          }
          return true;
        }
        function inSet(h, set) {
          if (set[h]) return true;
          var idx = h.indexOf('.');
          while (idx !== -1) {
            h = h.slice(idx + 1);
            if (set[h]) return true;
            idx = h.indexOf('.');
          }
          return false;
        }
        function inChina(h) {
          if (bfHas('=' + h) || bfHas(h)) return true;
          var idx = h.indexOf('.');
          while (idx !== -1) {
            h = h.slice(idx + 1);
            if (bfHas(h)) return true;
            idx = h.indexOf('.');
          }
          return false;
        }
        function FindProxyForURL(url, host) {
          if (!host) return 'DIRECT';
          var h = host.toLowerCase();
          if (h === 'localhost' || h.indexOf('.') === -1 || h.indexOf(':') !== -1 || LAN_RE.test(h) || h.endsWith('.local')) return 'DIRECT';
          if (inSet(h, FORCE_PROXY)) return PROXY;
          if (inSet(h, FORCE_DIRECT)) return 'DIRECT';
          if (inChina(h)) return 'DIRECT';
          return PROXY;
        }
        """;
    }
}