using System.IO.Compression;
using System.Text;
using System.Text.Json;
using ScopeZero.Plugins;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Decodes displayable response bodies.</summary>
public static class FlowFormatter
{
    private const int MaxDisplayChars = 64 * 1024;
    private const int MaxDecodedBytes = 8 * 1024 * 1024;
    private static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };

    /// <summary>Decodes and formats a request or response body for display.</summary>
    public static string BodyText(
        IReadOnlyList<KeyValuePair<string, string>> headers, byte[] body, string url = "", bool isRequest = false,
        Func<DecoderInput, string?>? decoder = null)
    {
        if (body.Length == 0)
        {
            return string.Empty;
        }

        string? Find(string n) => headers.FirstOrDefault(h => h.Key.Equals(n, StringComparison.OrdinalIgnoreCase)).Value;

        var bytes = Decode(Find("Content-Encoding"), body, out var note);
        if (decoder?.Invoke(new DecoderInput(url, isRequest, headers, bytes)) is { } custom)
        {
            return note + (custom.Length > MaxDisplayChars ? custom[..MaxDisplayChars] + "\n[truncated]" : custom);
        }
        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (ArgumentException)
        {
            return note + HexDump(bytes);
        }

        if (Find("Content-Type")?.Contains("json", StringComparison.OrdinalIgnoreCase) == true)
        {
            try
            {
                using var doc = JsonDocument.Parse(text);
                text = JsonSerializer.Serialize(doc.RootElement, Pretty);
            }
            catch (JsonException)
            {
                // Show as-is.
            }
        }

        if (text.Length > MaxDisplayChars)
        {
            text = text[..MaxDisplayChars] + "\n[truncated]";
        }

        return note + text;
    }

    /// <summary>Decompresses a supported content encoding within a safe size limit.</summary>
    public static byte[] Decode(string? encoding, byte[] body, out string note)
    {
        note = string.Empty;
        Func<Stream, Stream>? wrap = encoding?.Trim().ToLowerInvariant() switch
        {
            "gzip" or "x-gzip" => s => new GZipStream(s, CompressionMode.Decompress),
            "deflate" => s => new ZLibStream(s, CompressionMode.Decompress),
            "br" => s => new BrotliStream(s, CompressionMode.Decompress),
            _ => null,
        };
        if (wrap is null)
        {
            return body;
        }

        try
        {
            using var input = new MemoryStream(body);
            using var decoder = wrap(input);
            using var output = new MemoryStream();
            var buffer = new byte[16 * 1024];
            int read;
            while ((read = decoder.Read(buffer)) > 0)
            {
                output.Write(buffer, 0, read);
                if (output.Length > MaxDecodedBytes)
                {
                    note = "[decoded output truncated]\n";
                    break;
                }
            }

            return output.ToArray();
        }
        catch (InvalidDataException)
        {
            note = $"[could not decode {encoding}]\n";
            return body;
        }
    }

    private static string HexDump(byte[] bytes)
    {
        var sb = new StringBuilder("[binary data]\n");
        var length = Math.Min(bytes.Length, 512);
        for (var i = 0; i < length; i += 16)
        {
            var row = bytes.AsSpan(i, Math.Min(16, length - i));
            sb.Append($"{i:X4}  ").Append(string.Join(' ', row.ToArray().Select(b => b.ToString("X2"))).PadRight(48));
            sb.Append(' ').AppendLine(new string([.. row.ToArray().Select(b => b is >= 32 and < 127 ? (char)b : '.')]));
        }

        if (bytes.Length > length)
        {
            sb.AppendLine($"... {bytes.Length - length} more bytes");
        }

        return sb.ToString();
    }
}
