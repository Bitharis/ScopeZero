using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Tls;

/// <summary>Applies TLS configuration rules to collected handshake data.</summary>
internal sealed class TlsConfigurationAnalyzer : ITlsConfigurationAnalyzer
{
    private const int MinimumRsaBits = 2048;
    private const int MinimumEcBits = 256;

    private static readonly string[] BrokenCipherMarkers = ["_NULL_", "_EXPORT", "_anon_", "_RC4_", "_DES_", "_3DES_", "_MD5"];

    /// <inheritdoc />
    public IReadOnlyList<SecurityFinding> Analyze(TlsInspection inspection, IReadOnlyList<TlsProtocolProbe> protocols)
    {
        var findings = new Dictionary<string, SecurityFinding>(StringComparer.OrdinalIgnoreCase);
        void Add(SecurityFinding finding) => findings.TryAdd(finding.Key, finding);

        AnalyzeProtocols(inspection, protocols, Add);
        AnalyzeCipherSuites(protocols, Add);
        for (var i = 0; i < inspection.Chain.Count; i++)
        {
            AnalyzeKey(inspection.Chain[i], isLeaf: i == 0, Add);
        }

        AnalyzeSignatures(inspection.Chain, Add);
        return [.. findings.Values];
    }

    private static void AnalyzeProtocols(TlsInspection inspection, IReadOnlyList<TlsProtocolProbe> protocols, Action<SecurityFinding> add)
    {
        // The default handshake is evidence too; a later probe may fail for reasons unrelated to the server's support.
        var defaultProtocol = inspection.Error is null ? inspection.Protocol : null;

        foreach (var probe in protocols.Where(p => p.Accepted && p.Protocol is TlsProtocolNames.Tls10 or TlsProtocolNames.Tls11))
        {
            add(new SecurityFinding($"tls:protocol:{probe.Protocol}", FindingSeverity.Medium,
                $"Legacy protocol {probe.Protocol} is accepted",
                $"The server completed a {probe.Protocol} handshake (cipher {probe.CipherSuite}). TLS 1.0 and 1.1 are deprecated (RFC 8996)."));
        }

        var modern = protocols.Where(p => p.Protocol is TlsProtocolNames.Tls12 or TlsProtocolNames.Tls13).ToList();
        var defaultModern = defaultProtocol is "Tls12" or "Tls13";
        if (modern.Count > 0 && !defaultModern && modern.All(p => !p.Accepted))
        {
            var evidence = string.Join("; ", modern.Select(p => $"{p.Protocol}: {p.Error}"));
            add(modern.All(p => !p.Inconclusive)
                ? new SecurityFinding("tls:protocol:modern", FindingSeverity.High, "Neither TLS 1.2 nor TLS 1.3 was negotiated", evidence)
                : new SecurityFinding("tls:protocol:modern", FindingSeverity.Info, "TLS 1.2 and TLS 1.3 support could not be determined",
                    $"Probes failed because of network or local errors, not a server refusal. {evidence}"));
        }
        else if (defaultProtocol != "Tls13" &&
                 protocols.FirstOrDefault(p => p.Protocol == TlsProtocolNames.Tls13) is { Accepted: false } tls13)
        {
            add(new SecurityFinding("tls:protocol:TLS 1.3", FindingSeverity.Info, "TLS 1.3 was not negotiated",
                $"{tls13.Error} This can also mean the local operating system does not support TLS 1.3."));
        }
    }

    private static void AnalyzeCipherSuites(IReadOnlyList<TlsProtocolProbe> protocols, Action<SecurityFinding> add)
    {
        foreach (var probe in protocols.Where(p => p.Accepted && !string.IsNullOrEmpty(p.CipherSuite)))
        {
            var cipher = probe.CipherSuite!;
            if (BrokenCipherMarkers.Any(m => cipher.Contains(m, StringComparison.OrdinalIgnoreCase)))
            {
                add(new SecurityFinding($"tls:cipher:{cipher}", FindingSeverity.High, "Broken cipher suite negotiated",
                    $"{probe.Protocol} negotiated {cipher}."));
            }
            else if (StaticKeyExchange(cipher) is { } exchange)
            {
                add(new SecurityFinding($"tls:cipher:{cipher}", FindingSeverity.Medium, "Cipher suite without forward secrecy negotiated",
                    $"{probe.Protocol} negotiated {cipher}, which uses {exchange} key exchange; recorded traffic can be decrypted if the private key leaks."));
            }
            else if (cipher.Contains("_CBC_", StringComparison.OrdinalIgnoreCase))
            {
                add(new SecurityFinding($"tls:cipher:{cipher}", FindingSeverity.Low, "CBC-mode cipher suite negotiated",
                    $"{probe.Protocol} negotiated {cipher}. Prefer AEAD suites such as AES-GCM or ChaCha20-Poly1305."));
            }
        }
    }

    // Static (EC)DH suites keep a fixed key in the certificate; DHE and ECDHE start with TLS_DHE_ and TLS_ECDHE_.
    private static string? StaticKeyExchange(string cipher) =>
        cipher.StartsWith("TLS_RSA_", StringComparison.OrdinalIgnoreCase) ? "RSA"
        : cipher.StartsWith("TLS_DH_", StringComparison.OrdinalIgnoreCase) ? "static Diffie-Hellman"
        : cipher.StartsWith("TLS_ECDH_", StringComparison.OrdinalIgnoreCase) ? "static elliptic-curve Diffie-Hellman"
        : null;

    // A weak issuing or root CA key lets an attacker forge certificates, so every certificate in the chain is checked.
    private static void AnalyzeKey(TlsCertInfo cert, bool isLeaf, Action<SecurityFinding> add)
    {
        var algorithm = cert.KeyAlgorithm.ToUpperInvariant();
        var key = isLeaf ? "tls:key" : $"tls:key:{cert.Thumbprint}";
        var subject = isLeaf ? "Certificate" : "CA certificate";
        var evidence = $"{cert.Subject} uses a {cert.KeySize}-bit {cert.KeyAlgorithm} key.";
        if (algorithm.Contains("RSA", StringComparison.Ordinal) && cert.KeySize is > 0 and < MinimumRsaBits)
        {
            add(new SecurityFinding(key, FindingSeverity.High, $"{subject} RSA key is too short", evidence));
        }
        else if (algorithm.Contains("EC", StringComparison.Ordinal) && cert.KeySize is > 0 and < MinimumEcBits)
        {
            add(new SecurityFinding(key, FindingSeverity.Medium, $"{subject} EC key is too short", evidence));
        }
        else if (algorithm.Contains("DSA", StringComparison.Ordinal) && !algorithm.Contains("ECDSA", StringComparison.Ordinal))
        {
            add(new SecurityFinding(key, FindingSeverity.Medium, $"{subject} uses a DSA key", evidence));
        }
    }

    private static void AnalyzeSignatures(IReadOnlyList<TlsCertInfo> chain, Action<SecurityFinding> add)
    {
        // Signatures on self-issued trust anchors are not relied upon, so only issued certificates are checked.
        foreach (var cert in chain.Where(c => !c.IsSelfIssued))
        {
            var signature = cert.SignatureAlgorithm;
            if (signature.Contains("md5", StringComparison.OrdinalIgnoreCase))
            {
                add(new SecurityFinding($"tls:signature:{cert.Thumbprint}", FindingSeverity.High, "Certificate is signed with MD5",
                    $"{cert.Subject} signature algorithm {signature}."));
            }
            else if (signature.Contains("sha1", StringComparison.OrdinalIgnoreCase))
            {
                add(new SecurityFinding($"tls:signature:{cert.Thumbprint}", FindingSeverity.Medium, "Certificate is signed with SHA-1",
                    $"{cert.Subject} signature algorithm {signature}."));
            }
        }
    }
}
