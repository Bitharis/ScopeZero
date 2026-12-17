# Upcoming features

Security-focused ideas for ScopeZero. Items marked ✅ are complete.

## Strongest fits (low effort, high value)

1. ✅ **TLS configuration audit.** *(Done; OCSP stapling not checked because .NET does not expose the stapled response.)* Extend the TLS tool to try each protocol version (TLS 1.0–1.3) and flag weak ciphers, missing forward secrecy, short RSA/EC keys, SHA-1 signatures and a missing OCSP stapling response.
2. ✅ **Deeper security header analysis.** *(Done.)* Grade header values in Assessment, not just whether headers exist: weak CSP (`unsafe-inline`, `*`), HSTS `max-age` and `preload`, CORS mistakes (reflected `Origin` combined with `Access-Control-Allow-Credentials: true`), and missing `SameSite`/`Secure`/`HttpOnly` on cookies.
3. **Email DNS security checks.** Add SPF, DMARC, DKIM (with a user-supplied selector), MTA-STS, CAA and DNSSEC to the DNS tool.
4. **JWT security checks.** Flag `alg: none`, HS256 used where RS256 is expected, missing or expired `exp`, very long lifetimes, and sensitive data in claims. Optionally verify the signature against a JWKS URL or a user-supplied key.

## Proxy features

5. ✅ **Passive scanner on captured flows.** *(Done.)* Flag secrets in responses (API keys, AWS keys, private keys, tokens in URLs), stack traces, missing `Cache-Control` on authenticated responses, and mixed content. Sends no extra traffic.
6. **Repeater / request replay.** Send a captured flow back to the HTTP client, edit it and resend it. Useful for testing authorization, for example swapping tokens between two users to check for IDOR.
7. **Export captures as HAR, with secret redaction**, so traffic can be shared without leaking credentials.

## Assessment and reporting

8. **Version-to-CVE lookup.** Match banners from service discovery (SSH, nginx, Redis and so on) against an offline or optional online CVE source such as the OSV API, and report the results as "possible" findings.
9. **Subdomain discovery from Certificate Transparency** (crt.sh). Offer the results as suggestions to add to the scope manually, since assessments require exact hosts.
10. **SARIF/JUnit export and a headless CLI mode** (for example `ScopeZero assess --scope x --fail-on high`) so assessments can run in CI.

## Making the tool itself safer

11. **Encrypt saved data** (`assessments.json`, and proxy captures if they are ever saved to disk) with DPAPI on Windows or a passphrase on Linux. Add an option to automatically delete the CA after a set time.
12. **Signed plugins.** Optionally trust a publisher signing key in addition to per-file SHA-256 approval, so a plugin can be updated without approving it again.
