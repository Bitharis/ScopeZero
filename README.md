# ScopeZero

![ScopeZero](assets/scopezero-logo.png)

Cross-platform (Windows and Linux) terminal UI multi-tool for troubleshooting software and web services. Built on .NET 10 and Terminal.Gui. Small, readable code with few dependencies (Terminal.Gui, DnsClient, Microsoft.Extensions.DependencyInjection).

## Build and run

Prebuilt Windows x64 and Linux x64 archives are available on the [Releases](../../releases) page.

Building from source requires the .NET 10 SDK.

```
dotnet run --project src/ScopeZero.App
dotnet test ScopeZero.slnx
```

Self-contained single-file binaries:

```
dotnet publish src/ScopeZero.App -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -o out/linux-x64
dotnet publish src/ScopeZero.App -c Release -r win-x64   --self-contained -p:PublishSingleFile=true -o out/win-x64
```

The binary is named `ScopeZero` (or `ScopeZero.exe` on Windows).

## Using it

Pick a tool from the list on the left (Up/Down). Press Tab to enter the right pane, Shift+Tab to return to the list, or F6 to switch panes directly. Inside the right pane, Tab moves between fields and buttons; Enter presses a button. Ctrl+Q quits. The in-app **Help** entry has the same reference.

Choose **Themes** to switch between Default (cyan), Matrix (green on black), and Red Team
(light text with red accents). The selection is saved for the next launch.

| Tool | Purpose |
|---|---|
| HTTP client | Request with method, headers, body; shows redirect chain, timing, headers, body |
| DNS lookup | A, AAAA, CNAME, MX, NS, TXT, SOA, PTR against system or a chosen DNS server |
| TLS certificate | Chain, validity/expiry, SANs, protocol, cipher, chain errors; configuration audit (see below) |
| Port scan | Adaptive TCP connect scan with Nmap-style T0-T5 timing, e.g. `22,80,443,8000-8100` (see below) |
| Service discovery | Identify supported TCP and UDP services, including TLS and STARTTLS |
| Ping / traceroute | ICMP ping and TTL-based traceroute (no root needed) |
| Log viewer | Tail a file, text or regex filter, follow mode |
| Processes | Live process list sorted by CPU or memory |
| Health monitor | Periodic HTTP checks of several URLs, uptime percentage |
| Decoders | JSON formatter, JWT decoder (no signature verification), Base64 |
| Intercepting proxy | Loopback HTTP/HTTPS proxy that decrypts and records traffic, with a passive security scan (see below) |
| Assessment | Save named scopes, run basic checks, compare results and export reports |

### TLS configuration audit

In **TLS certificate**, press **Audit configuration** to make one handshake per protocol version (TLS 1.0, 1.1, 1.2 and 1.3). The audit reports:

- legacy TLS 1.0/1.1 being accepted, or neither TLS 1.2 nor 1.3 being negotiated
- broken cipher suites (NULL, export, anonymous, RC4, DES/3DES, MD5), suites without forward secrecy (RSA key exchange) and CBC-mode suites
- RSA keys under 2048 bits, EC keys under 256 bits and DSA keys
- MD5 or SHA-1 signatures on issued certificates (self-issued roots are ignored)

Only the cipher suite the server chooses for each version is seen; this is not a full cipher enumeration. A version reported as rejected may also be one that this machine's TLS library refuses to offer (many Linux distributions disable TLS 1.0/1.1 by default), so legacy-protocol results are most reliable from a client that still supports them. OCSP stapling is not checked because .NET does not expose the stapled response.

### Port scan

Enter a host name or IP address and ports or ranges. Each port is reported as **open**
(connection accepted), **closed** (the host answered with a reset) or **filtered** (no answer
after all attempts, an ICMP unreachable reply, or blocked by the local firewall); open ports
are listed as they are found, followed by totals.

**Timing** selects a preset modeled on Nmap's `-T` templates:

| Preset | Probes in flight | Delay between probes | Timeout range | Max retries |
|---|---|---|---|---|
| `T0` paranoid | 1 | 5 min | 100 ms - 10 s | 10 |
| `T1` sneaky | 1 | 15 s | 100 ms - 10 s | 10 |
| `T2` polite | 1 | 400 ms | 100 ms - 10 s | 10 |
| `T3` normal (default) | 10, adapting up to 200 | none | 100 ms - 10 s | 10 |
| `T4` aggressive | 10, adapting up to 500 | none | 100 ms - 1.25 s | 6 |
| `T5` insane | 10, adapting up to 1000 | none | 50 ms - 300 ms | 2 |

Within these limits the scan adapts as it runs: the probe timeout follows the measured
round-trip time (smoothed RTT + 4 x variance), the number of probes in flight grows while
answers arrive and halves when a retry is answered (a sign of packet loss), and unanswered
probes are retried only as often as retries have actually been needed, up to the maximum.
**Max parallel**, **Max rate/s**, **Delay (ms)**, **Jitter (ms)** (random extra delay
added after each probe), **Max retries** and **Max timeout ms** override the preset; `auto`
keeps the preset value. **Random order** (`y` by default) probes ports in random order
rather than as a sequential sweep.

Connections are closed with a reset rather than a normal close, so no `TIME_WAIT` entries
build up. On Windows, the operating system's own SYN retries are disabled (the scanner retries
instead), so closed ports are reported immediately instead of after about two seconds. This is
still a full TCP connect scan: the handshake completes on open ports, so the target
application may log the connection. Only scan systems you are authorized to test.

### Service discovery

Enter an IPv4 or IPv6 address and ports or ranges, and select `tcp`, `udp`, or `both`.
`passive` mode reads TCP greetings only; UDP requires `active` mode. Active mode sends
identification requests and TLS handshakes, which may be logged or trigger rate limits.
The timeout applies to individual probe attempts, not the entire scan. **Parallel** sets
how many ports are probed at once (64 by default), **Delay (ms)** and **Jitter (ms)** space
out the start of each port's probes, and **Random order** (`y` by default) shuffles the ports.
Only scan systems you are authorized to test.

The built-in probes recognize HTTP/1.x and HTTPS, NATS, SMTP, FTP, IMAP, POP3, SSH and Redis
over TCP, plus DNS and NTP over UDP. TLS inspection includes implicit TLS and
SMTP, FTP, IMAP and POP3 upgrades and NATS TLS after INFO where advertised.
Certificates are checked but
untrusted certificates are accepted for identification and reported as untrusted;
this does not establish server identity. An IP address is used for TLS validation,
so a certificate valid only for a hostname will be reported as untrusted.
Detection depends on server responses and is not exhaustive. An unidentified open TCP
port is reported as unknown; a UDP port without a recognized response is inconclusive.
In active mode, the initial unsolicited TCP greeting is given up to 300 ms; slower
greetings may not be identified. Implicit TLS probing uses separate time budgets for
the connection and handshake, the greeting, and the subsequent application exchange.

When available, discovery displays service greetings, NATS server names and versions,
SMTP EHLO capabilities, HTTP status and selected headers (`Server`, `Content-Type`,
`Date`, `X-Powered-By`, and `Via`), TLS protocol and certificate subject, issuer and
expiry, and NTP version and stratum. Sensitive headers such as `Set-Cookie` are not
displayed. Passive mode only reports information in unsolicited TCP greetings; the
other details require active probing and may be absent when a service does not provide them.

### Assessments

Enter an assessment name and exact hosts or full `http://` / `https://` URLs, separated by semicolons. Wildcards and network ranges are rejected. You can optionally list specific TCP ports to check; no ports are scanned unless you enter them. Type exactly `I AM AUTHORIZED` before running.

Checks include DNS resolution, TLS certificate trust and expiry, the TLS configuration audit described above, website security headers and cookie settings, and the TCP ports you chose. Header values are graded, not just checked for presence: weak Content-Security-Policy (`'unsafe-inline'` without a nonce or hash, `'unsafe-eval'`, wildcard script sources), short or disabled HSTS, missing clickjacking protection on HTML pages, permissive `Referrer-Policy`, CORS that reflects any origin or trusts `null` (High when credentials are allowed), version disclosure in `Server`/`X-Powered-By`, and cookies missing `Secure`/`HttpOnly`/`SameSite`, using `SameSite=None` without `Secure`, or breaking `__Host-`/`__Secure-` prefix rules. To detect CORS reflection, a second website request carries the header `Origin: https://scopezero-cors-probe.invalid` and is used only for the CORS checks; status and all other header checks use a baseline request without `Origin`, so CORS middleware that rejects foreign origins cannot replace the normal response with an error page. These checks are basic signals, not proof that a system is secure or vulnerable. Missing headers may be appropriate for some services, so review evidence in context.

CSP script element and attribute checks use `script-src-elem` and `script-src-attr` respectively, falling back to `script-src` and then `default-src`. The `unsafe-eval` check uses `script-src` or its `default-src` fallback. Checks combine all enforcing CSP policies, including comma-separated policies; report-only policies do not restrict the response.

Scopes and up to 500 results are saved locally in `assessments.json` under the ScopeZero user settings folder. Type a saved assessment's name and choose **Load saved** to restore its targets and ports; you must confirm authorization again before running. Choose **Compare previous** to see findings that appeared or disappeared. **Export JSON** or **Export HTML** saves the latest result to the path in **Report file**. Reports can contain internal host names and findings; store and share them carefully.

### Intercepting proxy

1. Press **CA info / install help**. A local root CA is generated in the user config directory (`ScopeZero/proxy-ca`), named `ScopeZero Debug Proxy CA - REMOVE WHEN DONE`. Leaf certificates it issues are named `... O=ScopeZero Debug Proxy (generated)` and last 7 days.
2. Install the CA where the client you are testing trusts it, using the commands shown (Windows, Debian/Ubuntu, RHEL, or per-process options such as `curl --cacert` and `NODE_EXTRA_CA_CERTS`).
3. **Start proxy**, then point the client at `127.0.0.1:8888` (for example `HTTPS_PROXY=http://127.0.0.1:8888`).
4. Captured flows are listed live; enter a number in **Flow #** and press **Show flow** for headers and the decoded body (gzip/deflate/br, JSON pretty-printed).
   - **Capture filters** (applied on Start): *Only hosts* and *Ignore hosts* take comma-separated patterns such as `api.corp.com, *.corp.com` (`*.corp.com` does not match `corp.com`). Hosts that don't qualify are tunnelled untouched: not decrypted, not recorded, and no certificate or pinning problems.
   - **View filters** (press **Apply filter**): *Search* (URL, headers, decoded bodies), *Status* (`4xx,5xx,404,err`), *Content type* (`json,xml`). Filters are saved in the settings file and restored on the next run.
5. Press **Passive scan** to check the flows matching the current view filter (see below). **Show flow** also lists the issues for that flow.
6. When finished, remove the CA from the trust store (commands in the same screen), then press **Delete CA files** to destroy the private key.

#### Passive scan

The passive scan analyzes traffic already captured and sends nothing. It decodes gzip/deflate/br bodies and scans up to 1 MB of each text response for:

| Check | Examples |
|---|---|
| Exposed secrets | AWS access key IDs, private keys, GitHub, Slack and Stripe live tokens, Google API keys in response headers or bodies (`Set-Cookie` is ignored) |
| Credentials in URLs | `access_token`, `api_key`, `password`, `session` and similar query parameters, and JSON Web Tokens in the URL |
| Error disclosure | .NET/Java stack traces (including inside JSON), Python tracebacks, PHP errors and database error messages |
| Cacheable authenticated responses | Successful JSON/HTML/XML/text responses to requests with `Authorization` or `Cookie` whose `Cache-Control` has neither `private` nor `no-store` |
| Mixed content | HTTPS pages loading scripts, stylesheets, frames, forms or objects (Medium) or media (Low) over HTTP |

Secret values are masked in the output (the first four characters and the length). Findings are hints for review, not confirmed vulnerabilities. Additional checks can be added by implementing `IFlowCheck` and registering it in `PassiveScanRegistration`.

#### Rewrite rules

Press **Rules file** to create `proxy-rules.json` (in the ScopeZero config directory) with commented-out examples (nothing is active until you uncomment a rule), edit it, then press **Reload rules** (also applied automatically on Start). Rules apply only to captured hosts, never to tunnelled ones. Flows changed by a rule are marked `*` in the list, and the detail view lists each applied action. Mocked responses carry an `X-ScopeZero-Mock` header. Invalid rules are skipped and reported.

```json
{ "rules": [
  { "name": "Add test token", "match": { "host": "api.corp.com", "path": "/v1/*", "method": "GET,POST" },
    "actions": [ { "type": "setRequestHeader", "name": "Authorization", "value": "Bearer TEST" } ] },
  { "name": "Flag 5xx", "match": { "status": "5xx" }, "actions": [ { "type": "tag", "value": "server error" } ] }
] }
```

| Phase | Actions |
|---|---|
| Request | `setRequestHeader{name,value}`, `removeRequestHeader{name}`, `replaceRequestBody{find,replace}`, `redirectHost{host[:port]}`, `mockResponse{status,body,contentType}`, `delay{ms}`, `drop` |
| Response | `setResponseHeader`, `removeResponseHeader`, `replaceResponseBody{find,replace}`, `setStatus{status}`, `delayResponse{ms}` |
| Any | `tag{value}` |

`match` fields (all optional, all must match): `host` and `path` use `*` wildcards; `method` and `status` take lists (`POST,PUT`, `4xx,503`). A rule with `status` may only use response actions and `tag`. Body replacement is plain text on UTF-8 bodies (gzip/deflate/br are decoded first and the `Content-Encoding` header is removed). `redirectHost` changes the target and the `Host` header follows it. Python scripting for logic that rules can't express is planned as a later step.
Limits: listens on loopback unless you set **Listen address**; HTTP/1.1 only; bodies are buffered (no streaming or WebSocket); apps with certificate pinning will refuse the certificate (shown as a failed CONNECT). Captured traffic may contain credentials and lives in memory only.

#### MITM mode (reverse proxy)

For clients that ignore proxy settings (for example a desktop client talking to its own server), put the tool *in front of the server*:

1. Set **Forward to** to the real server, e.g. `https://192.168.1.10:55752` (TLS is terminated here and re-established to the server) or `http://host:port`.
2. Set **Listen port** to a free port. If the client and server share a machine, either move the real server to another port or point the client at the tool's port. Set **Listen address** to `0.0.0.0` to accept clients from other machines (restrict with a firewall: anyone who can reach the port can send traffic to the forward target).
3. Set **Trust server cert** to `yes` if the real server uses a self-signed or private certificate.
4. Install the CA on the client machine, **Start proxy**, then configure the client to connect to the tool's address and port instead of the server.

Only HTTP/1.1 is decoded. Binary protocols, HTTP/2 and gRPC are reported as a `RAW` flow and a failed TLS handshake as a `TLS` flow; neither is decoded. Absolute-form request targets are rejected so the listener cannot be used as an open proxy.

Long-running tools stop with the Stop button or when you switch tools.

### Plugins

Plugins are compiled .NET class libraries that extend the proxy. They can modify, mock or drop requests (`IRequestHook`), modify responses (`IResponseHook`), and render bodies in the flow detail view (`IBodyDecoder`). A plugin references only `src/ScopeZero.Plugins.Abstractions` and implements these interfaces in public classes with a parameterless constructor. `samples/RequestSigning` is a working example (HMAC request signing plus a form-body decoder).

1. Publish the plugin: `dotnet publish samples/RequestSigning -c Release -o RequestSigning`.
2. Copy that folder into the plugin folder shown on the **Plugins** screen (`ScopeZero/plugins/` in your config directory) so you have `plugins/RequestSigning/RequestSigning.dll`. The folder name must equal the main DLL name.
3. Open **Plugins**, review the entry, and press **Allow** with its number. Allow stores the SHA-256 of every file in the folder (except `.pdb`) in `plugins/allowed-plugins.json`.
4. Start the proxy. Flows touched by a plugin are marked `*` and list the plugin in the detail view.

Safety: plugins are **not sandboxed** and run with your full user rights, including access to all decrypted traffic. Nothing loads unless you approved it; if any file in the folder changes, the plugin is refused until you press Allow again (a plugin changed while ScopeZero is running requires a restart). A plugin that throws three times is disabled, and its errors are shown on the flow and on the Plugins screen. Plugins only apply to captured hosts. Hooks run synchronously inside the proxy, so keep them fast. A plugin built for a different contract major version is refused. The sample reads `SCOPEZERO_SIGNING_KEY` (and optionally `SCOPEZERO_SIGNING_HOST`) from the environment and does nothing without the key.

#### Writing your own plugin

**1. Create the project.** A class library targeting `net10.0` that references only the contracts project. `Private="false"` stops the contracts DLL being copied into your output, because ScopeZero supplies its own copy.

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="..\..\src\ScopeZero.Plugins.Abstractions\ScopeZero.Plugins.Abstractions.csproj" Private="false" />
  </ItemGroup>
</Project>
```

Outside this repo, build `ScopeZero.Plugins.Abstractions` and reference its DLL instead. The assembly name must stay `ScopeZero.Plugins.Abstractions`.

**2. Write the plugin class.** Public, non-abstract, with a public parameterless constructor, implementing one or more interfaces. `Name` and `Description` are shown on the Plugins screen. One DLL may contain several plugin classes.

| Interface | Method | Use |
|---|---|---|
| `IRequestHook` | `RequestOutcome OnRequest(MutableRequest)` | Change the request, or return `RequestOutcome.MockWith(...)` / `RequestOutcome.DropConnection()`. Otherwise return `RequestOutcome.Continue`. |
| `IResponseHook` | `void OnResponse(MutableRequest, MutableResponse)` | Change the response before the client sees it. |
| `IBodyDecoder` | `string? TryDecode(DecoderInput)` | Return readable text for a body, or `null` if it is not yours. Bodies arrive decompressed; check `input.ContentType`. |

```csharp
using ScopeZero.Plugins;

namespace MyPlugin;

public sealed class AddTraceId : IRequestHook
{
    public string Name => "Trace id";
    public string Description => "Adds X-Trace-Id to every captured request.";

    public RequestOutcome OnRequest(MutableRequest request)
    {
        request.SetHeader("X-Trace-Id", Guid.NewGuid().ToString("N"));
        return RequestOutcome.Continue;
    }
}
```

**3. Build and install.** Run `dotnet publish MyPlugin -c Release -o MyPlugin`, then copy the whole output folder into the plugin folder shown on the **Plugins** screen so you have `plugins/MyPlugin/MyPlugin.dll`. The folder name must equal the main DLL name; include any extra DLLs your plugin needs.

**4. Approve it.** Open **Plugins** and press **Refresh**; the plugin shows as `NOT ALLOWED` with its SHA-256. Review the code, enter its number in **Plugin #** and press **Allow**. Then start the proxy; flows a plugin changed are marked `*`.

Notes for development:

- After every rebuild the hash changes, so the plugin shows `CHANGED SINCE APPROVED` until you press **Allow** again. If it was already loaded in a running ScopeZero, restart ScopeZero as well.
- Plugins run after the rewrite rules and only on captured hosts.
- An exception in a hook is caught and shown on the flow and on the Plugins screen; after three errors the plugin is disabled.
- Hooks run synchronously inside the proxy, so keep them fast.
- A plugin built for a different contracts major version is refused with a message.
- To debug, attach your IDE to the running `scopezero` process and set breakpoints in the plugin.
- Plugins are not sandboxed: only press **Allow** for code you wrote or reviewed.

## Layout

Code is organised per feature: `src/ScopeZero.App/Features/<Name>/` holds the service (testable logic) and the view (UI). `src/ScopeZero.Core` holds shared helpers. To add a feature, subclass `FeatureView` and add it to the list in `Program.cs`.

## Responsible use

Only scan or probe systems you own or are authorised to test.
