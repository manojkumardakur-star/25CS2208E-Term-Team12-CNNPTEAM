# DNS-Based Load Distribution and Server Availability Monitoring

Computer Networks · Team 12 · Local demonstration

## What this project solves

With one backend, an outage affects all new lookups. This lab publishes one IPv4 address per DNS query and rotates across origins that pass an HTTP health check. If an origin fails consecutive checks it is dropped from new DNS answers. It rejoins after consecutive successes. The dashboard exposes DNS answers, origin availability, probe timings and state changes.

The project uses Python 3.10+, dnslib, Flask, HTML, CSS, JavaScript, PowerShell and GitHub Actions. dnslib decodes and constructs DNS packets. Python sockets carry those packets over UDP and TCP. Flask serves the three HTTP origins, the dashboard and its API. A separate monitor probes each Flask origin using HTTP.

## Quick start in Windows PowerShell

From the Git repository root:

```powershell
Set-Location dns-lab
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe server.py
```

If you already ran the upgrade script, use the start command it printed. On Linux or macOS, use `python3 -m venv .venv` and `.venv/bin/python` for the remaining Python commands.

Open [the dashboard](http://127.0.0.1:8080/), wait for three green origins, then use **Query UDP** and **Query TCP**. Leave the service running. From the `dns-lab` directory in another PowerShell session:

```powershell
& .\.venv\Scripts\python.exe server.py --query
& .\.venv\Scripts\python.exe server.py --query --tcp
& .\.venv\Scripts\python.exe server.py --query --name absent.test
nslookup -port=5053 -type=A service.test 127.0.0.1
```

Port overrides are available. For example, start with `& .\.venv\Scripts\python.exe server.py --web 8180 --dns 5153 --origin 8190` and pass `--dns 5153` to manual query commands. All services bind to loopback addresses. The host must support binding three distinct loopback addresses. Press Ctrl+C to stop.

## Review demonstration

| Action | Expected result |
| --- | --- |
| Send three A queries | Each origin IP appears once in round-robin order |
| Pause Origin 02 | Its real HTTP origin returns 503. After two failed probes, new DNS replies omit its IP |
| Restore Origin 02 | Its HTTP origin returns 200. After two successful probes, responses include its IP again |
| Pause all origins | Once all are unavailable, new DNS A queries receive SERVFAIL |
| Restore all origins | After confirmation by the monitor, successful answers resume |
| Ask for an unknown name under .test | NXDOMAIN |
| Ask for an AAAA record at service.test | NOERROR with no answer |

After a query, you can open the returned IP on port 8090 to see which actual HTTP origin answered. For example, [Origin 01](http://127.0.0.2:8090/). This step demonstrates the two separate network exchanges. A client can reuse a cached DNS answer for several HTTP requests.

```mermaid
flowchart TB
    Browser[Dashboard] --> API[Status and controls]
    API --> DNS[Local UDP and TCP DNS]
    Client[DNS client] --> DNS
    DNS --> State[Health state and rotation]
    Monitor[Health monitor] --> State
    Monitor --> Origins[Three HTTP origins]
    Client --> Origins
```

## Timing and limits

| Setting | Default | Behavior |
| --- | --- | --- |
| DNS TTL | 5 seconds | Time sent on each positive A response. DNS caches can retain previously returned answers within their cache policy |
| Health cycle | 2 seconds | Three concurrent HTTP probes with a 0.7-second socket timeout |
| Health threshold | 2 consecutive observations | Applies to startup, removal and recovery. An immediate HTTP status change usually takes roughly 2–4 seconds to confirm |
| Dashboard refresh | 3 seconds | One poll at a time, suspended in hidden tabs. Polling uses exponential backoff up to 30 seconds and honors a longer Retry-After |
| Status API | 60 requests per 60 seconds | Shared rolling budget across dashboard tabs |
| Action API | 12 requests per 60 seconds | Shared rolling budget across probes initiated by the dashboard lookup buttons and origin control actions. Automatic health probes and direct DNS queries have separate paths |
| Events | Last 30 changes | In-memory health transitions. Browser keeps the last five interactive lookups |

## Tests

```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The test allocates ephemeral ports and checks HTTP origins, DNS over UDP and TCP, round robin, TTL, A/AAAA behavior, malformed input, health transitions, all-down behavior, recovery, dashboard assets, action origin checks and both HTTP rate limits. GitHub Actions runs it on Windows and Linux. If local listeners cannot bind, check whether loopback aliases are supported, and inspect the error for address or port conflicts.

## Design boundaries and research

- **DNS distribution.** RFC 1035 specifies A record format, TTL and response codes. RFC 7766 covers DNS over TCP. This local lab implements a subset, accepting ordinary single-question packets and providing only the demo A record over both transports. It omits recursion, DNSSEC, delegation, full EDNS processing, SOA/NS service, and production negative caching. [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html) · [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html)
- **Test namespace and scope.** The reserved `.test` name and loopback addresses isolate the demo. This program should run on a local machine. The single process is a single point of failure, and all control and telemetry are ephemeral. [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606.html)
- **Health-based routing.** Cloudflare documents periodic endpoint probes and exclusion from rotation. Route 53 multivalue routing has a different answer policy and can return unhealthy records when all are unhealthy. This lab rotates one eligible A answer per query and returns SERVFAIL when the pool is unavailable. DNS selection counts do not imply equal HTTP request volumes, and already cached answers may still reach a paused origin. [Cloudflare monitors](https://developers.cloudflare.com/load-balancing/monitors/) · [AWS multivalue routing](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-multivalue.html)
- **Browser polling.** The app uses the visibility event to pause automatic status requests while hidden. HTTP 429 conveys throttling and the response includes a delay before retry. [MDN Page Visibility API](https://developer.mozilla.org/en-US/docs/Web/API/Page_Visibility_API) · [MDN Retry-After](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Retry-After)
- **Git workflow.** The installer validates native command exit codes, clones over HTTPS, creates a feature branch, stages its explicit paths, and performs a regular push. Git Credential Manager can handle interactive sign-in. [Microsoft PowerShell automatic variables](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_automatic_variables) · [GitHub remote repositories](https://docs.github.com/en/get-started/git-basics/about-remote-repositories)

## Repository paths

```text
.github/workflows/dns-lab.yml   Windows and Linux integration tests
dns-lab/README.md               Setup, architecture and review guide
dns-lab/server.py               DNS listeners, Flask apps, and health monitor
dns-lab/requirements.txt        Python dependencies
dns-lab/web/                    Dashboard HTML, CSS and JavaScript
dns-lab/tests/test_lab.py        End-to-end network and API tests
```
