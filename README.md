# DNS-Based Load Distribution and Server Availability Monitoring

Computer Networks and Network Programming | Team 12

A local lab that shows how DNS round robin and health checks work together. The
DNS listener returns one healthy IPv4 origin per lookup for `service.test`.
Three Flask origins provide real HTTP responses. When an origin fails two
consecutive probes, new DNS answers omit it. Two successful probes restore it.

## Architecture

```mermaid
flowchart LR
    Client[DNS client] --> DNS["DNS listener (UDP/TCP)"]
    DNS --> State[Health and rotation]
    Monitor[HTTP monitor] --> State
    Monitor --> Origins[Three Flask origins]
    Dashboard[Flask dashboard] --> State
    Dashboard --> DNS
```

The backend uses Python sockets for DNS transport, dnslib for DNS messages,
Flask and Werkzeug for local HTTP serving, and `urllib.request` for health
probes. The dashboard uses HTML, CSS, and JavaScript.

## Run on Windows

From a fresh PowerShell session:

```powershell
git clone https://github.com/manojkumardakur-star/25CS2208E-Term-Team12-CNNPTEAM.git
Set-Location .\25CS2208E-Term-Team12-CNNPTEAM\dns-lab
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
& .\.venv\Scripts\python.exe server.py
```

Python 3.12 is the version exercised in the Windows and Linux CI matrix. Open
the dashboard at [127.0.0.1:8080](http://127.0.0.1:8080/). Press Ctrl+C in the
server terminal to stop the lab.

On Linux or macOS, from `dns-lab/`, run `python3 -m venv .venv` and use
`.venv/bin/python` in place of `.\.venv\Scripts\python.exe`.

## Demonstrate DNS failover

1. Wait for three healthy origins. Click **Query UDP** three times and observe
   `127.0.0.2`, `127.0.0.3`, and `127.0.0.4`.
2. Pause Origin 02. Wait for **Unavailable**, then query again. New DNS answers
   omit `127.0.0.3`.
3. Restore Origin 02 and wait for **Healthy**. Query over TCP three times to
   observe its return.
4. Pause all origins, wait for them to become unavailable, and query again.
   The reply is `SERVFAIL` with no A record. Restore all three afterward.

A resolver can reuse a cached DNS answer across multiple HTTP requests.
The dashboard's DNS answer counts therefore measure DNS selections. Cached
answers can still point to a recently failed origin until they expire.

## Defaults

| Feature | Default |
| --- | --- |
| Dashboard | `127.0.0.1:8080` |
| DNS listener | `127.0.0.1:5053`, UDP and TCP |
| HTTP origins | `127.0.0.2` through `127.0.0.4`, port `8090` |
| DNS TTL | 5 seconds |
| Health checks | Every 2 seconds, 0.7-second socket timeout, two matching probes |
| Dashboard refresh | Every 3 seconds while the tab is visible |
| HTTP API limits | 60 status requests and 12 actions per 60 seconds |

Use `--web`, `--dns`, or `--origin` to select alternate ports.
Manual queries must use the same `--dns` port as the listener.
The [detailed lab guide](dns-lab/README.md) lists query and troubleshooting commands.

## Project files

| Path | Purpose |
| --- | --- |
| `dns-lab/server.py` | DNS listeners, HTTP origins, dashboard API, and monitoring |
| `dns-lab/requirements.txt` | Python dependencies |
| `dns-lab/web/` | Dashboard assets |
| `dns-lab/tests/` | End-to-end network and dashboard verification |
| `.github/workflows/dns-lab.yml` | Windows and Linux CI |

- [Detailed lab guide](dns-lab/README.md)
- [Measured DNS demo results](docs/DNS-DEMO-RESULTS.md)
- [Operations and deployment design](docs/OPERATIONS.md)
- [Release checklist](docs/RELEASE-CHECKLIST.md)
- [Changelog](CHANGELOG.md)
- [Project report PDF](docs/CDIS%20Project%20Abstract%20Format%20%282%29%20%281%29.pdf)
- [GitHub Actions](https://github.com/manojkumardakur-star/25CS2208E-Term-Team12-CNNPTEAM/actions)

The release target is a loopback-only educational lab. The operations guide
documents the work required before deploying a public service.
