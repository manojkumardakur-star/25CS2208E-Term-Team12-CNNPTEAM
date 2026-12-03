# Operations and deployment design

## Local lab

Use the [quick start](../README.md#run-on-windows) to install and start the
service. Confirm that the dashboard loads, three origins become healthy, and
one UDP and one TCP lookup succeed. Stop the Python process with Ctrl+C.

If Windows rejects a DNS bind, try `--dns 53053` and use the same port with
manual queries. If the dashboard port is busy, use `--web 8180` and open
`http://127.0.0.1:8180/`. If an origin port is busy, choose another
`--origin` port. Use the dashboard startup output to confirm the actual ports.

The current lab binds to loopback, stores health and event history in memory,
and serves the demo A record for `service.test`. A restart clears runtime
state. The Flask apps use Werkzeug for the local HTTP listeners.

## Production deployment design

The following describes a future deployment. Validate each part before public exposure.

| Component | Required deployment work |
| --- | --- |
| Authoritative DNS | Use a production authoritative DNS service with the required zone records and delegation. Validate external UDP and TCP queries from independent clients. |
| Dashboard and API | Serve Flask behind a production WSGI server with HTTPS, authenticated operator actions, and restricted administrative access. |
| Origins and monitoring | Deploy origins separately and probe them over the intended network. Define readiness, probe thresholds, and expected behavior during monitor failure. |
| Routing state | Define ownership of health and routing decisions across instances. Test restart, replica loss, and recovery so instances agree on eligible origins. |
| Operations | Add monitoring for DNS latency and errors, origin transitions, and observer health. Document alert ownership and rollback for configuration and software. |

Before onboarding a real domain, verify delegation, TTL behavior, failure
exclusion, recovery, and rollback from an external vantage point. Publish
measured results for the actual environment.
