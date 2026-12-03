# Changelog

## Unreleased

- Added a root quick start, architecture overview, operations guide, and release checklist.
- Closed HTTP error response handles after failed origin health probes.
- Extended Windows and Linux CI to cover documentation-only pushes.

## v1.0.0 release candidate

- Flask dashboard, API, and simulated origin services.
- dnslib A-record handling over UDP and TCP.
- Health-based round robin, origin failure exclusion and recovery, and
  SERVFAIL when every origin is unavailable.
- Dashboard polling controls, HTTP API rate limits, and a verified demo report.
