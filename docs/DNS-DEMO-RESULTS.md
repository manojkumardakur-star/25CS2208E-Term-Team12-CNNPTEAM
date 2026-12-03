# DNS Lab Demo Results

Tested code commit: `d7e0306706f87b288b33d71c1a48ac842631226e`

The observations below came from real local DNS replies. Successful A records had a TTL of 5 seconds.

| Scenario | Observed DNS answers | Result |
| --- | --- | --- |
| Three healthy origins, UDP | 127.0.0.2, 127.0.0.3, 127.0.0.4 | PASS |
| Origin 02 unavailable, UDP | 127.0.0.2, 127.0.0.4, 127.0.0.2, 127.0.0.4 | PASS |
| Origin 02 restored, TCP | 127.0.0.2, 127.0.0.3, 127.0.0.4 | PASS |
| All origins unavailable, UDP | SERVFAIL, empty answer | PASS |
