# Proof D results (N8N-005-R5)

## Runtime result

The final disposable Proof D run completed with **80/80 checks passing** and
exit code **0**. Required persistence scans found no test-key matches:

- Execution data: 15 rows scanned; `matches=false`.
- Four n8n execution-related tables: 34 rows total; `matches=false`.
- Seven service logs: 1,479 lines scanned; `matches=false`.

Header capture passed: Host, Content-Type, and Accept were present; exactly one
Content-Length was present as transport framing; no other header names were
captured. The gateway stripped the workflow key, authorization, cookie, proxy
authorization, forwarded, and injected headers before n8n ingress.

The run confirmed synchronous W1 `responseNode` behavior and asynchronous W2
`onReceived` behavior. Synthetic success, invalid-event, error, retry, and
wait/resume scenarios passed. Timeout and restart recovery checks passed, and
the proof project was cleaned up after the run.

Independent Reviewer assessment approved the disposable Proof D result. This
approval applies only to the disposable proof environment; it does not approve
production deployment or cutover. No secrets, raw logs, execution rows, or
response bodies are recorded here.
