import type { IncidentFixture } from '../types/incident.ts';

/**
 * Five realistic incident log fixtures covering all supported formats and scenarios:
 * 1. DB Timeouts & Python Traceback (payments-api)
 * 2. Nginx Reverse Proxy & Upstream Failures (nginx-edge)
 * 3. Python Tracebacks & Unstamped Worker OOM (billing-worker)
 * 4. Java Spring Boot / Logback IllegalArgumentException (orders-service)
 * 5. Multi-Service Cascading Failure with Shared Request/Trace IDs (multi-service)
 *
 * All credentials, tokens, emails, and internal IPs are synthetic decoys
 * so redaction can be demonstrated safely in a public repository.
 */

function buildPaymentsDbTimeoutLogs(): string {
  const lines: string[] = [
    '2026-12-02 10:13:48 INFO [payments-api] release=v2.19.4 deployed by release-bot@example.com (migration: add_ledger_audit_join)',
    '2026-12-02 10:13:55 INFO [payments-api] GET /health 200 latency=11ms db_pool_active=14/50',
    '2026-12-02 10:14:01 WARN [payments-api] Slow query detected after deploy: SELECT * FROM payments JOIN ledger_audit took 19400ms (missing index on ledger_audit.payment_id)',
    '2026-12-02 10:14:03 ERROR db timeout after 30s service=payments-api dsn=postgres://svc_pay:demo_db_pass_01@10.42.8.19:5432/payments pool_active=50/50 waiting=18',
    '2026-12-02 10:14:05 ERROR db timeout after 30s service=payments-api pool_active=50/50 waiting=24 req_8812a01',
  ];

  for (let i = 0; i < 38; i++) {
    const sec = String(6 + Math.floor(i / 2)).padStart(2, '0');
    lines.push(
      `2026-12-02 10:14:${sec} ERROR db timeout after 30s service=payments-api pool_active=50/50 waiting=${25 + i} req_${8813 + i}a02`
    );
  }

  lines.push(
    '2026-12-02 10:14:09 WARN retry 3 of 3 payments-api endpoint=http://payments-core.internal:8080/charge Authorization: Bearer demo_session_token_99182',
    '2026-12-02 10:14:14 WARN Slow query detected after deploy: SELECT * FROM payments JOIN ledger_audit took 28900ms lock_wait=true'
  );

  for (let i = 0; i < 24; i++) {
    const sec = String(15 + Math.floor(i / 2)).padStart(2, '0');
    lines.push(
      `2026-12-02 10:14:${sec} WARN retry 3 of 3 payments-api upstream_latency=${30010 + i * 12}ms req_${9100 + i}b04`
    );
  }

  lines.push(
    '2026-12-02 10:15:12 ERROR checkout 500 response service=payments-api api_key=demo_checkout_key_4412 customer=buyer@example.com',
    'Traceback (most recent call last):',
    '  File "app.py", line 88, in charge',
    '    conn = db_pool.acquire(timeout=30)',
    '  File "/usr/local/lib/python3.12/site-packages/psycopg_pool/pool.py", line 412, in acquire',
    '    raise PoolTimeout("couldn\'t get a connection after 30.00 sec (pool size=50 exhausted)")',
    'psycopg_pool.PoolTimeout: couldn\'t get a connection after 30.00 sec (pool size=50 exhausted)'
  );

  for (let i = 0; i < 22; i++) {
    const sec = String(13 + Math.floor(i / 2)).padStart(2, '0');
    lines.push(
      `2026-12-02 10:15:${sec} ERROR checkout 500 response service=payments-api upstream=db_pool_exhausted req_${9500 + i}c09`
    );
  }

  lines.push(
    '2026-12-02 10:15:48 CRITICAL [payments-api] Database connection pool exhausted (50/50 active, 112 queued); checkout error rate reached 89.4%'
  );

  return lines.join('\n');
}

function buildNginxUpstreamLogs(): string {
  const lines: string[] = [
    '2026-12-02 11:02:01 INFO [nginx-edge] Reloaded nginx.conf worker_processes=4 worker_connections=1024 operator=sre@example.com',
    '2026-12-02 11:02:10 INFO [nginx-edge] 200 GET /api/catalog upstream=http://catalog-svc.internal:8080 rt=0.018s',
    '2026-12-02 11:02:18 WARN [nginx-edge] 1024 worker_connections are not enough while connecting to upstream, client: 192.168.40.12, upstream: "http://10.14.2.88:8080/api/orders"',
  ];

  for (let i = 0; i < 34; i++) {
    const sec = String(19 + Math.floor(i / 2)).padStart(2, '0');
    lines.push(
      `2026-12-02 11:02:${sec} WARN [nginx-edge] 1024 worker_connections are not enough while connecting to upstream, client: 192.168.40.${13 + (i % 40)}, server: api.shop.local`
    );
  }

  lines.push(
    '2026-12-02 11:02:41 ERROR [nginx-edge] upstream timed out (110: Connection timed out) while reading response header from upstream, upstream: "http://10.14.2.88:8080/api/orders", proxy_read_timeout=5s',
    '2026-12-02 11:02:43 ERROR [nginx-edge] 504 Gateway Time-out POST /api/orders upstream_response_time=5.002s Authorization: Bearer demo_edge_bearer_7731'
  );

  for (let i = 0; i < 30; i++) {
    const sec = String(44 + Math.floor(i / 3)).padStart(2, '0');
    lines.push(
      `2026-12-02 11:02:${sec} ERROR [nginx-edge] upstream timed out (110: Connection timed out) while reading response header from upstream, request: "POST /api/orders HTTP/1.1" status=504 req_${4400 + i}nx`
    );
  }

  lines.push(
    '2026-12-02 11:03:02 ERROR [nginx-edge] connect() failed (111: Connection refused) while connecting to upstream, upstream: "http://10.14.2.88:8080/api/orders" (keepalive pool reset)',
    '2026-12-02 11:03:05 CRITICAL [nginx-edge] 502 Bad Gateway burst: no live upstreams while connecting to upstream orders_backend (all 3 upstream peers marked down)'
  );

  for (let i = 0; i < 18; i++) {
    const sec = String(6 + i).padStart(2, '0');
    lines.push(
      `2026-12-02 11:03:${sec} CRITICAL [nginx-edge] 502 Bad Gateway no live upstreams while connecting to upstream orders_backend req_${6100 + i}nx`
    );
  }

  return lines.join('\n');
}

function buildPythonTracebackWorkerLogs(): string {
  const lines: string[] = [
    '{"timestamp":"2026-12-02T14:20:01Z","level":"INFO","service":"billing-worker","message":"Started invoice batch job_8812 owner=billing-ops@example.com"}',
    'WARN [billing-worker] Missing webhook schema version on payload batch_991; skipping strict validation',
    '{"broken_stderr_fragment": "truncated json line without closing brace',
    'ERROR [billing-worker] Unhandled exception in invoice_runner.py while processing customer=user42@example.com api_key=demo_billing_key_2091',
    'Traceback (most recent call last):',
    '  File "/app/worker/invoice_runner.py", line 142, in process_batch',
    '    total = compute_tax(payload["tax_profile"]["region_code"])',
    'TypeError: \'NoneType\' object is not subscriptable (payload["tax_profile"] is None)',
  ];

  for (let i = 0; i < 20; i++) {
    lines.push(
      `2026-12-02 14:20:${String(10 + i).padStart(2, '0')} ERROR [billing-worker] Failed to process invoice inv_${7000 + i}: TypeError 'NoneType' object is not subscriptable in compute_tax`
    );
  }

  lines.push(
    'WARN [billing-worker] Retry queue accumulating full PDF blobs in RAM (cache_entries=4800, rss=3.6GB / 4.0GB limit) endpoint=http://pdf-render.internal:9000',
    'WARN [billing-worker] Retry queue accumulating full PDF blobs in RAM (cache_entries=5400, rss=3.9GB / 4.0GB limit)',
    'ERROR [billing-worker] Failed to allocate PDF buffer password=demo_worker_pass_99',
    'Traceback (most recent call last):',
    '  File "/app/worker/pdf_cache.py", line 64, in append_failed_job',
    '    self._in_memory_blobs.append(raw_pdf_bytes)',
    'MemoryError: Unable to allocate 24.0 MiB for failed invoice blob buffer (RSS 4094MB / 4096MB)',
    '2026-12-02 14:21:08 CRITICAL [kubelet] Pod billing-worker-6c8f9-kp21x terminated reason=OOMKilled exit code 137 node=10.90.3.14',
    '2026-12-02 14:21:19 CRITICAL [kubelet] Pod billing-worker-6c8f9-kp21x CrashLoopBackOff restart_count=6'
  );

  return lines.join('\n');
}

function buildJavaIllegalArgumentLogs(): string {
  const lines: string[] = [
    '2026-12-02 15:10:01,104 INFO [orders-service] pid=4821 [main] com.shop.orders.OrdersApplication : Started OrdersApplication v3.4.2 host=orders-pod-02',
    '2026-12-02 15:10:03,890 WARN [orders-service] pid=4821 [http-nio-8080-exec-7] com.shop.orders.PricingValidator : Received negative or zero discount tier from promo-feed v2 client_ip=10.24.6.14',
    '2026-12-02 15:10:04,318 ERROR [orders-service] pid=4821 [http-nio-8080-exec-7] POST /api/v2/orders status=400 request_id=req_java01 trace_id=trace_java88 com.shop.orders.OrderController : Unhandled java.lang.IllegalArgumentException: Order quantity must be positive (received quantity=-3, sku=SKU-991) api_key=demo_orders_key_5512',
    'java.lang.IllegalArgumentException: Order quantity must be positive (received quantity=-3)',
    '  at com.shop.orders.OrderValidator.validateQuantity(OrderValidator.java:47)',
    '  at com.shop.orders.OrderService.createOrder(OrderService.java:112)',
    '  at com.shop.orders.OrderController.submitOrder(OrderController.java:64)',
    'Caused by: java.lang.IllegalArgumentException: negative integer parsed from promo cart payload',
    '  at com.shop.orders.CartMapper.toOrderRequest(CartMapper.java:89)',
  ];

  for (let i = 0; i < 26; i++) {
    const sec = String(5 + Math.floor(i / 2)).padStart(2, '0');
    const ms = String(100 + i * 27).padStart(3, '0');
    lines.push(
      `2026-12-02 15:10:${sec},${ms} ERROR [orders-service] pid=4821 [http-nio-8080-exec-${(i % 8) + 1}] POST /api/v2/orders status=400 request_id=req_java${10 + i} com.shop.orders.OrderController : Unhandled java.lang.IllegalArgumentException: Order quantity must be positive`
    );
  }

  lines.push(
    '2026-12-02 15:10:25,771 ERROR [orders-service] pid=4821 [http-nio-8080-exec-4] POST /api/v2/orders status=500 request_id=req_java99 com.shop.orders.OrderController : Fallback serializer threw NullPointerException on null errorBody',
    'java.lang.NullPointerException: Cannot invoke "ErrorBody.getCode()" because "errorBody" is null',
    '  at com.shop.orders.GlobalExceptionHandler.formatError(GlobalExceptionHandler.java:33)'
  );

  return lines.join('\n');
}

function buildMultiServiceCascadeLogs(): string {
  const lines: string[] = [
    '10.20.1.5 - - [02/Dec/2026:16:04:10 +0000] "POST /api/v2/checkout HTTP/1.1" 200 412 "-" "ShopApp/4.1" request_id=req_90400a trace_id=trace_77bc00',
    '2026-12-02 16:04:11.210 UTC [4821] [postgres-db] WARN deadlock detected while updating inventory_locks for sku=SKU-4402 request_id=req_90421a trace_id=trace_77bc12',
    '2026-12-02 16:04:12.405 UTC [4821] [postgres-db] ERROR lock_wait timeout exceeded (10000ms) on table inventory_locks; canceling statement request_id=req_90421a trace_id=trace_77bc12',
    '2026-12-02 16:04:12,422 ERROR [orders-service] pid=5102 [http-nio-8080-exec-3] POST /api/v2/checkout status=503 request_id=req_90421a trace_id=trace_77bc12 org.postgresql.util.PSQLException: ERROR: canceling statement due to lock timeout on inventory_locks',
    '2026-12-02 16:04:12.450Z WARN [api-gateway] POST /api/v2/checkout upstream=http://10.14.2.88:8080 status=503 upstream_response_time=10.04s retry_attempt=2 request_id=req_90421a trace_id=trace_77bc12 Authorization: Bearer demo_gw_token_8841',
    '10.20.1.9 - - [02/Dec/2026:16:04:17 +0000] "POST /api/v2/checkout HTTP/1.1" 504 167 "-" "ShopApp/4.1" request_id=req_90421a trace_id=trace_77bc12',
  ];

  for (let i = 0; i < 16; i++) {
    const sec = String(18 + i).padStart(2, '0');
    const reqId = `req_905${String(i).padStart(2, '0')}b`;
    const traceId = `trace_77bd${String(i).padStart(2, '0')}`;
    lines.push(
      `2026-12-02 16:04:${sec}.120 UTC [4821] [postgres-db] ERROR lock_wait timeout exceeded (10000ms) on table inventory_locks; canceling statement request_id=${reqId} trace_id=${traceId}`,
      `2026-12-02 16:04:${sec},145 ERROR [orders-service] pid=5102 [http-nio-8080-exec-5] POST /api/v2/checkout status=503 request_id=${reqId} trace_id=${traceId} org.postgresql.util.PSQLException: ERROR: canceling statement due to lock timeout on inventory_locks`,
      `10.20.1.${10 + i} - - [02/Dec/2026:16:04:${sec} +0000] "POST /api/v2/checkout HTTP/1.1" 504 167 "-" "ShopApp/4.1" request_id=${reqId} trace_id=${traceId}`
    );
  }

  lines.push(
    '2026-12-02 16:04:36.010Z CRITICAL [api-gateway] Circuit breaker OPEN for upstream orders-service (5xx rate 74% over 30s) request_id=req_90515b trace_id=trace_77bd15'
  );

  return lines.join('\n');
}

function buildAuthJwtTraceCascadeLogs(): string {
  const lines: string[] = [
    '2026-12-02T18:05:10.012Z INFO [api-gateway] POST /api/v1/session/refresh status=200 user=u_48219 session_id=sess_auth901 traceId=9f8e7d6c5b4a request_id=req_auth001',
    '2026-12-02T18:05:12.140Z WARN [auth-service] JWT expired at 2026-12-02 18:04:50 (exp=1796234690) user=u_48219 session_id=sess_auth901 traceId=9f8e7d6c5b4a request_id=req_auth002 token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1XzQ4MjE5In0.demoSig9988',
    '2026-12-02T18:05:12.310Z WARN [auth-service] Token nbf claim rejected due to clock skew (nbf=2026-12-02 18:06:00, server_time=2026-12-02T18:05:12.310Z) user=u_48219 traceId=9f8e7d6c5b4a',
    '2026-12-02T18:05:12.480Z ERROR [session-store] Refresh token lookup failed: key expired in redis cluster user=u_48219 session_id=sess_auth901 traceId=9f8e7d6c5b4a refresh_token=rt_live_demo_secret_88412',
    '2026-12-02T18:05:12.515Z ERROR [auth-service] POST /api/v1/session/refresh status=401 Failed token refresh for user=u_48219 session_id=sess_auth901 traceId=9f8e7d6c5b4a request_id=req_auth002',
    '2026-12-02T18:05:12.540Z ERROR [api-gateway] POST /api/v1/session/refresh status=401 Upstream auth-service rejected token refresh user=u_48219 traceId=9f8e7d6c5b4a request_id=req_auth002',
  ];

  for (let i = 0; i < 14; i++) {
    const sec = String(13 + i).padStart(2, '0');
    lines.push(
      `2026-12-02T18:05:${sec}.200Z ERROR [auth-service] POST /api/v1/session/refresh status=401 Failed token refresh for user=u_48219 session_id=sess_auth901 traceId=9f8e7d6c5b4a request_id=req_auth${10 + i}`
    );
  }

  return lines.join('\n');
}

export const INCIDENT_FIXTURES: IncidentFixture[] = [
  {
    id: 'payments-db-timeout',
    name: 'DB Timeouts & Checkout 500 (payments-api)',
    service: 'payments-api',
    timeWindow: 'last 1 hour',
    scenarioSummary:
      'Slow post-deploy SQL join exhausts the 50-connection DB pool, causing 30s DB timeouts, retry storms, and Python PoolTimeout checkout 500s.',
    rawLogs: buildPaymentsDbTimeoutLogs(),
    plantedRootCauses: [
      {
        id: 'rc-db-pool',
        label: 'Database connection pool exhausted (50/50 active)',
        description:
          'All 50 PostgreSQL pool connections are held until 30s PoolTimeout in app.py charge(), triggering checkout 500 responses.',
        matchTerms: ['pool', 'exhausted', 'connection', 'pooltimeout', 'timeout', '50', 'database'],
        minimumTermMatches: 2,
      },
      {
        id: 'rc-slow-query-deploy',
        label: 'Slow query after the last deploy (missing index on ledger_audit)',
        description:
          'Release v2.19.4 introduced an unindexed JOIN on ledger_audit.payment_id taking 19–29s per query and locking pool slots.',
        matchTerms: ['slow query', 'deploy', 'index', 'ledger_audit', 'v2.19.4', 'join', 'migration'],
        minimumTermMatches: 2,
      },
    ],
  },
  {
    id: 'nginx-upstream-storm',
    name: 'Nginx 502/504 Upstream Storm (nginx-edge)',
    service: 'nginx-edge',
    timeWindow: 'last 15 minutes',
    scenarioSummary:
      'Nginx reverse proxy hits the 1024 worker_connections ceiling and aggressive 5s proxy_read_timeout, cascading into 504 timeouts and 502 no live upstreams.',
    rawLogs: buildNginxUpstreamLogs(),
    plantedRootCauses: [
      {
        id: 'rc-nginx-worker-conn',
        label: 'Nginx worker_connections limit exhausted (1024 cap)',
        description:
          'Nginx workers saturate the configured 1024 worker_connections limit under load, dropping upstream handshakes.',
        matchTerms: ['worker_connections', '1024', 'nginx', 'worker', 'limit', 'connections'],
        minimumTermMatches: 2,
      },
      {
        id: 'rc-nginx-upstream-timeout',
        label: 'Upstream read timeout (5s) & backend peer collapse (504/502)',
        description:
          'Upstream orders_backend exceeds the 5s proxy_read_timeout (errno 110) and trips connection refused (111), marking all peers down.',
        matchTerms: ['upstream', 'timed out', 'proxy_read_timeout', '504', '502', 'no live upstreams', '110', '111'],
        minimumTermMatches: 2,
      },
    ],
  },
  {
    id: 'python-traceback-oom',
    name: 'Python Traceback & OOM Crash (billing-worker)',
    service: 'billing-worker',
    timeWindow: 'last 1 hour',
    scenarioSummary:
      'Edge-case fixture with unstamped lines, broken JSON, multiline Python tracebacks (TypeError on None tax_profile), and unbounded in-memory PDF blob buffering causing OOMKilled.',
    rawLogs: buildPythonTracebackWorkerLogs(),
    plantedRootCauses: [
      {
        id: 'rc-python-nonetype',
        label: 'Unhandled Python TypeError on None tax_profile in compute_tax',
        description:
          'Missing schema validation passes None for payload["tax_profile"], raising TypeError in invoice_runner.py line 142.',
        matchTerms: ['typeerror', 'nonetype', 'tax_profile', 'compute_tax', 'invoice_runner', 'validation'],
        minimumTermMatches: 2,
      },
      {
        id: 'rc-python-oom',
        label: 'Unbounded in-memory PDF retry buffer causing OOMKilled (exit 137)',
        description:
          'pdf_cache.py retains raw PDF blobs in RAM for failed jobs until RSS hits 4096 MB, triggering MemoryError and Kubernetes OOMKilled.',
        matchTerms: ['oom', 'oomkilled', 'memoryerror', 'pdf', 'buffer', '137', 'ram', 'rss', 'memory'],
        minimumTermMatches: 2,
      },
    ],
  },
  {
    id: 'java-illegal-arg',
    name: 'Java IllegalArgumentException Burst (orders-service)',
    service: 'orders-service',
    timeWindow: 'last 30 minutes',
    scenarioSummary:
      'Spring Boot / Logback logs with comma-millisecond timestamps, thread IDs, negative quantity IllegalArgumentException from promo-feed v2, and secondary NullPointerException in error formatter.',
    rawLogs: buildJavaIllegalArgumentLogs(),
    plantedRootCauses: [
      {
        id: 'rc-java-illegal-arg',
        label: 'IllegalArgumentException on negative order quantity from promo-feed v2',
        description:
          'OrderValidator rejects negative quantities parsed by CartMapper from promo-feed v2, raising repeated 400 IllegalArgumentException errors.',
        matchTerms: ['illegalargumentexception', 'quantity', 'negative', 'ordervalidator', 'promo', 'cartmapper'],
        minimumTermMatches: 2,
      },
      {
        id: 'rc-java-npe-handler',
        label: 'NullPointerException in GlobalExceptionHandler fallback serializer',
        description:
          'GlobalExceptionHandler.formatError dereferences null errorBody, turning validation failures into HTTP 500 responses.',
        matchTerms: ['nullpointerexception', 'errorbody', 'globalexceptionhandler', 'formaterror', '500'],
        minimumTermMatches: 2,
      },
    ],
  },
  {
    id: 'multi-service-cascade',
    name: 'Multi-Service DB Lock Cascade (4 services)',
    service: 'multi-service',
    timeWindow: 'last 15 minutes',
    scenarioSummary:
      'Cross-service incident correlating postgres-db lock timeouts, orders-service PSQLException 503s, api-gateway circuit breaker, and nginx-edge CLF 504s via shared request_id and trace_id.',
    rawLogs: buildMultiServiceCascadeLogs(),
    plantedRootCauses: [
      {
        id: 'rc-pg-lock-timeout',
        label: 'PostgreSQL deadlock & 10s lock_wait timeout on inventory_locks',
        description:
          'Lock contention on inventory_locks cancels statements in postgres-db, triggering PSQLException 503s in orders-service.',
        matchTerms: ['lock', 'inventory_locks', 'deadlock', 'postgres', 'psqlexception', '10000ms'],
        minimumTermMatches: 2,
      },
      {
        id: 'rc-gateway-circuit-504',
        label: 'API Gateway circuit breaker & Nginx 504 upstream cascade',
        description:
          'Upstream 503 retries exhaust gateway timeout budgets, opening the api-gateway circuit breaker and causing nginx-edge 504 responses.',
        matchTerms: ['circuit breaker', '504', '503', 'api-gateway', 'nginx', 'upstream', 'retry'],
        minimumTermMatches: 2,
      },
    ],
  },
  {
    id: 'auth-jwt-trace-cascade',
    name: 'Auth JWT Expiry, Skew & Refresh Failure (3 services)',
    service: 'multi-service',
    timeWindow: 'last 15 minutes',
    scenarioSummary:
      'Authentication incident across api-gateway, auth-service, and session-store sharing traceId with expired JWT, clock skew nbf rejection, naive embedded timestamps, and failed refresh token lookup.',
    rawLogs: buildAuthJwtTraceCascadeLogs(),
    plantedRootCauses: [
      {
        id: 'rc-auth-jwt-skew',
        label: 'Expired JWT & clock skew rejecting nbf claim in auth-service',
        description:
          'auth-service rejects tokens due to expiry and nbf clock skew while outer UTC and embedded naive timestamps require timezone qualification.',
        matchTerms: ['jwt', 'expired', 'clock skew', 'nbf', 'auth-service', '401'],
        minimumTermMatches: 2,
      },
      {
        id: 'rc-auth-refresh-store',
        label: 'Expired refresh token key in session-store causing 401 refresh failures',
        description:
          'session-store fails refresh token lookup in Redis, cascading into HTTP 401 responses at auth-service and api-gateway.',
        matchTerms: ['refresh', 'session-store', 'redis', '401', 'expired', 'token'],
        minimumTermMatches: 2,
      },
    ],
  },
];

export const SERVICE_OPTIONS = [
  'payments-api',
  'auth-service',
  'session-store',
  'nginx-edge',
  'billing-worker',
  'orders-service',
  'api-gateway',
  'postgres-db',
  'multi-service',
  'checkout-api',
  'identity-gateway',
  'custom-service',
];

export const TIME_WINDOW_OPTIONS = [
  'last 1 hour',
  'last 15 minutes',
  'last 30 minutes',
  'last 6 hours',
  'last 24 hours',
];
