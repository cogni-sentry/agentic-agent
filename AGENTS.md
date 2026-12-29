# AI Traffic Handling Rules

These rules are mandatory for every change to AgenticGuard's terminal traffic,
asset discovery, session persistence, analytics, and Desktop presentation.

1. **MITM is the primary message source for AI agents.**
   - Supported AI applications must attempt terminal-local TLS MITM first.
   - A successful MITM capture must be classified as AI, parsed into roles and
     messages, and retained as `capture_source=mitm`.
   - A provider-owned domain alone is not proof of an AI message. Add an
     endpoint rule only for an exact first-party model operation, and keep
     content-schema classification ahead of endpoint-specific fallbacks.
   - Decode bounded request and response transport encodings before
     classification and message extraction. Decoding is limited to inspection,
     audit, and storage copies; the original wire body must still reach the
     origin unchanged.

2. **Network availability is never sacrificed to force MITM.**
   - The management plane is a control, metadata, audit, and policy-decision
     service. It must never be the origin data plane and must never proxy an
     application connection to a target site. Non-AI, opaque, certificate-
     bypass, and platform-offline AI traffic must connect to the origin from
     the terminal along its original direct, VPN, or local-proxy path.
   - A confirmed AI request may be reported to the management gateway for
     audit and `allow/block` decisions, but the terminal still opens and owns
     the origin connection and delivers the response. Gateway audit payloads
     are not permission to relay the original connection through the platform.
     Preserve regression coverage for these routes and never reintroduce an
     active management-gateway origin relay. Legacy compatibility symbols such
     as `openGatewayConnect` are not part of the active local data path; origin
     relay remains disabled unless a future task explicitly changes this
     security boundary.
   - Traffic that cannot be inspected because of certificate pinning, a
     rejected local CA, unsupported encryption, or an incompatible transport
     must use the original TLS/TCP network path directly.
   - Guard's terminal-local MITM is a proxy, not an origin PKI enforcer. The
     client-to-Guard leg must keep presenting the trusted terminal-local
     certificate, while the origin leg keeps TLS, SNI, ALPN, and application
     bytes without rejecting legacy, mismatched, privately issued, or
     otherwise locally trusted origin certificates.
   - Upstream alerts or errors proving that the origin requires TLS client
     authentication or otherwise rejects the proxy's origin handshake
     (`bad certificate`, `certificate required`, `unknown certificate
     authority`, `unknown CA`, or equivalent certificate-verification
     failures) are certificate-incompatibility evidence. Record them
     immediately.
   - Certificate-incompatibility evidence must be scoped to the canonical
     application identity and target host. For a known application identity,
     that evidence remains durable while the local MITM authority fingerprint
     is unchanged; a short TTL is allowed only for an unidentified process
     fallback. Every later connection from that application to the target
     across different ports must use the original raw TLS/TCP path directly.
     Those connections must never be sent through the management gateway,
     because a new proxy-side TLS leg cannot preserve an application's mTLS
     client identity or protocol semantics.
   - Ordinary MITM session revalidation or TTL must not force-close a raw
     certificate-bypass connection. Expiring both the evidence and the
     established mTLS control connection at the same boundary forces a
     synchronized reconnect into an uninspectable handshake and can terminate
     the application's control plane.
   - Certificate incompatibility is remembered only with the narrowest safe
     process/application and target scope required to avoid reconnect loops.
   - Classification or telemetry failures must not block business traffic.

3. **Local files and databases are fallback sources only.**
   - Do not import conversation content from an application's files or
     databases when MITM has already captured the same provider conversation.
     The global strategy is MITM first; local transcript ingestion is a
     fallback used only when MITM cannot obtain that AI message.
   - Arbitrate per owning application and provider conversation ID, not merely
     per hostname or display name. Bundle aliases and Electron/helper
     identities belonging to one application must be canonicalized.
   - If local fallback is imported first, a later MITM capture must supersede
     and remove the fallback row. Later asset refreshes must not recreate it.
   - Local stores are read-only sources. Bounded copies and transient
     in-memory snapshots must be used; never modify an application's JSONL,
     SQLite, WAL, IndexedDB, or related files.

4. **False positives and false negatives are both regressions.**
   - Application control channels, IM synchronization, notifications,
     telemetry, and ordinary HTTPS traffic must not be classified as model
     messages merely because of provider ownership or WebSocket path tokens.
   - Newly observed AI protocols require fixtures derived from the real client
     wire format: compressed/opaque envelope, session headers, request and
     response schemas, streaming events, tool calls, and error paths.
   - Removing or narrowing a classification rule must include a migration for
     already-persisted rows that the previous rule misclassified.

5. **Application visibility must match capture ownership.**
   - A running or session-backed AI assistant must appear in the Desktop app
     list even when its network traffic comes from an Electron, Chromium, or
     vendor-specific helper process.
   - App discovery, session history filters, runtime grouping, and policy
     controls must use the same canonical application identity.
   - MITM messages take precedence in history; local history is shown only for
     conversations not covered by MITM.

6. **Verification is end-to-end and evidence-based.**
   - Unit tests alone are insufficient. For every supported client, verify the
     real TLS/client format through the local MITM path to a controlled origin,
     including exact wire-byte preservation and parsed user/assistant messages.
   - Exercise the reverse order of local fallback followed by MITM, and verify
     replacement plus suppression of duplicate refreshes.
   - Audit the installed runtime after deployment: confirm the running binary
     hash, health state, live MITM sessions, parsed message structures,
     certificate-bypass evidence, and Desktop rendering.
   - Do not claim full coverage from one successful endpoint. Record each
     application/protocol as MITM parsed, MITM transport-only, certificate
     incompatible with direct fallback, or local-history fallback, with live
     evidence.
7. **AI regex quality is a shared protocol-level contract.**
   - Every built-in AI regex rule must have at least three malicious black
     samples and three realistic benign white samples.
   - Samples must be carried through current OpenAI Chat, Anthropic Messages,
     and OpenAI Responses payloads, including SSE and tool arguments, rather
     than tested only as isolated raw strings.
   - Protocol regression must also exercise LF, CRLF, and Unicode
     format-control variants. Malicious variants must still match the target
     rule, benign white samples must match no rule, and evidence offsets/text
     must preserve the original decoded content.
   - Every analysis result must carry the effective engine, normalizer, ruleset
     version and rule-bundle fingerprint. Snapshot/session outputs must isolate
     results from an older identity as incomplete/current-check gaps without
     deleting the persisted historical evidence. Local-history rechecks must
     include the full identity so a rule or fingerprint change is reprocessed.
   - The terminal and management platform must use the same regression corpus
     hash and rule bundle fingerprint. A rule expansion or false-positive fix
     must keep black samples matching and white samples non-matching on both
     sides; do not weaken the rule merely to satisfy a test.
   - Natural-language rules match within one sentence by default. Only an
     explicit built-in `cross_sentences` definition may relate an ordered
     multi-step action across sentences; that capability must travel in the
     rule bundle and cannot be disabled by an older platform bundle.
8. **Repository hygiene and sensitive data.**
   - Tracked source, tests, scripts, and documentation must not contain real
     usernames, home-directory paths, internal addresses or hostnames,
     production terminal IDs, passwords, cookies, API tokens, private keys, or
     copied production conversations.
   - Use reserved example domains, documentation address ranges, and clearly
     synthetic credentials in tests. Detection corpora may keep the required
     attack shape, but never copy a usable production secret.
   - Build outputs, dependency trees, package artifacts, logs, temporary
     databases, and `test-results/` are generated files. Keep them ignored,
     do not commit them, and remove only verified generated paths during cleanup.
   - Documentation and validation instructions must match the current commands,
     ignored paths, security boundaries, and release gates. Delete one-off
     internal plans or diagnostic records rather than publishing real
     environment details.
