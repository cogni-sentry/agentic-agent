# Skill scan engines

Guard supports two mutually exclusive Skill scan paths.

## Management platform path

When the terminal imports platform credentials, Guard publishes discovered
Skill metadata to the management platform and uploads a bounded `.tar.gz`
archive only when the platform requests a scan. Scan policy, manual requests,
manual result fetches, result persistence, and reconciliation all stay on this
path. A terminal with management credentials cannot configure a third-party
engine, including while the platform is temporarily unreachable.
New terminals default to platform-triggered manual scans; an administrator
must explicitly enable automatic scanning through the platform policy.

Existing local results produced by another engine are not reported as
management results. After management onboarding, Guard asks the platform to
scan the Skill again before showing a completed platform result.

## Standalone third-party path

In standalone mode, open **Advanced console → Diagnostics → Skill scan engine**
and enter only a DNS name or IP literal, optionally with a port. Guard always
uses HTTPS. When no port is supplied it uses 443, and the request path is fixed
at `/api/v1/scans`. Examples:

- `scanner.example`
- `scanner.example:8080`
- `192.0.2.20:8443`

The terminal must trust the engine's serving certificate through the operating
system trust store. Guard never disables certificate verification and has no
separate token or URL-path setting. Each request contains one complete Skill
ZIP, `use_cache=true`, no administrator token, and no `allow_non_skill` field.
The per-request timeout is ten minutes and the upload limit is 50 MiB.

Standalone scanning is manual. Saving an engine address, discovering a new
Skill, or changing existing Skill content does not upload anything. Select
**Scan now** after configuring the engine; Guard then packages and uploads the
discovered Skills one at a time. Results retain the engine scan ID, risk level,
confidence, Chinese conclusion, alerts with source locations and evidence,
and file/IOC/model/segment statistics. Open
**Advanced console → AI assets → Standalone Skills → View result** to inspect
them.

The public API can rate-limit by source IP or service capacity. A 429 response
is not an error: Guard reads `Retry-After`, persists the retry deadline, shows
a waiting state, and resumes after that deadline. Restarting Guard does not
bypass the saved wait. The result does not increment the error count. The
manual scan request itself is also persisted, so an interrupted scan resumes
from its pending deadline after restart.

To replace or disable an engine, use the same settings section. Changing the
endpoint invalidates previous completed results but does not start a scan;
select **Scan now** to scan with the new engine. Disabling it stops new
uploads; inventory and already completed local results remain available.

For an opt-in live API check, run:

```sh
AGENTICGUARD_DEEPSKILLS_E2E_ENDPOINT=scanner.example:8080 \
AGENTICGUARD_DEEPSKILLS_E2E_CA=/path/to/trusted-ca.crt \
go test ./internal/skillscan -run TestManagerLiveDeepSkillsE2E -v
```

Omit `AGENTICGUARD_DEEPSKILLS_E2E_CA` when the serving CA is already installed
in the system trust store.
