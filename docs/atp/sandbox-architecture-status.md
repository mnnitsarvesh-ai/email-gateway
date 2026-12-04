# Sandbox architecture status (ATP-6)

Brief §22 deliverable "Sandbox architecture". **Status: pending D1.** No sandbox execution is built or claimed. The product owner has not decided the sandbox product and hosting (gap analysis §5, decision **D1**); step ATP-6 waits for that decision and the security architecture review it gates.

## What exists (built before ATP, step 4.6)

- **Isolation contract and controller** ([ADR-0039](../architecture/adr/0039-sandbox-security-boundary-and-backends.md), [ADR-0040](../architecture/adr/0040-sandbox-engine-dispatch-results-artifacts.md), [threat model](../security/sandbox-threat-model.md)): the credential-poor `sandbox-controller` behind the `SandboxBackend` interface (`selfTest`, `supports`, `run`, `reap`, `close`), isolation classes `none`, `process`, `container` (not a VM boundary) and `vm`.
- **Backends:** `disabled` (default everywhere) and `static` (production-eligible, **no execution**: pure analyzers for PE, ELF, OLE/VBA, OOXML, PDF, HTML/SVG, scripts, LNK in a resource-limited child). `hardened-container` is a local/CI test runner only (refused in production and Kubernetes). `vm` is a preflight that always refuses (`vm_runner_not_implemented`).
- **Engine side:** asynchronous, optional (plan feature `attachment_sandbox` plus tenant opt-in, default off), only `suspicious`/`unknown` attachments, content-hash deduplication, sealed samples deleted after the result, one-time result tokens with a MAC, `sandbox-map/1` (no `clean` without VM isolation), a revision-1 risk score.
- **Local harness and escape suite** of step 4.6 for the container runner (sinkhole, strace); not a substitute for VM isolation.
- **ATP-3** moved the static analyzers into `@email-gateway/static-analysis` and runs them **synchronously in the scan round** (the sandbox `static` backend keeps the same analyzers); this covers static document, script and executable analysis without execution.
- **ATP-4** dashboard tile "Sandbox submissions" (counts from `sandbox_submissions`) and the risk signal of revision 1; **ATP-8** reserves the analysis target `sandbox_report` (no route).

## What ATP-6 would add (gap analysis §3.1, §4.8)

1. A security architecture review package (product and hosting per D1, updated threat model, an ADR superseding ADR-0039's `vm` path, network and host design, data handling); its sign-off gates any execution.
2. An `external` backend in the existing `sandbox-controller` (submit, poll within deadlines, strict bounded report parsing, report view v2, screenshots within caps, deletion at the sandbox) and `sandbox-map/2`.
3. A local fake sandbox service (scripted responses) with contract tests and a `sandbox-smtp` stack run.
4. IOCs into `sandbox_indicators` and promotion to threat intelligence (internal source, low confidence); families into `malware_signatures`; the sandbox job list and artifact access APIs (audited, MFA).
5. Portal sandbox pages (job list, analysis detail, behaviour, IOCs, verdict, report, artifacts).
6. Deployment docs or IaC for the sandbox hosts, monitoring and alerts, a suspected-escape runbook and a staging verification plan.

## D1 options (no recommendation before the security review)

| Option                                                              | Notes                                                                                                                |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Self-hosted CAPE-style deployment on dedicated x86 KVM hosts we run | Windows/Office guest images and licences, snapshot revert per task, isolated detonation network, an operations owner |
| Commercial on-premises appliance                                    | Product licence, network placement, vendor hardening                                                                 |
| Commercial cloud API                                                | Samples leave the platform: contractual and data-residency approval needed                                           |

## Not verifiable on the development machine

Real detonation, Windows guests (Apple Silicon, no nested KVM), isolation and escape resistance, evasion handling, sandbox throughput, the hosts' network isolation and Kubernetes NetworkPolicies. ATP-6 will record these as not verified.

## Open gap-analysis rows

B7.1–B7.14, B7.24, B8.2, B8.7, B8.16, B8.17, B14.6, B16.9, B16.10, B18.19–B18.24, B20.11, B20.12 (and B13.4, sandbox report summaries, ATP-8F) stay as classified on 2026-11-16 — **pending D1**. See [gap-closure-matrix.md](gap-closure-matrix.md).
