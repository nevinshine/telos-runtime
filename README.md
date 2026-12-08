# Telos Runtime

### Intent-Driven Runtime Security Research for Autonomous AI Agents

<p align="center">
  <img src="https://img.shields.io/badge/Kernel-eBPF%20%2F%20LSM-orange?style=for-the-badge&logo=linux" />
  <img src="https://img.shields.io/badge/Control%20Plane-Cortex-blueviolet?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Network-XDP%20Integration-00b894?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Status-Research%20Prototype-yellow?style=for-the-badge" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
</p>

Telos Runtime is a systems-security research project exploring how autonomous AI-agent workloads can be monitored and constrained through intent-driven policy evaluation, Linux eBPF LSM hooks, process taint tracking, and network controls.

The project combines a Python-based control plane (Cortex), a Go eBPF loader and daemon, and C-based kernel programs. It explores how declared agent goals, process identity, filesystem sensitivity, and network permissions can be coordinated across user space and the Linux kernel.

Rather than treating an agent's declared intent as a security guarantee, Telos investigates how that intent can inform runtime policy decisions and kernel-mediated enforcement.

---

## Project Scope and Validation

Telos contains implementation work across several areas:

- Intent evaluation using deterministic domain and execution classifiers.
- Linux eBPF LSM execution, file-access, and network hooks.
- Process registration and taint-state management.
- Fork and selected IPC-related taint propagation.
- DNS interception and domain intelligence.
- Browser-side taint reporting through Browser Eye.
- Audit logging, telemetry, and watchdog mechanisms.
- Experimental integrations with Hyperion XDP and Sentinel VMI.

The project is an experimental research system. Its components have different levels of implementation and validation; their presence does not imply that every subsystem is production-ready or that every architectural path has been tested end to end.

### Recorded runtime validation: Phase 2.3.2

<text>5 November 2026 — Fedora 45 testing environment</text>

A diagnostic child-cgroup identity experiment successfully compiled and loaded test-only eBPF objects, attached typed tracepoint programs, and collected ring-buffer events.

| Experiment | Parent cgroup ID | Child cgroup ID |
|---|---:|---:|
| Ordinary fork | 7294 | 7294 |
| `CLONE_INTO_CGROUP` | 7294 | 7314 |

The experiment demonstrated that the child-task tracepoint observation could identify the destination cgroup in the tested `CLONE_INTO_CGROUP` case, independently of the current-task cgroup value.

**Validation boundary:** this result applies only to the diagnostic BPF probe, tracepoint attachments, and ring-buffer event collection. It does not validate production Telos LSM enforcement, production process-map updates, first-operation authorization, taint lifecycle correctness, or production readiness.

See [Phase 2.3.2 Child Cgroup Runtime Validation](docs/phase2-child-cgroup-runtime-validation.md) for the recorded methodology and limitations.

---

## What is Telos Runtime?

Autonomous agents interact with external services, execute commands, access files, and consume potentially untrusted content. A declared goal alone cannot ensure that their actual runtime behaviour remains within acceptable boundaries.

Telos explores a system in which an agent's planned actions are evaluated against its stated goal, and selected decisions are reflected in kernel-level policy state.

For example, an agent might declare:

> I need to download a weather report from weather.com.

Cortex evaluates the declared goal and its planned network and execution actions. If the request is approved, it can issue time-bounded policy updates for the associated process.

The kernel-side components then evaluate selected operations for tracked processes, including:

- Executable launches.
- File-open operations involving configured sensitive inodes.
- Outbound connection attempts.
- Process creation and selected taint-propagation events.

This design aims to reduce the gap between an agent's declared task and its observable system behaviour.

The current implementation uses a mixture of deterministic rules, policy state, and optional local LLM escalation. It does not derive a complete security policy from arbitrary natural-language descriptions.

---

## Architecture

Telos separates its control plane from its kernel enforcement components.

```mermaid
flowchart TD
    subgraph Agent["Agent and Browser Layer"]
        A["Autonomous AI Agent"]
        B["Browser Eye Extension"]
        A -->|Goal and planned actions| C
        B -->|Browser taint signals| C
    end

    subgraph Control["Cortex Control Plane - Python"]
        C["Cortex gRPC Server"]
        D["Intent Verifier"]
        E["Domain Intelligence"]
        F["Execution Intelligence"]
        G["Optional Local LLM Escalation"]
        H["Guardian and Taint Manager"]
        C --> D
        D --> E
        D --> F
        E -->|Ambiguous decisions| G
        C --> H
        D --> H
    end

    subgraph IPC["Local IPC"]
        I["Unix Socket"]
    end

    subgraph Kernel["Kernel Enforcement Plane"]
        J["Go eBPF Loader and Daemon"]
        K[("eBPF Maps")]
        L["LSM: bprm_check_security"]
        M["LSM: file_open"]
        N["LSM: socket_connect"]
        O["Fork and IPC Tracking"]
        J --> K
        K --> L
        K --> M
        K --> N
        K --> O
    end

    C <--> I
    I <--> J
    H -->|Taint and policy updates| I

    subgraph Integrations["Optional External Integrations"]
        P["Hyperion XDP"]
        Q["Sentinel VMI / HEKI"]
    end

    C -.->|Experimental IPC integration| P
    J -.->|Optional map-registration bridge| Q
```

The diagram describes the intended component relationships. Optional integrations and complete end-to-end enforcement paths have not all been independently validated.

### Main components

| Component | Language | Responsibility |
|---|---|---|
| Cortex | Python | Intent evaluation, policy decisions, agent registry, taint management |
| Telos Core | C / eBPF | Kernel LSM programs, maps, process and taint enforcement |
| Go Loader | Go | BPF loading, hook attachment, map management, IPC and telemetry |
| Browser Eye | JavaScript | Browser-side content and taint reporting |
| Hyperion Integration | Python / IPC | Experimental communication with the separate XDP project |
| HEKI Bridge | Go | Experimental registration of selected BPF map regions with Sentinel VMI |

---

## Intent Evaluation

Cortex provides the user-space control plane for agent registration, intent evaluation, and policy updates.

The intent-verification path evaluates two main categories of planned actions:

1. Network actions.
2. Executable actions.

It also checks the agent's current taint state before approving a new intent.

### Domain Intelligence Engine

The Domain Intelligence Engine uses a local SQLite database and deterministic classification logic.

Its classification pipeline explores five stages:

| Layer | Function | Method |
|---|---|---|
| L0 | Root-domain extraction | Domain normalization and root-domain matching |
| L1 | Exact matching | SQLite domain and reputation lookup |
| L2 | Typosquat detection | Bounded Levenshtein comparison and homoglyph normalization |
| L3 | Category mismatch | Comparison between domain category and intent keywords |
| L4 | Reputation and risk | Trust values and risk-flag scoring |

The classifier combines these signals into a decision:

- `ALLOW`
- `ESCALATE`
- `DENY`

Repeated classifications can use an in-memory LRU cache. The complete classification path is not guaranteed to have constant-time complexity because it includes database operations and string-based similarity checks.

### Execution Intelligence Engine

The Execution Intelligence Engine evaluates planned command execution against the declared goal.

Its rule-based classification considers:

- Known safe binaries.
- Living-off-the-land binaries (LOLBins).
- Sensitive path references.
- Basic path-traversal patterns.
- Keyword-based intent-to-binary mappings.

The engine returns a score and an `ALLOW`, `ESCALATE`, or `DENY` decision.

The current verifier treats escalated execution actions as denied rather than automatically approving them.

The resulting execution policy can be written to the kernel's `exec_policy_map`, subject to the intent-verification result.

### Optional LLM Escalation

Telos includes an optional local LLM verifier using `llama-cpp-python`.

The LLM is used for domain decisions classified as `ESCALATE` when a compatible local model is available.

The intended separation is:

- Deterministic classification for ordinary decisions.
- Local model inference for ambiguous cases.
- Persisted domain verdicts for later classification.

If the LLM is unavailable or inference fails, the escalation path denies the ambiguous domain.

The LLM is not a kernel enforcement mechanism, a formal verifier, or a security proof. Its output remains a control-plane decision.

---

## Kernel-Level Enforcement

The Telos Core contains eBPF programs designed to mediate selected operations through Linux Security Module hooks and tracepoints.

The Go loader loads the BPF collection, manages shared maps, and attaches the principal enforcement programs.

### 1. Execution Gate

`lsm/bprm_check_security`

The execution gate evaluates executable launches for tracked processes.

The current implementation combines:

- Process taint checks.
- Execution-policy lookup.
- Parent-process policy lookup when a direct policy entry is unavailable.
- Executable-name comparison against the allowed-binary entries.

The policy map is designed to constrain which binaries a registered process may execute.

Fork tracking and parent-state lookup are intended to support policy inheritance. Complete process lifecycle and identity correctness remain areas requiring additional validation.

### 2. Network Gate

`lsm/socket_connect`

The network gate evaluates connection attempts made by tracked processes.

The current implementation includes:

- Taint-based connection denial.
- IPv6 denial for tracked processes.
- IPv4 destination allowlist lookup.
- Denial when a tracked process does not have an allowed IPv4 destination entry.
- Audit events for selected blocked operations.

The gate operates on connection attempts observed by this LSM hook. It should not be interpreted as complete mediation of every possible network transmission, existing connection, or protocol path.

### 3. File-Access Gate and Taint Elevation

`lsm/file_open`

The file-open hook looks up the inode associated with an open operation and checks it against the configured inode policy map.

For tracked processes, the implementation can:

1. Identify an inode with a configured sensitivity level.
2. Elevate the associated process taint when a sufficiently sensitive inode is encountered.
3. Emit an event describing the taint change.
4. Deny the file-open operation when the configured enforcement threshold is exceeded and enforcement is enabled.

The kernel implementation evaluates a file-open operation; it does not establish that every subsequent file read or data transfer is monitored.

### 4. Process and IPC Taint Tracking

The eBPF source contains additional experiments for propagating taint across process and IPC boundaries.

The current code includes:

| Hook or mechanism | Research purpose |
|---|---|
| `sched_process_fork` | Copy selected parent process state to a child |
| `lsm/mmap_file` | Track tainted shared-file mappings |
| `lsm/ptrace_access_check` | Monitor selected cross-process access |
| `lsm/shm_shmat` | Track System V shared-memory interactions |
| Task storage | Associate taint state with kernel tasks |
| Socket storage | Explore socket-associated taint state |

The Go loader attaches selected LSM and tracepoint programs. The presence of additional BPF programs in the source does not mean every declared hook is currently attached by the loader.

Process identity, PID reuse, cgroup movement, thread-versus-process semantics, and state cleanup require further testing.

---

## Information Flow Control

One of Telos's main research directions is cross-vector taint tracking.

The system aims to connect information sources with the execution and network permissions of the process that interacts with them.

An example flow is:

1. A process is registered with Cortex and represented in the kernel's process map.
2. The process attempts to open an inode marked as sensitive.
3. The `file_open` hook evaluates the inode policy and may elevate the process taint.
4. The configured enforcement rules can deny the sensitive open operation.
5. A subsequent connection attempt is evaluated against the process's taint and network policy.
6. A sufficiently tainted process can be denied by the network gate.

This mechanism is referred to in the project as **Network Slam**.

Its effectiveness depends on process tracking, inode-policy population, successful hook attachment, enforcement configuration, and correct taint lifecycle handling.

It is not a guarantee that sensitive information can never leave the system.

---

## Domain Intelligence and DNS Interception

Telos includes a DNS proxy that listens on UDP port `5353` by default.

The proxy is designed to:

- Receive agent DNS queries.
- Evaluate domains using the Domain Intelligence Engine.
- Forward permitted queries to an upstream DNS resolver.
- Coordinate IPv4 network-policy entries with the Core daemon.
- Expire temporary network authorizations using TTL-based cleanup.

The current implementation has an IPv4-oriented network authorization path. Its DNS, address-resolution, and kernel-map behaviour should not be interpreted as comprehensive IPv4 and IPv6 policy enforcement.

The cleanup implementation uses a bounded pending-cleanup queue and a background worker to manage temporary authorization expiry.

---

## Browser Eye

Browser Eye is a Manifest V3 Chrome extension intended to detect potentially untrusted browser content and report relevant taint signals to Cortex.

Its repository components include:

- A content script.
- A background service worker.
- A native messaging host.
- A browser-to-Cortex reporting path.

The extension is intended to provide browser-context signals that can be associated with registered agent processes.

Browser-side taint detection is a supporting signal, not a proof that every prompt injection or malicious page will be detected.

---

## Mirage Deception

Telos includes an experimental deception subsystem named Mirage.

The implementation includes:

- Configurable honey-file entries.
- A map associating inode identifiers with deception records.
- Stored honey-file payload data.
- Kernel read and metadata observation probes.
- A Python-side Mirage manager.

The intended use is to create controlled decoy interactions and record selected access behaviour.

Mirage remains an experimental subsystem. It should not be treated as a validated intrusion-detection or attacker-attribution mechanism.

---

## Watchdog and Observability

The Go daemon and Python Cortex communicate through local IPC.

A heartbeat mechanism monitors the control-plane connection.

The implementation contains two configurable response paths:

**Fail-Open**

The daemon switches the BPF configuration to audit-only behaviour by disabling the configured blocking flag.

**Fail-Closed**

The daemon removes entries from the dynamic network allowlist.

These are different availability and confidentiality responses. The fail-closed path is an allowlist flush; it is not a universal termination of every network connection or a system-wide network kill switch.

The project also contains:

- Ring-buffer event collection.
- Structured audit logging.
- Process-map cleanup routines.
- Prometheus instrumentation.
- A terminal dashboard.
- A web telemetry dashboard.

These components support runtime observation and debugging.

---

## Hyperion XDP Integration

Telos includes an experimental integration client for [Hyperion XDP](https://github.com/nevinshine/hyperion-xdp).

The Python client supports commands such as:

- `block_ip`
- `add_signature`

The current client communicates through a Unix-domain socket, using `/tmp/hyperion.sock` by default.

This is an integration interface to a separate XDP project, not an indication that Telos alone provides NIC-level enforcement.

The hostname-to-IP resolution, command handling, controller availability, and end-to-end packet-drop behaviour must be validated in the combined environment before relying on the integration.

---

## Sentinel VMI and HEKI Integration

The Go loader contains an optional HEKI bridge intended to communicate with [Sentinel VMI](https://github.com/nevinshine/sentinel-vmi).

The bridge can be enabled by setting:

```bash
export TELOS_HEKI_VMI_SOCKET=/path/to/sentinel-vmi.sock
```

The current implementation explores registering selected BPF map regions with the external VMI component for possible hypervisor-mediated protection.

The bridge is optional and disabled when the socket path is not configured.

The presence of this bridge does not establish successful hardware-backed map protection, resistance to kernel compromise, or a verified security boundary. Those properties require separate integration and hardware/virtualization validation.

---

## Recorded Engineering Areas

The repository preserves development work across several research stages.

| Research area | Main components |
|---|---|
| Intent networking | Cortex gRPC server, Guardian, network-policy maps |
| Domain intelligence | SQLite classification, typosquat detection, reputation scoring |
| DNS interception | Local DNS proxy, upstream forwarding, TTL-based authorization |
| Execution boundary | `bprm_check_security`, execution policy map, LOLBin classification |
| Runtime telemetry | Dashboard, ring-buffer events, Prometheus instrumentation |
| Taint tracking | Inode sensitivity, process taint, fork and IPC-related experiments |
| State management | LRU map experiments, cleanup routines |
| Watchdog | Cortex heartbeat, audit-only and network-allowlist-flush responses |
| Hyperion integration | Optional XDP communication client |
| HEKI integration | Optional Sentinel VMI map-registration bridge |

The project has moved beyond an architecture-only concept: it contains user-space and kernel-side implementation components. However, the validation of each subsystem is separate, and the repository does not claim a fully verified production system.

---

## Getting Started

### Prerequisites

The current build is Linux-oriented and configured primarily for x86-64.

- Linux kernel with `CONFIG_BPF_SYSCALL` enabled.
- Linux BPF LSM support enabled with `CONFIG_BPF_LSM=y`.
- BPF LSM active in the running kernel's LSM configuration.
- Kernel BTF available at `/sys/kernel/btf/vmlinux`.
- Clang with the BPF target.
- LLVM tooling.
- `bpftool`.
- BPF development headers, including the libbpf headers.
- Go 1.21 or later.
- Python 3.10 or later.

Kernel version alone does not guarantee compatibility. Required LSM hooks, BTF definitions, tracepoints, and kprobe symbols depend on the running kernel.

The current Makefile specifies the x86 BPF target architecture, and parts of the code reference x86-64 kernel symbols.

### Clone the repository

```bash
git clone https://github.com/nevinshine/telos-runtime.git
cd telos-runtime
```

### Build

Generate the BPF object and build the Go loader:

```bash
make all
```

The build performs:

- BPF compilation from `telos_core/src/bpf_lsm.c`.
- BTF header generation when `vmlinux.h` is absent.
- Go loader compilation.

The resulting artifacts are:

```text
bin/
├── bpf_lsm.o
└── telos_daemon
```

### Install Python dependencies

```bash
python3 -m pip install -r cortex/requirements.txt
```

The local LLM functionality is optional and requires an appropriate `llama-cpp-python` installation and model. Without it, Cortex uses the available deterministic classification paths and denies unresolved domain escalations.

### Configure authentication

Cortex requires a configured authentication token for its gRPC control plane.

Generate a local token:

```bash
export TELOS_CORTEX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

The default Cortex bind address is `127.0.0.1`. Keep the service local unless remote communication has been protected with an appropriate transport and network boundary.

The bearer token provides application-level authentication; it does not itself encrypt network traffic.

### Start the runtime

```bash
sudo -E ./telos start
```

The launcher builds the BPF object and Go loader, starts the Core daemon, and launches Cortex.

The launcher is designed primarily for local development and may require environment-specific adjustment for Python installations, dependency visibility under `sudo`, and system paths.

### Runtime commands

```bash
sudo ./telos status
sudo ./telos dash
sudo ./telos stop
./telos help
```

---

## Web Telemetry Dashboard

The repository also contains a web dashboard.

Run it locally:

```bash
python3 web_dashboard.py
```

Open:

```text
http://127.0.0.1:8088
```

An optional dashboard token can be configured:

```bash
TELOS_DASH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" \
python3 web_dashboard.py
```

For remote binding, configure authentication and an appropriate network boundary. Do not expose an unauthenticated dashboard to an untrusted network.

The Cortex gRPC control plane defaults to localhost and requires bearer-token metadata from clients.

---

## Browser Extension Setup

Browser Eye is an optional component.

The Makefile provides a native messaging host installation target:

```bash
make install_ext
```

The extension itself must also be loaded in Chrome using the browser's extension management interface and Developer Mode.

Its operation depends on the native messaging host, browser permissions, and Cortex connectivity.

---

## Demonstrations and Tests

The repository includes demonstration and test programs for several subsystems.

| Area | Files |
|---|---|
| Execution and taint demonstrations | `demo_payload.py`, `demo_ifc.py` |
| Cortex end-to-end test | `cortex/test_e2e.py` |
| Cortex control-plane security | `cortex/test_control_security.py` |
| DNS behaviour | `tests/verify_dns.sh`, `cortex/test_dns_proxy_ttl.py` |
| Inode policy | `tests/verify_inode.sh` |
| Mirage | `tests/verify_mirage.py` |
| Phase 2 validation | `tests/verify_m2.py`, `docs/phase2-child-cgroup-runtime-validation.md` |
| Stress testing | `benchmarks/taint_stress.py`, `benchmarks/torture_test.py` |

These scripts exercise different parts of the implementation. They do not all represent full kernel-to-control-plane integration tests.

**Testing precaution:** run kernel enforcement, taint, and attack-simulation scripts only in a disposable Linux test environment. Some tests deliberately launch processes, alter policy state, or exercise kernel blocking paths.

---

## Performance and Benchmarking

The repository preserves several benchmark and stress-test harnesses.

- `benchmarks/baseline_bench.py` measures baseline process-launch latency.
- `benchmarks/lsm_bench.py` measures process-launch latency with the Telos LSM runtime active.
- `benchmarks/taint_stress.py` explores clean and tainted process behaviour.
- `benchmarks/torture_test.py` explores concurrent process creation and rapid taint updates.
- `tests/benchmark_torture.c` provides a multithreaded file-open, execution, and network-connection stress harness.

The benchmark scripts use different iteration counts and methodologies. In particular, `lsm_bench.py` uses an estimated baseline rather than a paired measured baseline from the same run.

For this reason, the earlier headline overhead figures are not reproduced here as established performance results.

A reproducible performance claim should include the exact CPU, kernel, compiler, test configuration, warm-up procedure, baseline measurements, raw results, and statistical summary.

---

## Project Structure

```text
telos-runtime/
├── telos                      # Local CLI wrapper
├── telos_cli.py               # Terminal runtime orchestrator
├── cortex/                    # Python control plane
│   ├── main.py                # gRPC service and intent handling
│   ├── verifier.py            # Intent decision pipeline
│   ├── domain_intel.py        # Domain classification
│   ├── exec_intel.py          # Execution classification
│   ├── llm_verifier.py        # Optional local LLM escalation
│   ├── guardian.py            # Agent registry and taint state
│   ├── dns_proxy.py           # DNS interception
│   ├── mirage_manager.py      # Deception subsystem
│   ├── hyperion_client.py     # Hyperion IPC client
│   ├── unix_socket.py         # Core IPC client
│   ├── auth.py                # gRPC token authentication
│   ├── config.py              # Configuration validation
│   ├── audit.py               # Audit trail
│   └── policy.yaml            # Runtime policy
├── telos_core/
│   ├── src/
│   │   ├── bpf_lsm.c          # eBPF LSM programs
│   │   └── gva_leaker.c       # Experimental map-address support
│   ├── maps/                  # Shared BPF map definitions
│   └── loader/
│       ├── main.go            # Go loader and daemon
│       ├── heki_bridge.go     # Optional Sentinel VMI bridge
│       ├── gva_leaker.go      # Map-address handling
│       ├── elf_loader.go      # ELF-related loader support
│       ├── audit.go           # Audit support
│       └── batcher.go         # Event batching
├── browser_eye/               # Chrome extension
│   └── native_host/           # Native messaging integration
├── shared/                    # gRPC and shared definitions
├── deploy/                    # Service and test deployment files
├── tests/                     # Verification and stress tests
├── benchmarks/                # Benchmark harnesses
├── docs/                      # Research and validation records
├── demo_payload.py            # Execution-gate demonstration
├── demo_ifc.py                # Taint/network demonstration
└── Makefile                   # Build targets
```

---

## Security Model and Limitations

Telos is a research system, not a replacement for Linux security hardening, sandboxing, or an independently validated endpoint security product.

Its security properties depend on the kernel configuration, program loading, map state, process tracking, control-plane availability, and policy correctness.

### Process scope

The primary LSM policies apply to processes represented in the relevant kernel maps. Operations from untracked processes may follow the allow paths in the current BPF implementation.

Process identity and lifecycle handling require additional work, including PID reuse, thread-versus-process semantics, cgroup migration, child initialization, and cleanup.

### Kernel privilege boundary

BPF LSM provides kernel-mediated hooks for selected operations when the relevant programs are successfully loaded and attached.

It does not make the host immune to a privileged administrator, malicious kernel code, compromised kernel configuration, or an attacker able to alter or detach the enforcement components.

The project does not claim that root-level malware cannot bypass the system.

### Network coverage

The current network gate evaluates selected `socket_connect` operations. It is not a universal network firewall and does not prove that all outbound traffic, existing connections, or every protocol path is mediated.

### Filesystem coverage

The file-access implementation uses configured inode policy and the `file_open` hook. It does not prove complete mediation of every file read, memory mapping, or data-transfer path.

### Intent and domain classification

Intent evaluation uses rule-based scoring, keyword matching, domain databases, reputation values, and optional LLM escalation.

These methods may produce false positives and false negatives. They do not constitute semantic verification of arbitrary agent behaviour.

### Control-plane availability

The watchdog implements configurable responses to missing Cortex heartbeats. The fail-open and fail-closed behaviours have different consequences and should be selected according to the environment's availability and confidentiality requirements.

### Hypervisor and XDP integrations

Hyperion and Sentinel VMI are separate projects. Their interfaces in this repository are experimental integrations, not proof of hardware-level or NIC-level enforcement.

### Side channels and host compromise

Telos does not claim protection against hardware and microarchitectural side channels, compromised host software, kernel vulnerabilities, malicious dependencies, or a compromised compiler toolchain.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

<p align="center">
  <b>Telos Runtime</b> — <em>Exploring intent-driven security at the operating-system boundary.</em>
</p>
