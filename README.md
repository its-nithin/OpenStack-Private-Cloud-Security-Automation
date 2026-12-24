# OpenStack Private Cloud Security Automation

Detects attacks on OpenStack VMs, decides on a response through policy-as-code, contains the threat,
and undoes its own change if operators would lose access. Built and measured on a real OpenStack
2026.1 deployment.

```mermaid
flowchart LR
    H[Host sensor<br/>SSH] --> D
    N[Network sensor<br/>hypervisor tap] --> D
    K[Config sensor<br/>Neutron rules and audit log] --> D
    D[Detectors] --> C[Correlator<br/>needs 2+ evidence types]
    C --> P[OPA policy]
    P -->|refused| X[No change]
    P -->|high impact| A[Human approval]
    P -->|low impact| J
    A --> J[Save original state]
    J --> R[Contain]
    R --> M{Operators can<br/>still log in?}
    M -->|no| B[Roll back]
    M -->|yes| V[Prove containment]
```

## The six scenarios

| Scenario | Evidence it needs | Response | Approval |
|---|---|---|---|
| SSH brute force, then login | host, network, config | Quarantine the VM | Yes |
| Cryptominer | host, network | Quarantine the VM | Yes |
| Lateral movement | host, network | Block traffic to internal networks | Yes |
| Data exfiltration | host, network | Block outbound traffic | No: data is leaving while someone decides |
| Stolen API credential | host, config | Disable the user | Yes |
| Exposed admin service | config, network | Remove the open rule | Only if other ports share the rule |

## Results

RESULTS_PLACEHOLDER

## Safeguards

- **One source is never enough.** Evidence from inside a VM can be faked by whoever controls it, so
  the policy also needs evidence from outside.
- **Approvals cover one exact plan.** An approval is tied to the action, the target and the state it
  will replace. It expires, works once, and is void if anything changed in the meantime.
- **Failure means no action.** If the policy engine is missing, slow or returns nonsense, the
  response is refused.
- **Protected resources are refused**, by name or ID.
- **The original state is on disk before the first change.** Changes left unfinished by a crash are
  undone the next time `secauto watch` starts.
- **Management access is tested after every change** with a new SSH session. If it fails, everything
  is put back.
- **Least privilege.** The platform's login can manage one project and the users of one domain. It is
  not an OpenStack admin.

## Try it

Set up the lab first: [lab/README.md](lab/README.md). Then, in a lab shell (`wsl -d openstack-lab`)
opened from this folder:

```bash
secauto simulate list                    # 12 attacks and 6 harmless controls
secauto simulate ssh_bruteforce_fast     # run one, with automatic approval
secauto evaluate --repeat 3              # run everything and report timings (about 25 minutes)
```

To approve a response yourself, see the [demo](docs/demo.md).

The tests need Linux, [uv](https://docs.astral.sh/uv/) and [OPA](https://www.openpolicyagent.org/),
but no OpenStack:

```bash
uv run pytest
opa test policies
```

In VS Code, the **Test** task runs these and the linters inside the lab.

## Where things are

| Path | What it is |
|---|---|
| [policies/](policies/) | The Rego policy and its tests |
| [src/secauto/sensors/](src/secauto/sensors/) | Host, network and configuration sensors |
| [src/secauto/detectors.py](src/secauto/detectors.py) | Turns events into findings |
| [src/secauto/correlator.py](src/secauto/correlator.py) | Turns findings into incidents |
| [src/secauto/responder.py](src/secauto/responder.py) | Applies, checks and undoes changes |
| [src/secauto/simulations/](src/secauto/simulations/) | The attacks, the controls and the measurements |
| [config/lab.yaml](config/lab.yaml) | Thresholds, protected resources and allowed targets |
| [lab/](lab/README.md) | The OpenStack lab |
| [Design](docs/superpowers/specs/2026-12-23-openstack-security-automation-design.md) | Goals and safety rules |

## Limits

- **Some damage happens before containment.** The exfiltration detector needs 5 MB of outbound
  traffic, so at least that much has left by the time it acts.
- **Thresholds were tuned on this lab.** The controls are near misses written for this project, not
  traffic from a real company. Expect to tune the thresholds again anywhere else.
- **Network evidence is read from unencrypted traffic.** A miner that uses TLS would be missed.
- **Disabling a user does not undo what they changed.** Rules an attacker added stay until someone
  removes them.
- **The host sensor logs in to the VM.** It needs a key and stops working if an attacker with root
  blocks it. An agent or hypervisor introspection would be stronger.
- **One node, one watched VM.** This is a test environment, not a production deployment.
