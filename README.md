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

Two versions of each attack ran three times on the live lab, next to six harmless activities that
look similar. **All 36 attack runs were contained, and all 18 harmless runs were ignored.**

| Scenario | Contained | Detected after | Decided in | Attacker blocked after detection |
|---|---|---|---|---|
| SSH brute force | 6/6 | 14.9 (3.0 to 26.0) | 0.8 (0.7 to 0.9) | 2.7 (2.5 to 3.0) |
| Cryptominer | 6/6 | 5.4 (5.1 to 7.2) | 0.8 (0.7 to 1.0) | 2.5 (2.2 to 2.8) |
| Lateral movement | 6/6 | 0.4 (0.3 to 0.6) | 0.8 (0.7 to 0.8) | 4.1 (4.0 to 5.7) |
| Data exfiltration | 6/6 | 1.2 (0.2 to 4.2) | 0.8 (0.7 to 0.9) | 3.5 (3.4 to 3.6) |
| Stolen API credential | 6/6 | 0.5 (0.5 to 0.6) | 0.9 (0.7 to 3.5) | 1.2 (1.0 to 3.6) |
| Exposed admin service | 6/6 | 0.3 (0.2 to 0.4) | 1.0 (0.8 to 1.1) | 2.0 (1.8 to 2.2) |

Seconds, as median (fastest to slowest). The last column leaves out the wait for approval, which a
simulated approver gave after about a second. "Blocked" is measured from the attacker's side: the
moment their session, transfer or login stopped working. The slow SSH attack pauses between guesses,
which is why its detection takes longest. See [every attack and run](docs/results/evaluation.md).

Repeating the runs paid off. In an earlier round, one revoked credential was not confirmed as
revoked. The cause was a caching race in Keystone that let a disabled user log in again. It is fixed
in the lab's configuration, and the simulated thief now tries it every time
([details](lab/README.md#changes-from-a-standard-kolla-deployment)).

## Safeguards

- **One source is never enough.** Evidence from inside a VM can be faked by whoever controls it, so
  the policy also needs evidence from outside.
- **Approvals cover one exact plan.** An approval is tied to the action, the target and the state it
  will replace. It expires, works once, and is void if anything changed in the meantime.
- **Failure means no action.** If the policy engine is missing, slow or returns nonsense, the
  response is refused.
- **Protected resources are refused**, by name or ID.
- **A crash does not lose an incident.** The original state is on disk before the first change, and an incident
  stays on disk until its response ends. After a restart, `secauto watch` undoes unconfirmed changes
  and asks again about unfinished attacks ([tested on the lab](docs/results/crash-recovery.md)).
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
