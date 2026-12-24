# OpenStack Private Cloud Security Automation

A private-cloud security platform that correlates host, network and configuration findings,
decides a response through policy-as-code, and contains the threat without locking operators out.

> **Status: in development.** The OpenStack lab works. Detection, policy and automated response
> are designed but not built yet.

```mermaid
flowchart LR
    D[Detect] --> C[Correlate] --> P[Policy decision] --> A[Approval]
    A --> R[Contain] --> V[Verify]
    V -->|management access lost| B[Roll back]
```

## Roadmap

- [x] **1. Real lab:** single-node OpenStack with a VM whose traffic can be cut and restored
- [ ] **2. First scenario end to end:** SSH brute force, from detection to rollback
- [ ] **3. Collectors:** host, network and configuration findings in one format
- [ ] **4. Remaining five scenarios**
- [ ] **5. Evaluation:** 12 reproducible attack simulations with measured response times
- [ ] **6. Portfolio finish:** CI, results and demo

## What works today

The lab deploys OpenStack 2026.1 with Kolla-Ansible and OVN inside WSL 2. Its smoke test proves
the behaviour that quarantine depends on:

- a VM boots and is reachable by SSH on a floating IP
- swapping the VM's port to an empty security group blocks new connections
- the same swap also cuts connections that were already open
- restoring the original group brings access back

## Where things are

| Path | What it is |
|---|---|
| [lab/README.md](lab/README.md) | Start, stop, use and rebuild the lab |
| [Design](docs/superpowers/specs/2026-12-23-openstack-security-automation-design.md) | Scenarios, safety rules and roadmap |
| [Lab plan](docs/superpowers/plans/2026-12-24-openstack-lab.md) | How the lab was built and checked |

This is a test environment. Do not use it as a production deployment.
