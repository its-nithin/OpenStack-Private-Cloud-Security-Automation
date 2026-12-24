# OpenStack Private Cloud Security Automation: design

Status: approach chosen 2026-12-23 ("real lab first"). All six stages built 2026-12-24.

## Intent

A private-cloud security platform that correlates host, network and configuration
findings, decides a response through policy-as-code, and contains the threat without
ever locking operators out.

Flow: detect -> correlate -> policy decision -> approval -> contain -> verify -> roll back
if management access breaks.

## Goals

- Six threat scenarios, each correlating at least two evidence types.
- Automated VM quarantine, access revocation and network restriction.
- Protected-resource safeguards and mandatory approval for high-impact actions.
- Automatic rollback that preserves management access.
- Detection, decision and containment times measured over 12 reproducible simulations
  on a real OpenStack lab.

## Non-goals

- Production or multi-node OpenStack.
- Attacking anything outside the lab project.

## Anti-goals

- Reporting timings that were not measured on the real lab.
- Any path where a failed component causes a high-impact action to run unapproved.

## Approaches considered

| Approach | Trade-off | Outcome |
|---|---|---|
| Real lab first | Realistic from day one; setup comes before platform code | **Chosen by the user** |
| Fake cloud first, lab second | Faster first code; realism arrives later | Not chosen |
| Simulator only | Easiest; does not demonstrate OpenStack | Not chosen |

An in-memory fake cloud is still useful for fast unit tests. It is a test double, not the
place where results are measured.

## Threat scenarios

Two attack variants each, giving 12 simulations. Harmless controls are extra.

| Scenario | Evidence correlated | Response |
|---|---|---|
| SSH brute force, then login | host + network + open SSH rule | Quarantine VM |
| Cryptominer | host + network | Quarantine VM |
| Lateral movement | host + network | Restrict network |
| Data exfiltration | host + network | Restrict outbound traffic |
| Stolen API credential | host + config changes | Revoke access |
| Exposed admin service | config + network | Remove the open rule |

## Safety rules

1. **Quarantine replaces security groups on every port of the VM.** Neutron security groups
   are allow-only and additive, so adding a "deny" group changes nothing. A new group also
   starts with allow-all egress rules, which must be removed.
2. **Original state is saved before any change.** Management access is probed after the
   change; if the probe fails or times out, the original state is restored.
3. **Approvals are bound to the exact action, target and original state, expire, and work once.**
4. **Protected resources are never changed automatically.**
5. **If the policy engine is unreachable, no action runs.**
6. **Simulations only run against an allowlisted lab project.**

## Measurement rules

- Containment is confirmed by a traffic probe, not by an API call returning. For a revoked user
  the platform can only ask Keystone; the simulations check that a real token stops working.
- Time spent waiting for a human approval is recorded separately.

## Technology

Python 3.12, `uv`, OPA with Rego policies, `openstacksdk`, `pytest`, VS Code.
Lab: Kolla-Ansible 2026.1 all-in-one, OVN networking, in its own Ubuntu 24.04 WSL distro
(`openstack-lab`). Its files are separate, but every WSL2 distro shares one kernel and one
network, so a port published by Docker Desktop could clash with the lab.

## Roadmap

| Stage | Done when |
|---|---|
| 1. Real lab | A test VM boots, is reachable by floating IP, and changing its security group visibly blocks and restores traffic |
| 2. First scenario end to end | SSH brute force is detected, approved, contained, verified and rolled back on the lab |
| 3. Collectors | Host, network and configuration findings arrive in one common format |
| 4. Remaining five scenarios | Each has policy tests and passes on the lab |
| 5. Evaluation | 12 attacks and the harmless controls run from one command and produce a timing report |
| 6. Portfolio finish | CI, architecture diagram, results and demo |
