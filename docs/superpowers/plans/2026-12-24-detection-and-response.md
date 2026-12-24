# Detection and Response Implementation Plan (stages 2 to 6)

> **For agentic workers:** run inline with superpowers:executing-plans, test first.

**Goal:** Six threat scenarios detected from two independent evidence types, contained through
policy and approval, verified by probes, and measured on the real lab.

**Architecture:** Sensors turn raw activity into events; detectors turn events into findings; the
correlator turns findings into incidents; OPA decides the action; the responder journals, applies,
verifies and rolls back. One engine runs every scenario; a scenario is a table entry plus policy.

**Tech stack:** Python 3.12, openstacksdk, paramiko, pydantic, PyYAML, OPA 1.23.3, pytest, ruff.

**Spec:** `docs/superpowers/specs/2026-12-23-openstack-security-automation-design.md`

## Evidence

| Type | Sensor | Trust |
|---|---|---|
| host | One SSH session to the VM streaming auth log, processes, sockets and file times | Low: a compromised VM can lie |
| network | Raw capture on the VM's tap device, on the hypervisor | High: outside the VM |
| config | Security group rules, and Neutron's audit log (user, address, change) | High: outside the VM |

A finding from the VM alone never triggers a response. Every scenario needs a second, outside source.

## Scenario table

| Scenario | Evidence 1 | Evidence 2 | Action | Approval |
|---|---|---|---|---|
| ssh_bruteforce | host: login after repeated failures | network: connection burst from the same address; config: SSH open to all | quarantine_vm | yes |
| cryptominer | host: sustained CPU | network: mining protocol | quarantine_vm | yes |
| lateral_movement | host: many internal connections in progress | network: internal scan | restrict_lateral | yes |
| data_exfiltration | host: archive staged | network: large transfer to one address | restrict_outbound | no: time-critical, inbound service survives |
| stolen_credential | host: credential file read | config: API change by that user from an unknown address | revoke_access | yes |
| exposed_admin | config: admin port open to all | network: outside connection to that port | remove_rule | no: removes only the bad rule |

Two attack variants and one harmless control each.

## Containment

Network actions build a security group for that incident, delete its default allow-all egress rules,
read it back, then put it on every port of the VM. Rollback restores the exact original groups.

| Action | Resulting rules |
|---|---|
| quarantine_vm | SSH in from the management address; nothing out |
| restrict_lateral | Original inbound rules; outbound everywhere except internal ranges |
| restrict_outbound | Original inbound rules; nothing out |
| revoke_access | Disables the user (reversible; a deleted credential is not) |
| remove_rule | Deletes the offending rule; rollback recreates it |

## Global constraints

- The original state is on disk before anything changes. An unfinished change found at startup is rolled back.
- Management access is probed after every change with a new connection. Failure restores the original state.
- An approval is bound to a digest of action, target and original state, expires, and is used once.
- OPA missing, slow, failing or undefined means no action.
- The platform's OpenStack user belongs only to the lab project and can disable users only in the lab's domain.
- Protected VMs, users and security groups are listed in platform config and refused in Rego.
- Simulations refuse any project, VM or address outside the lab allowlist.
- A rule on a security group used by more than one port needs approval before removal.
- Containment is never read from the VM's tap: it sees packets before the rules drop them.
- Containment time is the start of the attacker's first failed attempt, measured from their side.
- All timestamps come from the lab host's clock. Each attack runs three times.
- Approval wait is reported separately. Automated approvals are labelled as simulated.

## Files

| Path | Responsibility |
|---|---|
| `src/secauto/models.py` | Events, Finding, Incident, Decision, Plan |
| `src/secauto/detectors.py` | Events to findings |
| `src/secauto/correlator.py` | Findings to incidents |
| `src/secauto/policy.py`, `policies/` | OPA call and Rego policy |
| `src/secauto/approvals.py`, `journal.py` | Approval requests; saved original state |
| `src/secauto/cloud.py` | The only module that talks to OpenStack |
| `src/secauto/responder.py` | Prepare, apply, verify, roll back |
| `src/secauto/sensors/` | Host, network and config sensors |
| `src/secauto/engine.py` | Runs the pipeline and records timings |
| `src/secauto/simulations/` | Attacks, controls and the evaluation runner |
| `src/secauto/cli.py` | `watch`, `pending`, `approve`, `rollback`, `simulate`, `evaluate` |
| `lab/scripts/50-lab-tenant.sh` | Lab domain, users, VMs |

## Review focus

- Attacker-chosen text in log lines (usernames containing a fake address) must not change the source.
- A VM with several ports: all are contained, or none are.
- State changes between approval and action: refuse and ask again.
- The process dies mid-change: next start restores access.
- The same attack continuing after an incident: no second incident for it.

## Tasks

- [ ] 1. Lab audit logging and tools
- [ ] 2. Models, detectors, correlator
- [ ] 3. Policy and approvals
- [ ] 4. Journal and responder
- [ ] 5. Sensors and engine
- [ ] 6. SSH brute force on the lab, including a forced lockout that rolls back
- [ ] 7. The other five scenarios on the lab
- [ ] 8. Evaluation: 12 attacks and 6 controls
- [ ] 9. CI, results, demo
