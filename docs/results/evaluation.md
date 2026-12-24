# Evaluation

Written by `secauto evaluate` on the live lab. Every run is in the JSON file.

| Attack | Contained | Detected after | Decided in | Response time | Attacker blocked after |
| --- | --- | --- | --- | --- | --- |
| ssh_bruteforce_fast | 3/3 | 3.6 (3.0 to 5.9) | 0.8 (0.8 to 0.9) | 2.5 (2.5 to 3.0) | 8.0 (7.5 to 11.0) |
| ssh_bruteforce_slow | 3/3 | 25.6 (23.9 to 26.0) | 0.9 (0.7 to 0.9) | 2.8 (2.6 to 2.8) | 30.8 (30.1 to 30.9) |
| cryptominer_plain | 3/3 | 5.3 (5.1 to 5.5) | 0.9 (0.8 to 1.0) | 2.5 (2.5 to 2.8) | 9.9 (9.4 to 10.1) |
| cryptominer_disguised | 3/3 | 5.4 (5.2 to 7.2) | 0.7 (0.7 to 0.8) | 2.6 (2.2 to 2.6) | 9.9 (9.3 to 11.7) |
| lateral_host_sweep | 3/3 | 0.4 (0.3 to 0.5) | 0.7 (0.7 to 0.8) | 4.2 (4.0 to 5.7) | 6.5 (6.3 to 8.1) |
| lateral_port_sweep | 3/3 | 0.5 (0.3 to 0.6) | 0.8 (0.8 to 0.8) | 4.1 (4.0 to 4.2) | 6.7 (6.4 to 8.6) |
| exfiltration_bulk | 3/3 | 0.4 (0.2 to 0.5) | 0.8 (0.8 to 0.9) | 3.6 (3.4 to 3.6) | 3.8 (3.8 to 4.2) |
| exfiltration_chunks | 3/3 | 2.1 (2.0 to 4.2) | 0.9 (0.7 to 0.9) | 3.4 (3.4 to 3.5) | 5.6 (5.4 to 7.6) |
| credential_opens_ssh | 3/3 | 0.5 (0.5 to 0.6) | 0.8 (0.7 to 0.8) | 1.1 (1.0 to 1.1) | 2.9 (2.8 to 3.0) |
| credential_swaps_groups | 3/3 | 0.6 (0.5 to 0.6) | 1.1 (1.0 to 3.5) | 1.4 (1.3 to 3.6) | 3.3 (3.1 to 5.4) |
| exposed_admin_port | 3/3 | 0.3 (0.2 to 0.4) | 1.0 (0.9 to 1.1) | 2.0 (1.8 to 2.2) | 2.2 (2.0 to 2.6) |
| exposed_admin_range | 3/3 | 0.4 (0.3 to 0.4) | 1.0 (0.8 to 1.1) | 2.0 (2.0 to 2.1) | 2.4 (2.4 to 2.4) |

| Harmless activity | Correctly ignored |
| --- | --- |
| control_ssh_typos | 3/3 |
| control_busy_job | 3/3 |
| control_internal_use | 3/3 |
| control_backup | 3/3 |
| control_own_credential | 3/3 |
| control_restricted_admin | 3/3 |

Times are seconds: median (fastest to slowest). Only contained runs are timed; misses count in the second column. *Detected after* starts at the attacker's first action. A bad rule that an attack relies on is already open, and already noticed, by then. *Decided in* is the policy decision, including looking up the target. *Response time* runs from detection until the attacker was blocked, without the wait for approval. Approvals were given automatically by a simulated approver after about a second, so *attacker blocked after* includes that wait and not a real person's.
