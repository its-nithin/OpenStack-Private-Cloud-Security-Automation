# Crash recovery

Tested on the live lab on 2026-12-24. An SSH brute force was under way, and `secauto watch` was
stopped at an exact point of its response: the process was frozen, its state checked, then killed
with `SIGKILL` so it could not clean up. Then `secauto watch` was started again. Each point was
tested once.

| Stopped | VM when it stopped | After the restart |
|---|---|---|
| Ctrl+C while waiting for approval | Unchanged, attacker inside | Asked again. Once approved, contained |
| Killed while waiting for approval | Unchanged, attacker inside | Asked again. Once approved, contained |
| Killed after creating the quarantine group | Unchanged, attacker inside | Group removed, then asked again. Once approved, contained |
| Killed after switching the ports, before confirming | Quarantined, not confirmed | Original groups restored, then asked again. Once approved, contained |
| Killed after confirming | Quarantined | Left alone, and did not ask again |

Operators could log in after every restart, and requests from before the restart could no longer be
approved. No sensors or security groups were left behind.

## What the first attempt found

- **The attack was forgotten.** The VM was restored correctly, but incidents were held only in
  memory, so nobody was told that the attacker was still inside. Incidents are now saved until their
  response ends. A resumed one always needs a person's approval, because its evidence is old.
- **A deleted security group blocked the rollback.** If one of the VM's original groups was deleted
  during the quarantine, nothing was restored. The remaining groups are now restored, unless there
  are none, which would lock operators out.

## What to know

Restoring an unconfirmed quarantine reopens the VM until someone approves the new request. The
platform prefers this to leaving a change in place that it never checked, because that change might
have locked operators out.
