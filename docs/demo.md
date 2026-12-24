# Demo: catch an SSH brute force and approve the response

About three minutes. You need the lab running ([lab/README.md](../lab/README.md)) and three lab
shells (`wsl -d openstack-lab`) opened from the project folder.

**1. Start watching** (shell 1)

```bash
secauto watch
```

**2. Attack** (shell 2). This guesses passwords, then logs in with the right one.

```bash
secauto attack ssh_bruteforce_fast
```

Shell 1 reports the incident and asks for approval. Nothing has changed yet, and the attack is
still working:

```text
01:16:37 INCIDENT: ssh_bruteforce on victim
01:16:38 APPROVAL NEEDED: quarantine_vm on victim (ssh_bruteforce): secauto approve c9c5a878c8d2
```

**3. Approve it** (shell 3), with the code from your own shell 1. You have five minutes.

```bash
secauto pending
secauto approve <code>
```

The attacker's open session is cut (shell 2), and the platform proves the containment (shell 1):

```text
01:16:46 the attack was blocked after 12.0s
01:16:50 ssh_bruteforce on victim: contained
```

**4. Release the VM** (shell 3)

```bash
secauto changes
secauto rollback <change>
```

## Show the safety net

This gives the quarantine a wrong management address, as if someone had misconfigured it. Operators
would be locked out, so the platform undoes its own change:

```bash
secauto simulate ssh_bruteforce_fast --break-management
```

```text
01:31:40   approval  needed for quarantine_vm on victim: secauto approve ae492d8a8477
WARNING secauto.responder: undoing quarantine_vm on victim: management access was lost
01:32:00   result    rolled_back: management access was lost
```

To see a refusal, add `victim-base` to `protected.groups` in `config/lab.yaml` and run
`secauto simulate ssh_bruteforce_fast`. Remove it again afterwards.

```text
01:32:16   result    refused: security group victim-base is protected
```
