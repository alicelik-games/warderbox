# Security Policy

## Supported versions

WarderBox is maintained by one person. Fixes go into the latest release only.

| Version | Supported |
|---------|-----------|
| 0.3.x (latest) | Yes |
| Older | No. Upgrade to the latest release |

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.**

Report it privately through GitHub:
[Report a vulnerability](https://github.com/alicelik-games/warderbox/security/advisories/new)

Please include:

- the WarderBox version and Python version
- a minimal code sample or policy file that shows the problem
- what you expected WarderBox to do, and what it did

What happens next:

- You get a first reply within 7 days.
- Once the problem is confirmed, I work on a fix and agree a disclosure date with you.
- The fix ships in a new release, and the advisory is published with credit to you
  (unless you prefer not to be named).

## What counts as a vulnerability

WarderBox is a safety net against agent mistakes, not a security boundary
(see [Risk Levels](README.md#risk-levels)). Still, people rely on it, so these
are worth a private report:

- An action that a documented rule should rate **CRITICAL** gets through
  (for example destructive SQL that evades detection), other than one a
  person approved for a tool opted in with `allow_critical=True`.
- The audit log can be changed without `verify_audit()` noticing, or an entry
  can be tied to a policy other than the one that decided it.
- `approved_policy_hashes` can be bypassed.
- Data masking lets a secret or personal data reach the logs.
- A capability, quota, budget or approval check can be skipped.
- The dashboard exposes audit data to another origin or another machine.

## What is not a vulnerability

These are documented behavior. Open a normal issue if you want them changed:

- A pattern the default rules do not cover at all (for example shell commands
  such as `rm -rf`). Add a custom rule, or open a feature request.
- HIGH risk actions running when no `ApprovalManager` or `on_block` callback is set.
- Free text that is not SQL being read as SQL, or the other way round, within
  the limits described in the README.
- Problems that need an attacker who can already change your code, your policy
  file or your audit database key.
