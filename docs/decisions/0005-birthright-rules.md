# 0005. Birthright rules grant and remove only birthright access

## Context
Most access follows from someone's role (department, title, location, employment type). When they move,
role-based access should follow automatically. But some access was requested and approved for a reason
that a department change doesn't cancel.

## Decision
Rules match identity attributes (all conditions must hold) and name entitlements. Reconciling an identity
grants what matching rules give and revokes only grants whose source is `BIRTHRIGHT` and that no rule
gives any more. Requested and assigned access is never touched by rules; access reviews catch what a
mover no longer needs. Joiners starting in the future stay `STAGED` with no access until their start date.

## Consequences
- Movers get their new role's access and lose the old role's the moment HR (or SCIM) says they moved.
- A birthright grant that would break a blocking separation-of-duties policy is skipped and audited,
  never silently granted.
