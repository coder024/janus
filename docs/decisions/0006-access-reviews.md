# 0006. Access reviews recommend from facts; people decide; silence means remove

## Context
Reviewers facing hundreds of items approve everything ("rubber-stamping"). Reviews need to say why an
item might be wrong, and unreviewed access shouldn't survive by default.

## Decision
- Each item carries a recommendation computed from facts Janus holds: not used for 90 days (tokens
  issued for the app update `last_used_at`), the person isn't active or is past their end date, the grant
  conflicts with a separation-of-duties policy. Otherwise it's kept, with the reason (birthright, recent use).
- Going against a recommendation requires a comment.
- Removing access takes effect immediately; closing a review removes whatever wasn't decided (configurable).
- Nobody reviews their own access: items fall back to the other reviewer or the campaign's creator.

## Consequences
- The rules are deterministic and testable. A language model could summarise them later, but it would
  not make the decision.
