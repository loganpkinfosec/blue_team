# M10-B (crew-2): alert group label = CURRENT rule name (D51 bug found live by crew-1)
alerts_build_groups takes $first rule_name from the newest alert (a snapshot), so after a rule rename the group shows the old name until a new alert arrives. D51: label = current rule name.
Fix in your files (alerts_api.c / tests): add a $lookup on "rules" by rule_id (after $group, so it's per-group not per-alert; project only name), label = looked-up name, fall back to the alert's snapshot rule_name when the rule was deleted. Keep the open-only $match (D53) first.
Done: build warning-free, make test ALL PASSED (update pipeline expectations), verify-hardening PASS. No live siemd. Short debrief + skipped/risk.
