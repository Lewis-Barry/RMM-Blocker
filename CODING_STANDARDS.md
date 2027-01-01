# Code review

When consolidating tests, keep coverage that verifies each caller passes the correct domain values to the shared module. For example, check which Intune policy ID each platform passes for assignment, even when the shared tests already cover assignment order.
