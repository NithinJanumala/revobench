# Rocket.Chat results

Dropped 0 restart-invalid run(s); 20 valid runs analyzed.

| version | trigger           | n  | PASS | VIOLATION | INCONCLUSIVE | TEST_ERROR | expected  | agreement |
| ------- | ----------------- | -- | ---- | --------- | ------------ | ---------- | --------- | --------- |
| 7.13.7  | user_deactivation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| 7.13.8  | user_deactivation | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |

### Revoke endpoint recorded in evidence (advisory path)

- /api/v1/users.deactivateIdle

