# Tomcat results

Dropped 0 restart-invalid run(s); 20 valid runs analyzed.

| version | trigger | n  | PASS | VIOLATION | INCONCLUSIVE | TEST_ERROR | expected  | agreement |
| ------- | ------- | -- | ---- | --------- | ------------ | ---------- | --------- | --------- |
| 9.0.120 | logout  | 10 | 0    | 9         | 0            | 1          | violation | 9/10      |
| 9.0.121 | logout  | 10 | 9    | 0         | 0            | 1          | pass      | 9/10      |

### Leak depth (VIOLATION runs): probes leaked of probes sent

- 9.0.120 / logout: 9 run(s), leaked min 10 / median 10 / max 10 of 10 sent

### Socket close time after revoke (PASS runs)

- close after t_ack: min 3ms / median 3ms / max 5ms (9/9 runs observed a close)

