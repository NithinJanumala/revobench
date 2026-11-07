# Mattermost results

Dropped 0 restart-invalid run(s); 40 valid runs analyzed.

| version  | trigger                   | n  | PASS | VIOLATION | INCONCLUSIVE | TEST_ERROR | expected    | agreement |
| -------- | ------------------------- | -- | ---- | --------- | ------------ | ---------- | ----------- | --------- |
| 10.11.17 | global_session_revocation | 10 | 0    | 10        | 0            | 0          | violation   | 10/10     |
| 10.11.17 | session_revocation        | 10 | 10   | 0         | 0            | 0          | exploratory | n/a       |
| 10.11.18 | global_session_revocation | 10 | 10   | 0         | 0            | 0          | pass        | 10/10     |
| 10.11.18 | session_revocation        | 10 | 10   | 0         | 0            | 0          | exploratory | n/a       |

### Leak depth (VIOLATION runs): probes leaked of probes sent

- 10.11.17 / global_session_revocation: 10 run(s), leaked min 30 / median 30 / max 30 of 30 sent

### Socket close time after revoke (PASS runs on 10.11.18)

- close after t_ack: min 4837ms / median 4870ms / max 4901ms (20/20 runs observed a close)

