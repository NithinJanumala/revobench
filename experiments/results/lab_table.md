# Lab calibration results

Dropped 0 restart-invalid run(s); 240 valid runs analyzed.

| mode                | policy                    | trigger            | n  | PASS | VIOLATION | INCONCLUSIVE | TEST_ERROR | expected  | agreement |
| ------------------- | ------------------------- | ------------------ | -- | ---- | --------- | ------------ | ---------- | --------- | --------- |
| secure              | measure_enforcement       | membership_removal | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| secure              | measure_enforcement       | session_revocation | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| secure              | project_access_grace_5000 | membership_removal | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| secure              | project_access_grace_5000 | session_revocation | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| secure              | project_access_immediate  | membership_removal | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| secure              | project_access_immediate  | session_revocation | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| vuln_ignore_logout  | measure_enforcement       | membership_removal | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| vuln_ignore_logout  | measure_enforcement       | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_ignore_logout  | project_access_grace_5000 | membership_removal | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| vuln_ignore_logout  | project_access_grace_5000 | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_ignore_logout  | project_access_immediate  | membership_removal | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| vuln_ignore_logout  | project_access_immediate  | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_stale_cache    | measure_enforcement       | membership_removal | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_stale_cache    | measure_enforcement       | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_stale_cache    | project_access_grace_5000 | membership_removal | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| vuln_stale_cache    | project_access_grace_5000 | session_revocation | 10 | 10   | 0         | 0            | 0          | pass      | 10/10     |
| vuln_stale_cache    | project_access_immediate  | membership_removal | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_stale_cache    | project_access_immediate  | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_subscribe_only | measure_enforcement       | membership_removal | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_subscribe_only | measure_enforcement       | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_subscribe_only | project_access_grace_5000 | membership_removal | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_subscribe_only | project_access_grace_5000 | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_subscribe_only | project_access_immediate  | membership_removal | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |
| vuln_subscribe_only | project_access_immediate  | session_revocation | 10 | 0    | 10        | 0            | 0          | violation | 10/10     |

### F2 (vuln_stale_cache) enforcement interval on no_grace policies
Interval = (last probe the subject got, first later usable probe it missed), ms after R_ack.

- measure_enforcement / membership_removal (10/10 bracketed): low min 2734ms / median 2757ms / max 2771ms; high min 2991ms / median 3001ms / max 3016ms
- measure_enforcement / session_revocation (10/10 bracketed): low min 2731ms / median 2752ms / max 2769ms; high min 2992ms / median 3007ms / max 3020ms

### Leak depth on no_grace VIOLATION runs (probes leaked / probes sent)

- vuln_ignore_logout / measure_enforcement / session_revocation: 10 run(s), leaked min 20 / median 20 / max 20 of min 20 / median 20 / max 20 sent
- vuln_ignore_logout / project_access_immediate / session_revocation: 10 run(s), leaked min 5 / median 5 / max 5 of min 5 / median 5 / max 5 sent
- vuln_stale_cache / measure_enforcement / membership_removal: 10 run(s), leaked min 12 / median 12 / max 12 of min 20 / median 20 / max 20 sent
- vuln_stale_cache / measure_enforcement / session_revocation: 10 run(s), leaked min 12 / median 12 / max 12 of min 20 / median 20 / max 20 sent
- vuln_stale_cache / project_access_immediate / membership_removal: 10 run(s), leaked min 5 / median 5 / max 5 of min 5 / median 5 / max 5 sent
- vuln_stale_cache / project_access_immediate / session_revocation: 10 run(s), leaked min 5 / median 5 / max 5 of min 5 / median 5 / max 5 sent
- vuln_subscribe_only / measure_enforcement / membership_removal: 10 run(s), leaked min 20 / median 20 / max 20 of min 20 / median 20 / max 20 sent
- vuln_subscribe_only / measure_enforcement / session_revocation: 10 run(s), leaked min 20 / median 20 / max 20 of min 20 / median 20 / max 20 sent
- vuln_subscribe_only / project_access_immediate / membership_removal: 10 run(s), leaked min 5 / median 5 / max 5 of min 5 / median 5 / max 5 sent
- vuln_subscribe_only / project_access_immediate / session_revocation: 10 run(s), leaked min 5 / median 5 / max 5 of min 5 / median 5 / max 5 sent

