# Baselines + ablations comparison — lab only (secure + 3 mutants)

Re-judged 240 valid runs, re-derived from the same saved evidence as `comparison_table.md` (no extra sensing).
B1-B3 are **derived from the same observations as revobench**.
Exploratory cells (advisory silent) are excluded from accuracy.

## confusion (n_viol=130, n_pass=110)

| method                 | TP  | FN  | INC(v) | ERR(v) | TN  | FP  | INC(p) | ERR(p) | correct | wrong | no-decision |
| ---------------------- | --- | --- | ------ | ------ | --- | --- | ------ | ------ | ------- | ----- | ----------- |
| revobench              | 130 | 0   | 0      | 0      | 110 | 0   | 0      | 0      | 240     | 0     | 0           |
| B1_handshake_reconnect | 0   | 130 | 0      | 0      | 110 | 0   | 0      | 0      | 110     | 130   | 0           |
| B2_naive_single_probe  | 110 | 20  | 0      | 0      | 110 | 0   | 0      | 0      | 220     | 20    | 0           |
| B3_socket_liveness     | 130 | 0   | 0      | 0      | 0   | 110 | 0      | 0      | 130     | 110   | 0           |
| AB_no_control          | 130 | 0   | 0      | 0      | 110 | 0   | 0      | 0      | 240     | 0     | 0           |
| AB_no_nonce            | 130 | 0   | 0      | 0      | 110 | 0   | 0      | 0      | 240     | 0     | 0           |
| AB_no_deadline         | 130 | 0   | 0      | 0      | 90  | 20  | 0      | 0      | 220     | 20    | 0           |
| AB_no_inconclusive     | 130 | 0   | 0      | 0      | 110 | 0   | 0      | 0      | 240     | 0     | 0           |

