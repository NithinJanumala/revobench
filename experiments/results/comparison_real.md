# Baselines + ablations comparison — real targets (Mattermost + Tomcat + Rocket.Chat; exploratory excluded)

Re-judged 60 valid runs, re-derived from the same saved evidence as `comparison_table.md` (no extra sensing).
B1-B3 are **derived from the same observations as revobench**.
Exploratory cells (advisory silent) are excluded from accuracy.

## confusion (n_viol=30, n_pass=30)

| method                 | TP | FN | INC(v) | ERR(v) | TN | FP | INC(p) | ERR(p) | correct | wrong | no-decision |
| ---------------------- | -- | -- | ------ | ------ | -- | -- | ------ | ------ | ------- | ----- | ----------- |
| revobench              | 29 | 0  | 0      | 1      | 29 | 0  | 0      | 1      | 58      | 0     | 2           |
| B1_handshake_reconnect | 10 | 19 | 0      | 1      | 29 | 0  | 0      | 1      | 39      | 19    | 2           |
| B2_naive_single_probe  | 19 | 0  | 10     | 1      | 19 | 0  | 10     | 1      | 38      | 0     | 22          |
| B3_socket_liveness     | 19 | 0  | 10     | 1      | 19 | 0  | 10     | 1      | 38      | 0     | 22          |
| AB_no_control          | 29 | 0  | 0      | 1      | 29 | 0  | 0      | 1      | 58      | 0     | 2           |
| AB_no_nonce            | 29 | 0  | 0      | 1      | 29 | 0  | 0      | 1      | 58      | 0     | 2           |
| AB_no_deadline         | 29 | 0  | 0      | 1      | 29 | 0  | 0      | 1      | 58      | 0     | 2           |
| AB_no_inconclusive     | 29 | 0  | 0      | 1      | 29 | 0  | 0      | 1      | 58      | 0     | 2           |

