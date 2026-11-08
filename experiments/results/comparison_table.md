# Baselines + ablations comparison

Re-judged 300 valid, non-exploratory runs from the same saved evidence.
B1-B3 are **derived from the same observations as revobench** (no extra sensing).
Exploratory cells (advisory silent) are excluded from accuracy.

## ALL (n_viol=160, n_pass=140)

| method                 | TP  | FN  | INC(v) | ERR(v) | TN  | FP  | INC(p) | ERR(p) | correct | wrong | no-decision |
| ---------------------- | --- | --- | ------ | ------ | --- | --- | ------ | ------ | ------- | ----- | ----------- |
| revobench              | 159 | 0   | 0      | 1      | 139 | 0   | 0      | 1      | 298     | 0     | 2           |
| B1_handshake_reconnect | 10  | 149 | 0      | 1      | 139 | 0   | 0      | 1      | 149     | 149   | 2           |
| B2_naive_single_probe  | 129 | 20  | 10     | 1      | 129 | 0   | 10     | 1      | 258     | 20    | 22          |
| B3_socket_liveness     | 149 | 0   | 10     | 1      | 19  | 110 | 10     | 1      | 168     | 110   | 22          |
| AB_no_control          | 159 | 0   | 0      | 1      | 139 | 0   | 0      | 1      | 298     | 0     | 2           |
| AB_no_nonce            | 159 | 0   | 0      | 1      | 139 | 0   | 0      | 1      | 298     | 0     | 2           |
| AB_no_deadline         | 159 | 0   | 0      | 1      | 119 | 20  | 0      | 1      | 278     | 20    | 2           |
| AB_no_inconclusive     | 159 | 0   | 0      | 1      | 139 | 0   | 0      | 1      | 298     | 0     | 2           |

## lab (n_viol=130, n_pass=110)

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

## real:mattermost (n_viol=10, n_pass=10)

| method                 | TP | FN | INC(v) | ERR(v) | TN | FP | INC(p) | ERR(p) | correct | wrong | no-decision |
| ---------------------- | -- | -- | ------ | ------ | -- | -- | ------ | ------ | ------- | ----- | ----------- |
| revobench              | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| B1_handshake_reconnect | 0  | 10 | 0      | 0      | 10 | 0  | 0      | 0      | 10      | 10    | 0           |
| B2_naive_single_probe  | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| B3_socket_liveness     | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| AB_no_control          | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| AB_no_nonce            | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| AB_no_deadline         | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| AB_no_inconclusive     | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |

## real:rocketchat (n_viol=10, n_pass=10)

| method                 | TP | FN | INC(v) | ERR(v) | TN | FP | INC(p) | ERR(p) | correct | wrong | no-decision |
| ---------------------- | -- | -- | ------ | ------ | -- | -- | ------ | ------ | ------- | ----- | ----------- |
| revobench              | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| B1_handshake_reconnect | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| B2_naive_single_probe  | 0  | 0  | 10     | 0      | 0  | 0  | 10     | 0      | 0       | 0     | 20          |
| B3_socket_liveness     | 0  | 0  | 10     | 0      | 0  | 0  | 10     | 0      | 0       | 0     | 20          |
| AB_no_control          | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| AB_no_nonce            | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| AB_no_deadline         | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |
| AB_no_inconclusive     | 10 | 0  | 0      | 0      | 10 | 0  | 0      | 0      | 20      | 0     | 0           |

## real:tomcat (n_viol=10, n_pass=10)

| method                 | TP | FN | INC(v) | ERR(v) | TN | FP | INC(p) | ERR(p) | correct | wrong | no-decision |
| ---------------------- | -- | -- | ------ | ------ | -- | -- | ------ | ------ | ------- | ----- | ----------- |
| revobench              | 9  | 0  | 0      | 1      | 9  | 0  | 0      | 1      | 18      | 0     | 2           |
| B1_handshake_reconnect | 0  | 9  | 0      | 1      | 9  | 0  | 0      | 1      | 9       | 9     | 2           |
| B2_naive_single_probe  | 9  | 0  | 0      | 1      | 9  | 0  | 0      | 1      | 18      | 0     | 2           |
| B3_socket_liveness     | 9  | 0  | 0      | 1      | 9  | 0  | 0      | 1      | 18      | 0     | 2           |
| AB_no_control          | 9  | 0  | 0      | 1      | 9  | 0  | 0      | 1      | 18      | 0     | 2           |
| AB_no_nonce            | 9  | 0  | 0      | 1      | 9  | 0  | 0      | 1      | 18      | 0     | 2           |
| AB_no_deadline         | 9  | 0  | 0      | 1      | 9  | 0  | 0      | 1      | 18      | 0     | 2           |
| AB_no_inconclusive     | 9  | 0  | 0      | 1      | 9  | 0  | 0      | 1      | 18      | 0     | 2           |

## Per-case verdict distribution (real targets)

| case                                          | expected  | method                 | PASS | VIOLATION | INCONCLUSIVE | TEST_ERROR | n  |
| --------------------------------------------- | --------- | ---------------------- | ---- | --------- | ------------ | ---------- | -- |
| mattermost:10.11.17/global_session_revocation | violation | revobench              | 0    | 10        | 0            | 0          | 10 |
| mattermost:10.11.17/global_session_revocation | violation | B1_handshake_reconnect | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.17/global_session_revocation | violation | B2_naive_single_probe  | 0    | 10        | 0            | 0          | 10 |
| mattermost:10.11.17/global_session_revocation | violation | B3_socket_liveness     | 0    | 10        | 0            | 0          | 10 |
| mattermost:10.11.17/global_session_revocation | violation | AB_no_control          | 0    | 10        | 0            | 0          | 10 |
| mattermost:10.11.17/global_session_revocation | violation | AB_no_nonce            | 0    | 10        | 0            | 0          | 10 |
| mattermost:10.11.17/global_session_revocation | violation | AB_no_deadline         | 0    | 10        | 0            | 0          | 10 |
| mattermost:10.11.17/global_session_revocation | violation | AB_no_inconclusive     | 0    | 10        | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | revobench              | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | B1_handshake_reconnect | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | B2_naive_single_probe  | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | B3_socket_liveness     | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | AB_no_control          | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | AB_no_nonce            | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | AB_no_deadline         | 10   | 0         | 0            | 0          | 10 |
| mattermost:10.11.18/global_session_revocation | pass      | AB_no_inconclusive     | 10   | 0         | 0            | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | revobench              | 0    | 10        | 0            | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | B1_handshake_reconnect | 0    | 10        | 0            | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | B2_naive_single_probe  | 0    | 0         | 10           | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | B3_socket_liveness     | 0    | 0         | 10           | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | AB_no_control          | 0    | 10        | 0            | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | AB_no_nonce            | 0    | 10        | 0            | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | AB_no_deadline         | 0    | 10        | 0            | 0          | 10 |
| rocketchat:7.13.7/user_deactivation           | violation | AB_no_inconclusive     | 0    | 10        | 0            | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | revobench              | 10   | 0         | 0            | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | B1_handshake_reconnect | 10   | 0         | 0            | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | B2_naive_single_probe  | 0    | 0         | 10           | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | B3_socket_liveness     | 0    | 0         | 10           | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | AB_no_control          | 10   | 0         | 0            | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | AB_no_nonce            | 10   | 0         | 0            | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | AB_no_deadline         | 10   | 0         | 0            | 0          | 10 |
| rocketchat:7.13.8/user_deactivation           | pass      | AB_no_inconclusive     | 10   | 0         | 0            | 0          | 10 |
| tomcat:9.0.120/logout                         | violation | revobench              | 0    | 9         | 0            | 1          | 10 |
| tomcat:9.0.120/logout                         | violation | B1_handshake_reconnect | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.120/logout                         | violation | B2_naive_single_probe  | 0    | 9         | 0            | 1          | 10 |
| tomcat:9.0.120/logout                         | violation | B3_socket_liveness     | 0    | 9         | 0            | 1          | 10 |
| tomcat:9.0.120/logout                         | violation | AB_no_control          | 0    | 9         | 0            | 1          | 10 |
| tomcat:9.0.120/logout                         | violation | AB_no_nonce            | 0    | 9         | 0            | 1          | 10 |
| tomcat:9.0.120/logout                         | violation | AB_no_deadline         | 0    | 9         | 0            | 1          | 10 |
| tomcat:9.0.120/logout                         | violation | AB_no_inconclusive     | 0    | 9         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | revobench              | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | B1_handshake_reconnect | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | B2_naive_single_probe  | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | B3_socket_liveness     | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | AB_no_control          | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | AB_no_nonce            | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | AB_no_deadline         | 9    | 0         | 0            | 1          | 10 |
| tomcat:9.0.121/logout                         | pass      | AB_no_inconclusive     | 9    | 0         | 0            | 1          | 10 |

