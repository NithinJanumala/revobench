# Cost table

- **median_runtime_ms** = span from first to last observation in a single run
  (does not include adapter aclose, lab server start, or docker wait).
- **median_interactions** = count of observed HTTP/WS events per run (login,
  subscribe, publish, probe, read, reconnect, received message, ...).
- **adapter_LOC** = non-blank, non-comment-only lines in tester/adapters/<target>.py
  (the whole adapter, not just the delta vs. the base class).
- **setup_issues** = count of rows mentioning the target in the reproduction effort
  log of docs/notes.md (first-time environment / protocol obstacles).

| target     | n_runs | median_runtime_ms | median_interactions | adapter_LOC | setup_issues |
| ---------- | ------ | ----------------- | ------------------- | ----------- | ------------ |
| mattermost | 40     | 32231             | 74                  | 131         | 4            |
| tomcat     | 20     | 11122             | 34                  | 129         | 6            |
| rocketchat | 20     | 324               | 8                   | 132         | 6            |
| lab        | 240    | 7869              | 64                  | 114         | 0            |

