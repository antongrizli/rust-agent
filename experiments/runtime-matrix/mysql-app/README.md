# MySQL 8.4 runtime fixture

Run `sh experiments/runtime-matrix/mysql-app/run.sh` after building the Linux agent.
Pass `mysql` or `mysql_async` to select one driver. Set `OFFLINE=1` after caching
both Docker images and Cargo dependencies. Use `MYSQL_SINGLE=1` for diagnosis.

The stripped release binary runs two HTTP requests on a single Tokio thread.
Each request opens its own TCP connection and starts a transaction. A barrier
keeps both transactions open before either executes its prepared SELECT.
MySQL then raises error 1644 (SQLSTATE 45000) and the client rolls back.
The disposable server shares only loopback with the runner, with no published ports.

Each request must produce one HTTP client root, one HTTP server child and
five direct MySQL children including the driver's session query. The checker
requires the correct lane alias, redacted error SQL, SQLSTATE and no extra spans.
Run `python3 -B -m unittest discover -s experiments/runtime-matrix/mysql-app`
for offline verifier tests.
