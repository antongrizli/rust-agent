# PostgreSQL transaction matrix

Run `sh experiments/runtime-matrix/pg-app/run.sh` from the repository root.
With cached images and crates use `OFFLINE=1`. Optional arguments select
`sqlx`, `sea-orm` or `diesel`. The client shares the loopback interface of
a disposable PostgreSQL 16 container. No host ports or existing databases are used.

Two Tokio handlers synchronize after BEGIN. Each reads back a bound parameter,
triggers SQLSTATE 22P02 and rolls back. The verifier checks the query alias,
error, parent IDs, trace IDs, span counts and absence of SECRET_ values.
Set PG_SINGLE=1 for one handler.

Diesel configures two connections during a separate warm-up HTTP request.
All four SET spans must belong to that request.
The default matrix also runs `diesel-eager`. It opens both connections
before HTTP traffic. Each observed PQconnectdb call must produce one
postgresql.connect client root with two startup SET children.
