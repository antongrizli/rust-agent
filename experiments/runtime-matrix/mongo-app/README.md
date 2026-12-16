# MongoDB Rust driver

Build the Linux agent first. Run `sh experiments/runtime-matrix/mongo-app/run.sh`
from the repository root. Set `OFFLINE=1` after caching Cargo dependencies and
the Rust and MongoDB 7 images. The server uses an isolated network namespace
shared only with the test process and exposes no host ports.

Two concurrent HTTP requests share a driver pool. Each inserts and reads back
a document in its own collection, then issues an invalid find and requires
MongoDB code 2 (BadValue). The checker requires exactly two independent
HTTP CLIENT → SERVER trees with three ordered MongoDB CLIENT children each,
including error metadata and no secret marker in JSONL. Set `MONGO_SINGLE=1`
for a single-request diagnostic. Run `python3 -B -m unittest` in this directory
for the offline checker tests.
