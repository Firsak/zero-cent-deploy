"""Zero Cent Deploy budget kill switch.

Core modules have no Google imports:
- `state`: the authoritative `killswitch/state.json` model, its canonical JSON and history objects;
- `reconcile`: `level(msg)` and the one-way reconcile, steps 0–9;
- `ports`: `typing.Protocol` interfaces that the REST adapters implement.

Runtime modules (google-auth + requests + functions-framework):
- `actions`: the REST adapters of every port, identity from `K_SERVICE` + the metadata server;
- `main`: the functions-framework HTTP target `handle` (Pub/Sub push → reconcile → HTTP status).
"""
