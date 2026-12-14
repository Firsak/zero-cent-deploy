# Kill switch state contract (schema 1 and 2)

`state.schema.json` (JSON Schema 2020-12) describes `gs://zcd-state-<projnum>/killswitch/state.json`,
the single authority of the kill switch. Python (`zcd_killswitch/state.py`)
and the Rust CLI must read and write it byte for byte the same way.
`graduate-prices.schema.json` describes the prices object of a graduated app
(`killswitch/graduate-prices.json`, Python `zcd_killswitch/prices.py`), with the same encoding.

Schema 1 is the state of a zero-cost project. Schema 2 is the state of the paid project of a
graduated app (`zcd graduate`): schema 1 plus the `graduate` object. Both readers accept both.

## Encoding

- Canonical JSON: sorted keys, 2-space indent, `": "` and `","` separators, UTF-8 without ASCII
  escaping, trailing `\n`. Python: `json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False)`.
- Every field is always present; absent values are `null`. Unknown keys or a `schema` other than
  the integer `1` or `2` (`1.0` included) make the object corrupt (the kill switch moves it aside and
  rebuilds it). Two exceptions: `scaling` of `intent` and `restore_pending`, and `alerted` of
  `intent`, are written only when they hold an entry, and both readers take a missing key as
  empty (`{}`, `[]`), so objects written before the keys existed stay valid in both directions.
- `tripwire` (top level) is written only when it is set, and both readers take a missing key
  (or `null`) as the defaults: the traffic tripwire on at 10 % of the budget per hour, no fast
  alerts, never tripped. Inside it every field is always present.
- `graduate` (top level): present exactly in schema 2. Schema 1 with a `graduate` object, or
  schema 2 without one (missing or `null`), is corrupt; schema 1 with `"graduate": null` reads as
  schema 1 without it. Writers derive `schema` from it, so the two never disagree. Inside it
  every field is always present. JSON Schema compares numbers by value, so it accepts
  `"schema": 2.0`; both readers refuse it.
- Schema version: still `1`, although `intent.unlink_requested_at` (and its copy in
  `restore_pending`) was added after the first version of this contract. Nothing is released or
  deployed yet, so no object without the key exists. From v0.1 on, a new or changed
  field needs a new `schema` value, or both readers must accept the missing key as `null`.
- Money: decimal string, no exponent, no trailing zeros, no `-0` (`"0.55"`, `"1"`, `"0.02"`).
  `Decimal` in Python, never a float.
- Interval keys (`cost_at_ack`, `trip_interval`, `last_interval_seen`, `acked_through_interval`):
  the raw `costIntervalStart` string of a budget message. Compare them as timestamps, not strings.
- Timestamps written by zcd: UTC `YYYY-MM-DDTHH:MM:SSZ`. Readers accept any RFC 3339 timestamp.
- Keys: services are full Cloud Run names `projects/<p>/locations/<region>/services/<id>`; VMs are
  `projects/<p>/zones/<zone>/instances/<name>` (sorted, unique); sites are Hosting site ids.
- Prior ingress: Cloud Run v2 enum, never `INGRESS_TRAFFIC_INTERNAL_ONLY`. Unknown values are
  stored as `INGRESS_TRAFFIC_ALL`.
- Prior scaling (`intent.scaling`, service name → object): the service-level `Service.scaling`
  of Cloud Run v2 before the kill switch set it to keep no instance: `AUTOMATIC` with
  `minInstanceCount` 0 (the maximum kept), or for a `MANUAL` one `MANUAL` with
  `manualInstanceCount` 0. `scaling_mode` is `AUTOMATIC` or `MANUAL` (an unknown mode is stored as
  `MANUAL`), `min_instance_count` an integer (0 when the API left it out),
  `max_instance_count` and `manual_instance_count` an integer or `null` (left out by the API;
  never sent back on restore). Only services whose service-level scaling kept instances running
  are recorded, already internal ones included.
- Reported services (`intent.alerted`, sorted, unique): services the kill switch already
  reported in this trip as left running (a revision template that keeps instances or CPU, a
  service running as `zcd-dispatch@`, which it may not act as). Each is reported once per trip;
  `zcd revive` drops the list (it is never copied into `restore_pending`).

## Field semantics the schema cannot express

- `trip_level >= 50` always has a non-null `intent` (written first).
- `trip_interval`: interval in which the current `trip_level` was last reached. The kill switch
  moves it forward when level 100 is reached again in a newer interval. Unlink needs
  `hard_stop.mode = on`, `hard_stop.project_id` = the kill switch's own project,
  `trip_level = 100`, `trip_interval` = message interval = `last_interval_seen`, and a
  `billing_account` in the intent (recorded in the same CAS write as `status = unlinking` if it
  was missing, e.g. after a rebuild).
- `intent.status`: `acting` (reversible stops), `unlinking` (unlink started), `done` (unlinked).
  `intent.unlink_requested_at`: set in the same CAS write as `status = unlinking`, right before
  the unlink call (billing is still on, so it lands); `null` otherwise. When the call fails, the
  kill switch asks `getBillingInfo` at once: billing off → `status = done`; billing still on →
  `unlink_requested_at = null` again (`status` stays `unlinking`), so the next attempt is a plain
  retry however late it comes; that check failing too → the timestamp stays. Every
  attempt that cannot read `getBillingInfo` (after a failed call or before the call) while
  `status = unlinking` moves a non-null timestamp to "now" (best effort), so the 30 minutes count
  from the last attempt that could not tell whether the unlink happened. With
  billing enabled again (a human re-linked it), the kill switch does not unlink a second time in
  the same `trip_interval` if `status = done`, or if `status = unlinking` and
  `unlink_requested_at` is more than 30 minutes old (the unlink went through, the `done` write
  was lost); inside the 30 minutes, or with `null`, it retries. 30 minutes exceed the
  worst gap between two attempts (Pub/Sub max backoff 600 s + unlink deadline 540 s + the call).
  Moving `trip_interval` forward on a new 100 % resets `status = acting` and
  `unlink_requested_at = null`. `zcd revive` copies both into `restore_pending`.
- `restore_pending` = intent fields + `restored{services, sites, vms}`. If the project trips again
  mid-restore, the kill switch copies the still-unrestored items into the new intent. A service
  is one item whether it is in `services`, `scaling` or both: `zcd revive` restores its scaling
  and its ingress, then marks it in `restored.services`.
- `zcd revive` step 2 writes (both modes): `ack.acked_through_interval = last_interval_seen`,
  `ack.tripped_level = trip_level`, `ack.cost_at_ack` = highest history cost of the current
  interval (`"0"` if none) and of the previous billing month (only if history has it),
  `trip_level = 0`, `restore_pending = intent` with empty `restored`, `intent = null`; it keeps
  `tripped_at`, `trip_key`, `trip_interval`. If the existing ack has the same
  `acked_through_interval` (a second revive in one interval), the ack never weakens: `tripped_level = max(old, new)`, `cost_at_ack[I] = max(old, new)` for every interval, and
  intervals only the old ack had are kept; `mode` and `raised_at` come from the new revive, and
  so does `budget_amount`, except that raise → raise keeps the larger amount (a lower
  `--raise-budget` than the one already acked in the interval is refused before anything is
  written). Otherwise the new ack replaces the old one.
- Cost floor: if the trip happened in the current interval (`trip_interval` =
  `last_interval_seen`) and no history record of that interval reaches the trip threshold (a real
  record judged by its own `budget`, or by B below if it has none; a `test` record at the trip level or higher disables the
  floor), `cost_at_ack` of the current interval is `max(history, threshold)`. The threshold
  follows the ack in effect before the trip: `trip_level/100·B`; relative `c0 + level/100·B` after
  a rearm ack that had that threshold fire; `max(level/100·B, c0)` after a raise ack. B: the
  Budgets API amount before any raise, else the newest record's `budget`, else a raised ack's
  `budget_amount`, else 1. `raise_budget` also sets `budget_amount` and
  `raised_at`; `rearm` leaves them `null`. A budget reset (`zcd init`) sets `mode = rearm` and
  clears only `budget_amount` and `raised_at`.
- `tripwire`: `percent_per_hour` (`zcd init --tripwire`, an integer 0..100, `null` = the
  default 10, 0 = off) is the threshold of the traffic tripwire as a share of the budget per
  hour (at least 0.05 per hour); `fast_alerts` is `true` while zcd's alert policies exist
  (`zcd init --fast-alerts`). `zcd init` writes both with a CAS write and mirrors them in the
  project labels `zcd-tripwire=<percent>|off` and `zcd-fast-alerts=on|off`, after the state.
  `tripped` is set by the kill switch in the same CAS write that raises `trip_level` to 50 for
  the tripwire (`source` `metrics`: its Cloud Monitoring reading on a budget message, with the
  estimated spend per hour `rate` and the `threshold`; `source` `alert`: an opened incident of
  zcd's alert policy, `rate` and `threshold` `null`), and cleared (`null`) when a budget message
  raises the level. The tripwire never raises the level above 50. `zcd revive` writes
  `acked_at` = now (the tripwire then counts only traffic after it) and keeps `tripped`, like
  `trip_key`; while `tripped` is set and `trip_level >= 50`, revive applies no cost floor (the
  trip was not a spend threshold). A history line of a tripwire trip has `"source": "tripwire"`
  and no `cost` (key `"<interval>|tripwire|<at>"`), so spend readers skip it.
- `rebuilt = true`: reconstructed from mirrors (`zcd-ks-level`, `zcd-prev-ingress`,
  `zcd-prev-scaling`, `zcd-hard-stop`): no ack, no billing account, sites without version or
  config, no VMs, consent fields `null`. `trip_level` = max(valid `zcd-ks-level`, 50 if any
  `zcd-prev-ingress`, `zcd-prev-scaling` or `SITE_DISABLE` is left). `tripwire` follows the
  `zcd-tripwire` and `zcd-fast-alerts` mirrors (absent or invalid: the defaults). Only
  `zcd doctor --repair-state` clears it.

- `graduate` (schema 2): written by `zcd graduate` in the paid project of `app`.
  `ceiling` (> 0) is the monthly ceiling and `fixed_monthly` (>= 0) the fixed monthly cost a stop
  does not remove (a database instance and disk, stored data), both in `currency`, the billing
  account's ISO 4217 code in upper case. The kill switch takes the ceiling from here, never from
  the `budgetAmount` of a message. `on_ceiling`: `alert` (nothing closes; `ceiling_alert`
  records the message that reached the ceiling, `{interval, cost, at}`, with a CAS write),
  `stop` (the default: reversible stop) or `unlink` (reversible stop, billing unlink at 100 %).
  `hard_stop.mode` is `on` exactly when `on_ceiling` is `unlink`; anything else is corrupt, and
  `hard_stop` is the authority. `budget_id`: the guard budget, whose messages carry it as the
  `budgetId` attribute. `prices_sha256`: lower-case hex sha256 of the bytes of the prices object
  the ceiling was planned with. The project labels `zcd-graduate=<app>` and
  `zcd-grad-ceiling`, `zcd-grad-fixed` (minor units), `zcd-grad-currency` (lower case),
  `zcd-grad-on-ceiling`, `zcd-grad-budget` and `zcd-grad-prices` (first 12 hex digits of the
  hash) mirror it. `zcd downgrade` removes `graduate`, which writes schema 1 again.

## Prices object of a graduated app

`killswitch/graduate-prices.json` in the state bucket of the paid project: `{schema: 2, currency,
fetched_at, reserve_min, items: {<Catalog SKU ID>: {kind, unit, price}}}`. The CLI writes it (create stage of
`zcd graduate`, on every new plan of that stage) with list prices of the Cloud Billing Catalog
API in the billing account's currency, without free tier; the traffic tripwire reads it. A
separate object survives a corrupt `state.json`.

- `kind` says what the SKU prices (`run-cpu-active`, `run-memory-active`, `run-cpu-idle`,
  `run-memory-idle`, `run-requests`, `hosting-egress`, `firestore-reads`, `firestore-writes`,
  `firestore-deletes`, `firestore-storage`, `sql-instance`, `sql-storage`, `sql-backup`); each
  kind appears at most once (both readers check it, JSON Schema cannot). `unit` is the Catalog
  usage unit, `price` the price of one unit, a money string >= 0. `items` is never empty.
- `reserve_min` (schema 2): the smallest reserve of the ceiling for spend outside Cloud Run, 1 EUR
  in the account's currency (the ratio of one Cloud Run SKU priced in EUR and in that currency,
  rounded up to its minor unit), a money string > 0. The CLI refuses a ceiling plan without it.
- Its sha256 over the canonical bytes is `graduate.prices_sha256`. A reader trusts the object
  only when the hash of the bytes it read and the currency match the state; otherwise it must
  not estimate spend from it (fail closed).

## Other objects in the bucket

| Object | Written by | Content |
|---|---|---|
| `killswitch/state.corrupt-<YYYYMMDDTHHMMSSffffffZ>.json` | kill switch | raw bytes of an unparseable state |
| `killswitch/trips/<ts>.json` | `zcd revive` | archived state when `restore_pending` is cleared |
| `history/<YYYY-MM>.jsonl` | kill switch | one compact JSON line per new spend value; `YYYY-MM` of `costIntervalStart` in America/Los_Angeles; key `"<interval>\|<cost>"`; a graduated app's line has `rate` (spend per hour at list prices the ceiling threshold used) when one was estimated, and `zcd revive` checks the threshold with the newest one (none: 0, with a warning) |
| `rejected/<YYYY-MM-DDTHH>Z.json` | kill switch | one malformed push body sample per UTC hour (≤ 64 KiB) |
| `killswitch/graduate-prices.json` | `zcd graduate` | prices of a graduated app (above) |

Label mirrors use the codec of `crates/zcd-gcp/src/labels.rs`: `zcd-ks-level=0|50|100`,
`zcd-prev-ingress=all|internal-and-cloud-load-balancing` (never `internal`), `zcd-hard-stop=on|off`.
`zcd-prev-scaling=<auto|manual>-min<n>[-max<n>][-manual<n>]` (e.g. `auto-min2-max20`,
`manual-min0-manual3`) keeps every field of a prior scaling; the kill switch writes and reads it,
`zcd revive` removes it with `zcd-prev-ingress`.

## Golden files

`../tests/fixtures/state/*.json`: `fresh`, `tripped50`, `tripped100_unlinking`, `revived_rearm`,
`revived_raise_budget`, `revived_floor` (0 → 1.05 in one message, its history record lost, then
revive: the floor `"1"`), `restore_pending_midway`, `rebuilt`, `tripped50_scaling` (instances
kept at the service level: their prior scaling in the intent; a template that keeps an instance
in `alerted`), `restore_pending_scaling`, `tripped50_tripwire` (a tiny spend while Hosting
serves 2 GiB an hour: the tripwire trips at 50), `revived_tripwire` (its revive: `acked_at`, no
floor), `tripped50_alert` (an opened incident; settings percent 25 and fast alerts on) and
`fresh_tripwire_off` (`zcd init --tripwire off`); schema 2: `graduate_fresh` (`on_ceiling`
stop), `graduate_tripped50` (9 of the ceiling 10 spent with a fixed cost of 8), `graduate_alert`
(`ceiling_alert` recorded, nothing closed) and `graduate_unlink` (hard stop on, unlinked). Files
named `corrupt_*` (`corrupt_v1_with_graduate`, `corrupt_v2_without`) must be refused by both
readers. `../tests/fixtures/prices/*.json` are the prices goldens (`corrupt_*` refused), with
their hashes in `SHA256SUMS`; `../tests/fixtures/graduate_states.jsonl` is a seeded corpus of
valid and broken schema 2 objects that both readers must judge alike. `tests/test_golden.py` regenerates
each one from a deterministic scenario run through the real reconciler and compares bytes. After an
intended format change: `ZCD_UPDATE_GOLDEN=1 python -m pytest tests/test_golden.py --no-cov`.
