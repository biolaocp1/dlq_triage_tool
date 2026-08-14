# DLQ Triage and Safe Reprocessing Tool

Categorizes DLQ messages, clusters recurring failure signatures, distinguishes likely
systemic bugs from isolated bad data, and gates replay safely.

Categories:
- application_bug
- bad_input
- dependency_failure
- data_or_idempotency
- unknown

Safe reprocessing requires the underlying issue to be resolved. Application/dependency/
idempotency-related cases additionally require idempotency and side-effect safety review.
Bad-input cases require a corrected payload.

Run:
`python dlq_triage.py --messages dlq_messages.json --out diagnostic_output`

Tests:
`pytest -q`

For production, replay approved messages only through the normal idempotent consumer path
and record the replay request/result in an audit log.
