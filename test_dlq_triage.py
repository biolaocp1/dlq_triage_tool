
from dlq_triage import DLQMessage, triage, can_reprocess

def msgs():
    return [
        DLQMessage("m1","2026-08-01T10:00:00Z","orders",{"order_id":1},"KeyError","customer_tier","stack-A",3),
        DLQMessage("m2","2026-08-01T10:01:00Z","orders",{"order_id":2},"KeyError","customer_tier","stack-A",3),
        DLQMessage("m3","2026-08-01T10:02:00Z","orders",{"order_id":3},"KeyError","customer_tier","stack-A",3),
        DLQMessage("m4","2026-08-01T10:03:00Z","orders",{"order_id":4},"ValidationError","missing required field: currency","stack-B",0),
    ]

def test_recurring_application_bug_high_confidence():
    f={x.message_id:x for x in triage(msgs())}
    assert f["m1"].category=="application_bug"
    assert f["m1"].bug_likelihood=="high"
    assert f["m1"].recurrence_count==3

def test_one_off_bad_input_stays_low_bug_likelihood():
    f={x.message_id:x for x in triage(msgs())}
    assert f["m4"].category=="bad_input"
    assert f["m4"].bug_likelihood=="low"

def test_reprocessing_blocked_until_issue_resolved():
    ms=msgs(); f={x.message_id:x for x in triage(ms)}
    d=can_reprocess(ms[0],f["m1"],issue_resolved=False,idempotency_verified=True)
    assert not d.allowed

def test_application_bug_requires_idempotency_check():
    ms=msgs(); f={x.message_id:x for x in triage(ms)}
    d=can_reprocess(ms[0],f["m1"],issue_resolved=True,idempotency_verified=False)
    assert not d.allowed

def test_bad_input_requires_corrected_payload():
    ms=msgs(); f={x.message_id:x for x in triage(ms)}
    d=can_reprocess(ms[3],f["m4"],issue_resolved=True,idempotency_verified=True,payload_corrected=False)
    assert not d.allowed
