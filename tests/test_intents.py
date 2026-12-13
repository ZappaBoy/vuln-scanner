"""Intent queue: signature dedup, caps and lifecycle."""

from vuln_scanner.agents.intents import Intent, IntentQueue, IntentStatus


def _intent(objective="Probe /admin", target="https://lab.test", role="web") -> Intent:
    return Intent(objective=objective, target=target, role=role)


def test_signature_dedup():
    queue = IntentQueue(max_intents=10)
    assert queue.add(_intent()) is not None
    assert queue.add(_intent()) is None
    assert queue.pending_count() == 1


def test_max_intents_cap():
    queue = IntentQueue(max_intents=1)
    assert queue.add(_intent("a")) is not None
    assert queue.add(_intent("b")) is None


def test_claim_complete_and_fail():
    queue = IntentQueue(max_intents=10)
    first = queue.add(_intent("a"))
    second = queue.add(_intent("b"))
    claimed = queue.claim()
    assert claimed.id == first.id
    assert claimed.status == IntentStatus.CLAIMED
    queue.complete(claimed.id)
    assert queue.pending_count() == 1
    claimed2 = queue.claim()
    assert claimed2.id == second.id
    queue.fail(claimed2.id, "boom")
    assert queue.pending_count() == 0


def test_priority_order():
    queue = IntentQueue(max_intents=10)
    low = queue.add(_intent("low", target="https://a.test", role="web"), priority=5)
    high = queue.add(_intent("high", target="https://b.test", role="web"), priority=1)
    assert queue.claim().id == high.id
    assert queue.claim().id == low.id
