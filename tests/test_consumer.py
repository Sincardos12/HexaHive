import pytest

from hexahive.consumer import CommandConsumer
from hexahive.fencing import CoordinatorFenceStore


def make_store(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "consumer.db"))
    epoch = store.claim("coord-a", expected_epoch=0)
    for index in range(5):
        store.append_command(
            "coord-a", epoch, f"cmd-{index}", {"index": index}
        )
    return store


def test_consumer_processes_bounded_pages_and_resumes(tmp_path):
    store = make_store(tmp_path)
    seen = []
    consumer = CommandConsumer(
        store, "worker-a", lambda event: seen.append(event["payload"]["index"]),
        batch_size=2,
    )

    assert consumer.run_once() == 2
    assert consumer.run_once() == 2
    assert consumer.run_once() == 1
    assert consumer.run_once() == 0
    assert seen == [0, 1, 2, 3, 4]
    assert store.checkpoint("worker-a") == store.commands(limit=10)[-1]["event_id"]


def test_handler_failure_does_not_ack_failed_event(tmp_path):
    store = make_store(tmp_path)
    seen = []

    def fail_on_second(event):
        seen.append(event["command_id"])
        if event["command_id"] == "cmd-1":
            raise RuntimeError("simulated worker crash")

    consumer = CommandConsumer(store, "worker-a", fail_on_second, batch_size=5)
    with pytest.raises(RuntimeError, match="simulated worker crash"):
        consumer.run_once()

    assert store.checkpoint("worker-a") == store.commands(limit=1)[0]["event_id"]
    assert seen == ["cmd-0", "cmd-1"]

    recovered = []
    restarted = CommandConsumer(
        store, "worker-a", lambda event: recovered.append(event["command_id"]),
        batch_size=5,
    )
    assert restarted.run_once() == 4
    assert recovered == ["cmd-1", "cmd-2", "cmd-3", "cmd-4"]


def test_consumer_groups_are_isolated(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "groups.db"))
    for group in ("alpha", "beta"):
        epoch = store.claim(f"coord-{group}", expected_epoch=0, group_id=group)
        store.append_command(
            f"coord-{group}", epoch, f"cmd-{group}", {"group": group},
            group_id=group,
        )
    handled = []
    consumer = CommandConsumer(
        store, "same-worker", lambda event: handled.append(event["payload"]["group"]),
        group_id="alpha",
    )
    assert consumer.run_once() == 1
    assert handled == ["alpha"]
    assert store.checkpoint("same-worker", "beta") == 0


@pytest.mark.parametrize("batch_size", [0, -1, 1001, True])
def test_consumer_rejects_invalid_batch_size(tmp_path, batch_size):
    store = make_store(tmp_path)
    with pytest.raises(ValueError):
        CommandConsumer(store, "worker-a", lambda event: None, batch_size=batch_size)


def test_consumer_requires_callable_handler(tmp_path):
    store = make_store(tmp_path)
    with pytest.raises(ValueError, match="callable"):
        CommandConsumer(store, "worker-a", None)


def test_coordination_consumer_replays_pages_and_acknowledges_after_success():
    from hexahive.consumer import CoordinationCommandConsumer
    from hexahive.coordination import DeterministicFakeCoordinationAdapter
    from hexahive.dispatcher import FencedCommandDispatcher

    adapter = DeterministicFakeCoordinationAdapter()
    dispatcher = FencedCommandDispatcher(adapter, group_id="consumer-group")
    leader = dispatcher.acquire("coord-consumer")
    dispatcher.dispatch(leader, "c1", {"number": 1})
    dispatcher.dispatch(leader, "c2", {"number": 2})
    dispatcher.dispatch(leader, "c3", {"number": 3})

    handled = []
    consumer = CoordinationCommandConsumer(
        adapter, "consumer-1", handled.append,
        group_id="consumer-group", batch_size=2,
    )
    assert consumer.run_once() == 2
    assert [event["command_id"] for event in handled] == ["c1", "c2"]
    assert consumer.run_once() == 1
    assert [event["command_id"] for event in handled] == ["c1", "c2", "c3"]
    assert consumer.run_once() == 0


def test_coordination_consumer_does_not_ack_failed_handler():
    from hexahive.consumer import CoordinationCommandConsumer
    from hexahive.coordination import DeterministicFakeCoordinationAdapter
    from hexahive.dispatcher import FencedCommandDispatcher

    adapter = DeterministicFakeCoordinationAdapter()
    dispatcher = FencedCommandDispatcher(adapter)
    leader = dispatcher.acquire("coord-consumer")
    event_id = dispatcher.dispatch(leader, "c1", {"number": 1})

    def fail(_event):
        raise RuntimeError("handler failed")

    consumer = CoordinationCommandConsumer(adapter, "consumer-1", fail)
    with pytest.raises(RuntimeError, match="handler failed"):
        consumer.run_once()
    assert adapter.read_checkpoint("consumer-1") == 0
    assert adapter.read_commands(after_event_id=0)[0]["event_id"] == event_id
