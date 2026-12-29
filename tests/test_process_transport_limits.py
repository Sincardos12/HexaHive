

def test_tcp_transport_bounds_concurrent_handlers(tmp_path):
    members, service = _setup(tmp_path)
    with LocalTcpVoteCoordinator(service, max_workers=1) as coordinator:
        stalled = socket.create_connection(coordinator.address, timeout=2)
        try:
            # Occupy the only handler without sending a complete line.
            stalled.sendall(b'{"partial":')
            rejected = send_vote(coordinator.address, _vote(members[0]), timeout=2)
            assert rejected == {} or rejected.get("status") != "ACCEPTED"
        finally:
            stalled.close()


def test_tcp_transport_rejects_invalid_worker_limit(tmp_path):
    members, service = _setup(tmp_path)
    try:
        LocalTcpVoteCoordinator(service, max_workers=0)
    except ValueError as exc:
        assert "max_workers" in str(exc)
    else:
        raise AssertionError("Invalid worker limit was accepted")
