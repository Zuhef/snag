"""redis-py driver check through the snag Redis relay.

The relay must be configured to fail every GET of the key
SNAG_REDIS_PREFIX + "faulted" with the redis_readonly preset (READONLY).

Connection settings come from SNAG_REDIS_HOST, SNAG_REDIS_PORT,
SNAG_REDIS_USER, SNAG_REDIS_PASSWORD, SNAG_REDIS_DB and SNAG_REDIS_PROTOCOL
(2 or 3); keys start with SNAG_REDIS_PREFIX. Exits 0 when every check passes.
"""

import os
import time

import redis

PREFIX = os.environ["SNAG_REDIS_PREFIX"]


def client():
    return redis.Redis(
        host=os.environ["SNAG_REDIS_HOST"],
        port=int(os.environ["SNAG_REDIS_PORT"]),
        username=os.environ["SNAG_REDIS_USER"],
        password=os.environ["SNAG_REDIS_PASSWORD"],
        db=int(os.environ["SNAG_REDIS_DB"]),
        protocol=int(os.environ["SNAG_REDIS_PROTOCOL"]),
        socket_timeout=20,
        decode_responses=True,
    )


def main():
    r = client()
    assert r.ping() is True, "PING"
    r.set(PREFIX + "k", "v")
    assert r.get(PREFIX + "k") == "v", "GET"

    try:
        r.get(PREFIX + "faulted")
        raise AssertionError("GET of the faulted key: want READONLY, got success")
    except redis.exceptions.ReadOnlyError:
        pass
    assert r.get(PREFIX + "k") == "v", "GET after the fault"

    # A pipeline with the fault in the middle: every other reply stays in
    # its place.
    p = r.pipeline(transaction=False)
    for i in range(50):
        p.incr(PREFIX + "n")
        if i == 25:
            p.get(PREFIX + "faulted")
    res = p.execute(raise_on_error=False)
    assert isinstance(res[26], redis.exceptions.ReadOnlyError), f"pipeline fault: {res[26]!r}"
    want = list(range(1, 27)) + list(range(27, 51))
    got = res[:26] + res[27:]
    assert got == want, f"pipeline replies {got}"

    # MULTI/EXEC with the fault queued: the transaction is aborted by the
    # server, as for any rejected command.
    p = r.pipeline(transaction=True)
    p.incr(PREFIX + "t")
    p.get(PREFIX + "faulted")
    try:
        p.execute()
        raise AssertionError("transaction with a faulted command: want an error")
    except redis.exceptions.ExecAbortError:
        pass
    except redis.exceptions.ReadOnlyError:
        pass
    assert r.get(PREFIX + "t") is None, "aborted transaction ran"

    # Pub/Sub.
    ps = r.pubsub()
    ps.subscribe(PREFIX + "ch")
    deadline = time.time() + 10
    msg = None
    while time.time() < deadline:
        m = ps.get_message(timeout=1)
        if m and m["type"] == "subscribe":
            break
    r.publish(PREFIX + "ch", "hi")
    while time.time() < deadline:
        msg = ps.get_message(timeout=1)
        if msg and msg["type"] == "message":
            break
    assert msg and msg["data"] == "hi", f"Pub/Sub message {msg!r}"
    ps.close()

    r.delete(PREFIX + "k", PREFIX + "n", PREFIX + "t")
    r.close()
    print("redis-py", redis.__version__, "RESP" + os.environ["SNAG_REDIS_PROTOCOL"], "ok")


if __name__ == "__main__":
    main()
