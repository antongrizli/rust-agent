"""Resilience tests for per-thread SPSC rings and live TKE1 binary pipe."""
import os
import signal
import subprocess
import tempfile
import time


def test_consumer_crash():
    """Killing the TKE1 reader mid-load must not crash or stall the app."""
    r_fd, w_fd = os.pipe()
    env = os.environ.copy()
    env["LD_PRELOAD"] = "/tmp/binary.so"
    env["TOKIO_LAB_FD"] = str(w_fd)
    with tempfile.TemporaryFile() as decoded:
        reader = subprocess.Popen(["/tmp/reader"], stdin=r_fd, stdout=decoded)
        os.close(r_fd)
        server = subprocess.Popen(
            ["/tmp/steady"], env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, pass_fds=(w_fd,),
        )
        os.close(w_fd)
        try:
            assert server.stdout.readline() == b"ready\n"
            # Initial burst succeeds with reader alive.
            out1 = subprocess.check_output(["/tmp/steady", "1", "16"], timeout=15)
            n1 = int(out1.decode().split()[0])
            assert n1 > 100, n1
            # Kill reader abruptly mid-flight.
            reader.kill()
            reader.wait(timeout=5)
            # App must survive EPIPE/SIGPIPE and keep serving HTTP.
            out2 = subprocess.check_output(["/tmp/steady", "1", "16"], timeout=15)
            n2 = int(out2.decode().split()[0])
            assert n2 > 100, n2
            assert server.poll() is None, "server crashed after reader died"
        finally:
            server.terminate()
            server.wait(timeout=5)
        err = server.stderr.read().decode(errors="replace")
        assert "event writer failed" in err, err
        print(f"consumer_crash: ok (before={n1} after={n2} stderr_ok=True)", flush=True)


def test_stalled_consumer_no_block():
    """Pausing the reader must overflow rings without blocking Tokio workers or corrupting TKE1."""
    r_fd, w_fd = os.pipe()
    env = os.environ.copy()
    env["LD_PRELOAD"] = "/tmp/binary.so"
    env["TOKIO_LAB_FD"] = str(w_fd)
    with tempfile.TemporaryFile() as decoded:
        reader = subprocess.Popen(["/tmp/reader"], stdin=r_fd, stdout=decoded)
        os.close(r_fd)
        server = subprocess.Popen(
            ["/tmp/steady"], env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, pass_fds=(w_fd,),
        )
        os.close(w_fd)
        try:
            assert server.stdout.readline() == b"ready\n"
            # Freeze the consumer so the OS pipe fills and SPSC rings overflow.
            reader.send_signal(signal.SIGSTOP)
            out = subprocess.check_output(["/tmp/steady", "2", "16"], timeout=20)
            n = int(out.decode().split()[0])
            assert n > 2000, f"workers stalled under backpressure: n={n}"
            # Resume consumer and verify stream framing stays intact.
            reader.send_signal(signal.SIGCONT)
            time.sleep(0.2)
        finally:
            server.terminate()
            server.wait(timeout=5)
            assert reader.wait(timeout=5) == 0, "reader failed on TKE1 framing after stall"
        decoded.seek(0)
        lines = decoded.readlines()
        assert 0 < len(lines) < 3 * n, (len(lines), 3 * n)
        print(f"stalled_consumer: ok (requests={n} delivered_events={len(lines)} framing=valid)", flush=True)


def test_stalled_consumer_clean_exit():
    """Normal process exit (atexit) must not hang when the pipe is completely full."""
    r_fd, w_fd = os.pipe()
    # Fill the pipe to capacity so any write from finish_events hits EAGAIN.
    os.set_blocking(w_fd, False)
    try:
        while True:
            os.write(w_fd, b"\0" * 4096)
    except BlockingIOError:
        pass
    os.set_blocking(w_fd, True)

    env = os.environ.copy()
    env["LD_PRELOAD"] = "/tmp/binary.so"
    env["TOKIO_LAB_FD"] = str(w_fd)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            ["/tmp/fixture"], env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, pass_fds=(w_fd,), timeout=10,
        )
    finally:
        os.close(w_fd)
        os.close(r_fd)
    elapsed = time.monotonic() - t0
    assert proc.returncode == 0, (proc.returncode, proc.stderr)
    err = proc.stderr.decode(errors="replace")
    assert "event writer failed" in err, err
    print(f"stalled_exit: ok (exit=0 elapsed={elapsed:.2f}s)", flush=True)


if __name__ == "__main__":
    test_consumer_crash()
    test_stalled_consumer_no_block()
    test_stalled_consumer_clean_exit()
