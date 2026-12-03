"""Exercise cooperating OAuth consumers on a private keyring and fake provider."""
import fcntl
import os
import signal
from pathlib import Path
import sys
import tempfile
import time

from keyring_fixture import Keyring

from gi.repository import Gio, GLib


def start(binary, fixture, scenario, profile, action):
    launcher = Gio.SubprocessLauncher.new(Gio.SubprocessFlags.STDOUT_PIPE)
    launcher.setenv("LD_PRELOAD", os.path.abspath(fixture), True)
    launcher.setenv("PLAINROOT_AUTH_DEVICE_SCENARIO", scenario, True)
    return launcher.spawnv([binary, "oauth", profile, action])


def collect(*children, killed=False):
    loop = GLib.MainLoop()
    results = {}

    def finished(app, async_result, index):
        stdout = app.communicate_utf8_finish(async_result)[1].strip()
        results[index] = int(stdout) if app.get_successful() else None
        if len(results) == len(children):
            loop.quit()

    def deadline():
        for child in children:
            child.force_exit()
        return GLib.SOURCE_REMOVE

    timer = GLib.timeout_add_seconds(6, deadline)
    try:
        for index, child in enumerate(children):
            child.communicate_utf8_async(None, None, finished, index)
        loop.run()
    finally:
        if GLib.MainContext.default().find_source_by_id(timer) is not None:
            GLib.source_remove(timer)
    if not killed:
        assert all(result is not None for result in results.values()), results
    return [results[index] for index in range(len(children))]


def seed(keyring, name):
    expiry = int(time.time()) + 3600
    values = f"1\nfixture-app\n12345\n42\n{expiry}\n0\nrefresh-zero"
    return keyring.seed({
        "xdg:schema": "org.plainroot.Auth.Credential",
        "provider": "github-oauth-device", "profile": name,
    }, values.encode())


def run(binary, fixture):
    keyring = Keyring()

    def call(profile, action="repos", scenario="refresh"):
        return collect(start(binary, fixture, scenario, profile, action))[0]

    cached = seed(keyring, "cache")
    assert call("cache", "view") == 0
    assert call("cache", "repos-parallel", "refresh-once") == 0
    version, _, account, generation, _, marker, token = keyring.items[cached]["value"].split(b"\n")
    assert (version, account, marker, token) == (b"2", b"12345", b"0", b"refresh-next")
    assert generation != b"42"
    assert call("cache") == 0
    assert keyring.items[cached]["value"].endswith(b"\n0\nrefresh-last")

    raced = seed(keyring, "parallel")
    first = start(binary, fixture, "refresh", "parallel", "repos")
    second = start(binary, fixture, "refresh", "parallel", "repos")
    assert collect(first, second) == [0, 0]
    assert keyring.items[raced]["value"].endswith(b"\n0\nrefresh-last")

    waiting = seed(keyring, "waiting")
    lock_path = Path(os.environ["XDG_RUNTIME_DIR"]) / "plainroot-auth" / "github-waiting.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        assert call("waiting", "repos-cancel", "no-refresh") == 6
    finally:
        os.close(fd)
    assert keyring.items[waiting]["value"].endswith(b"\n0\nrefresh-zero")
    assert call("waiting") == 0

    rejected = seed(keyring, "locally-rejected")
    assert call("locally-rejected", scenario="reject-submit") == 9
    assert keyring.items[rejected]["value"].endswith(b"\n0\nrefresh-zero")
    assert call("locally-rejected") == 0

    rolled_back = seed(keyring, "keyring-rollback")
    previous = keyring.items[rolled_back]["value"]
    assert call("keyring-rollback") == 0
    assert keyring.items[rolled_back]["value"].endswith(b"\n0\nrefresh-next")
    keyring.items[rolled_back]["value"] = previous
    assert call("keyring-rollback", "view") == 16
    assert call("keyring-rollback") == 16
    assert keyring.items[rolled_back]["value"] == previous

    seed(keyring, "missing-generation")
    assert call("missing-generation") == 0
    generation_path = Path(os.environ["XDG_STATE_HOME"]) / "plainroot/auth/github-missing-generation.generation"
    generation_path.unlink()
    assert call("missing-generation", "view") == 16
    assert call("missing-generation") == 16

    deleted = seed(keyring, "deletion-rollback")
    saved_item = keyring.items[deleted].copy()
    assert call("deletion-rollback", "remove") == 0
    keyring.items[deleted] = saved_item
    assert call("deletion-rollback", "view") == 16
    assert call("deletion-rollback") == 16

    canceled = seed(keyring, "canceled-owner")
    owner = start(binary, fixture, "cancel-owner", "canceled-owner", "repos-cancel-owner")
    def cancel_after_pending():
        owner.send_signal(signal.SIGUSR1)
        return GLib.SOURCE_REMOVE
    keyring.on_pending = cancel_after_pending
    assert collect(owner) == [6]
    assert keyring.items[canceled]["value"].endswith(b"\n0\nrefresh-next")
    assert call("canceled-owner") == 0

    failed = seed(keyring, "uncertain")
    keyring.fail_commit = True
    assert call("uncertain") == 16
    assert keyring.items[failed]["value"].endswith(b"\n1\nrefresh-zero")
    active_path = Path(os.environ["XDG_RUNTIME_DIR"]) / "plainroot-auth" / "github-uncertain.lock"
    with active_path.open("rb") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert call("uncertain", "view") == 17
    assert call("uncertain", "view") == 16
    assert call("uncertain", scenario="no-refresh") == 16

    lost_response = seed(keyring, "lost-response")
    assert call("lost-response", scenario="lost-response") == 16
    assert keyring.items[lost_response]["value"].endswith(b"\n1\nrefresh-zero")
    assert call("lost-response", scenario="no-refresh") == 16

    wrong_account = seed(keyring, "wrong-account")
    assert call("wrong-account", scenario="wrong-account") == 16
    assert keyring.items[wrong_account]["value"].endswith(b"\n1\nrefresh-zero")

    interrupted = seed(keyring, "interrupted")
    owner = start(binary, fixture, "refresh", "interrupted", "repos")
    def kill_owner():
        owner.force_exit()
        return GLib.SOURCE_REMOVE
    keyring.on_pending = kill_owner
    assert collect(owner, killed=True) == [None]
    assert keyring.items[interrupted]["value"].endswith(b"\n1\nrefresh-zero")
    assert call("interrupted", scenario="no-refresh") == 16
    assert call("interrupted", "remove") == 0
    assert call("interrupted", scenario="no-refresh") == 3


    for name, committed in (("crash-before-commit", False), ("crash-after-commit", True)):
        path = seed(keyring, name)
        owner = start(binary, fixture, "refresh", name, "repos")
        keyring.commit_before_exit = committed
        keyring.on_commit = owner.force_exit
        assert collect(owner, killed=True) == [None]
        if committed:
            assert keyring.items[path]["value"].endswith(b"\n0\nrefresh-next")
            assert call(name) == 0
            assert keyring.items[path]["value"].endswith(b"\n0\nrefresh-last")
        else:
            assert keyring.items[path]["value"].endswith(b"\n1\nrefresh-zero")
            assert call(name, scenario="no-refresh") == 16


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="plainroot-auth-oauth-") as runtime:
        os.environ["XDG_RUNTIME_DIR"] = runtime
        os.environ["XDG_STATE_HOME"] = str(Path(runtime) / "state")
        run(*sys.argv[1:])
