"""Exercise cooperating OAuth consumers on a private keyring and fake provider."""
import os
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
    assert call("cache", "repos-twice", "refresh-once") == 0
    version, _, account, generation, _, marker, token = keyring.items[cached]["value"].split(b"\n")
    assert (version, account, marker, token) == (b"1", b"12345", b"0", b"refresh-next")
    assert generation != b"42"
    assert call("cache") == 0
    assert keyring.items[cached]["value"].endswith(b"\n0\nrefresh-last")

    raced = seed(keyring, "parallel")
    first = start(binary, fixture, "refresh", "parallel", "repos")
    second = start(binary, fixture, "refresh", "parallel", "repos")
    assert collect(first, second) == [0, 0]
    assert keyring.items[raced]["value"].endswith(b"\n0\nrefresh-last")

    failed = seed(keyring, "uncertain")
    keyring.fail_commit = True
    assert call("uncertain") == 16
    assert keyring.items[failed]["value"].endswith(b"\n1\nrefresh-zero")
    assert call("uncertain", scenario="no-refresh") == 16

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


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="plainroot-auth-oauth-") as runtime:
        os.environ["XDG_RUNTIME_DIR"] = runtime
        run(*sys.argv[1:])
