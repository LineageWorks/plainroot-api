"""Run only on a disposable session bus supplied by Meson."""
import os
import subprocess
import sys

try:
    from gi.repository import Gio, GLib
except ImportError:
    sys.exit(77)

ROOT = "/org/freedesktop/secrets"
COLLECTION = ROOT + "/collection/fixture"
SESSION = ROOT + "/session/fixture"
BUS_NAME = "org.freedesktop.secrets"
SCHEMA = "org.plainroot.IDE.Credential"

OK, INVALID, MISSING, LOCKED, UNAVAILABLE, AMBIGUOUS, UNKNOWN = 0, 1, 3, 4, 5, 7, 8

# Inputs and outputs for only the protocol methods used by the library.
METHODS = {
    "Service": {
        "OpenSession": (("s", "v"), ("v", "o")),
        "ReadAlias": (("s",), ("o",)),
        "CreateCollection": (("a{sv}", "s"), ("o", "o")),
        "SearchItems": (("a{ss}",), ("ao", "ao")),
        "GetSecrets": (("ao", "o"), ("a{o(oayays)}",)),
        "Unlock": (("ao",), ("ao", "o")),
    },
    "Collection": {"CreateItem": (("a{sv}", "(oayays)", "b"), ("o", "o"))},
    "Item": {
        "SetSecret": (("(oayays)",), ()),
        "GetSecret": (("o",), ("(oayays)",)),
        "Delete": ((), ("o",)),
    },
    "Session": {"Close": ((), ())},
    "Prompt": {"Prompt": (("s",), ()), "Dismiss": ((), ())},
}
PROPERTIES = {
    "Service": {"Collections": "ao"},
    "Collection": {"Items": "ao", "Locked": "b", "Label": "s", "Created": "t", "Modified": "t"},
    "Item": {"Locked": "b", "Attributes": "a{ss}", "Label": "s", "Created": "t", "Modified": "t"},
}


def method(name, inputs, outputs):
    args = [f'<arg type="{signature}" direction="{direction}"/>'
            for direction, signatures in (("in", inputs), ("out", outputs))
            for signature in signatures]
    return f'<method name="{name}">{"".join(args)}</method>'


def attributes(provider, name):
    return {"xdg:schema": SCHEMA, "provider": provider, "profile": name}


class Keyring:
    def __init__(self):
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION)
        self.items = {}
        self.next_item = 0
        self.collection_locked = False
        self.has_default = True
        self.confirm_mutation = None
        self.dismiss_confirmation = False
        self.prompt_calls = 0
        self.pending_prompts = {}
        self.next_prompt = 0
        self.unlock_calls = 0
        self.fail_write = False
        self.lose_reply = None
        self.dismiss_unlock = False
        self.fail_commit = False
        self.on_pending = None
        self.on_commit = None
        self.commit_before_exit = False
        self.interfaces = {}
        for kind, methods in METHODS.items():
            body = "".join(method(name, *signature) for name, signature in methods.items())
            for name, signature in PROPERTIES.get(kind, {}).items():
                body += f'<property name="{name}" type="{signature}" access="read"/>'
            if kind == "Prompt":
                body += '<signal name="Completed"><arg type="b"/><arg type="v"/></signal>'
            xml = f'<node><interface name="org.freedesktop.Secret.{kind}">{body}</interface></node>'
            self.interfaces[kind] = Gio.DBusNodeInfo.new_for_xml(xml)
        self.register(ROOT, "Service")
        self.register(COLLECTION, "Collection")
        self.register(ROOT + "/aliases/default", "Collection")
        self.register(SESSION, "Session")
        self.acquire()

    def acquire(self):
        assert self.name_operation("RequestName", "(su)", (BUS_NAME, 4)) == 1

    def release(self):
        assert self.name_operation("ReleaseName", "(s)", (BUS_NAME,)) == 1

    def name_operation(self, operation, signature, arguments):
        return self.bus.call_sync(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            operation, GLib.Variant(signature, arguments), None, Gio.DBusCallFlags.NONE,
            1500, None).unpack()[0]

    def register(self, path, kind):
        self.bus.register_object(path, self.interfaces[kind].interfaces[0],
                                 self.call, self.property, None)

    def seed(self, attrs, value, locked=False):
        self.next_item += 1
        path = f"{COLLECTION}/{self.next_item}"
        self.register(path, "Item")
        self.items[path] = {"attributes": attrs, "value": value, "locked": locked}
        return path

    def property(self, _bus, _sender, path, _interface, name):
        if name == "Collections":
            return GLib.Variant("ao", [COLLECTION] if self.has_default else [])
        if name == "Items":
            return GLib.Variant("ao", list(self.items))
        if name == "Locked":
            return GLib.Variant("b", self.collection_locked or
                                 (path in self.items and self.items[path]["locked"]))
        if name == "Attributes" and path in self.items:
            return GLib.Variant("a{ss}", self.items[path]["attributes"])
        if name == "Label":
            return GLib.Variant("s", "Disposable credential fixture")
        return GLib.Variant("t", 1) if name in ("Created", "Modified") else None

    def search(self, attrs):
        return [path for path, item in self.items.items()
                if all(item["attributes"].get(key) == value for key, value in attrs.items())]

    def prompt(self, perform):
        self.next_prompt += 1
        path = f"{ROOT}/prompt/{self.next_prompt}"
        self.register(path, "Prompt")
        self.pending_prompts[path] = perform
        return path

    def create_collection(self):
        self.has_default = True
        return COLLECTION

    def create_item(self, properties, value, replace):
        attributes = properties["org.freedesktop.Secret.Item.Attributes"]
        assert value[0] == SESSION
        matches = self.search(attributes) if replace else []
        if matches:
            path = matches[0]
            self.items[path]["value"] = bytes(value[2])
            return path
        return self.seed(attributes, bytes(value[2]))

    def delete_item(self, path):
        del self.items[path]
        return "/"

    def prompt_completed(self, path, perform, dismissed):
        result = "/" if dismissed else perform()
        self.bus.emit_signal(None, path, "org.freedesktop.Secret.Prompt", "Completed",
                             GLib.Variant("(bv)", (dismissed, GLib.Variant("o", result))))
        return GLib.SOURCE_REMOVE

    def call(self, _bus, _sender, path, _interface, name, parameters, reply):
        args = parameters.unpack()
        if self.fail_write and name in ("SetSecret", "CreateItem"):
            self.fail_write = False
            reply.return_dbus_error("org.freedesktop.DBus.Error.Failed", "Synthetic failure before write")
            return
        if name == "SetSecret" and self.items[path]["attributes"].get("xdg:schema") == "org.plainroot.Auth.Credential":
            old = self.items[path]["value"].split(b"\n")
            replacement = bytes(args[0][2]).split(b"\n")
            if self.fail_commit and old[5] == b"1" and replacement[5] == b"0":
                self.fail_commit = False
                reply.return_dbus_error("org.freedesktop.DBus.Error.Failed", "Synthetic rotation commit failure")
                return
            if self.on_commit and old[5] == b"1" and replacement[5] == b"0":
                callback, self.on_commit = self.on_commit, None
                if self.commit_before_exit:
                    self.items[path]["value"] = bytes(args[0][2])
                callback()
                reply.return_dbus_error("org.freedesktop.DBus.Error.Failed", "Synthetic owner exit")
                return
            if self.on_pending and replacement[5] == b"1":
                callback, self.on_pending = self.on_pending, None
                GLib.idle_add(callback)
        if name == "OpenSession":
            if args[0] != "plain":
                reply.return_dbus_error("org.freedesktop.DBus.Error.NotSupported", "Fixture supports plain")
                return
            result = GLib.Variant("(vo)", (GLib.Variant("s", ""), SESSION))
        elif name == "Close":
            result = GLib.Variant("()", ())
        elif name == "ReadAlias":
            result = GLib.Variant("(o)", (COLLECTION if self.has_default else "/",))
        elif name == "CreateCollection":
            assert args[1] == "default"
            result = GLib.Variant("(oo)", ("/", self.prompt(self.create_collection)))
        elif name == "Prompt":
            self.prompt_calls += 1
            callback = self.pending_prompts.pop(path)
            GLib.idle_add(self.prompt_completed, path, callback, self.dismiss_confirmation)
            result = GLib.Variant("()", ())
        elif name == "Dismiss":
            self.pending_prompts.pop(path, None)
            result = GLib.Variant("()", ())
        elif name == "SearchItems":
            matches = self.search(args[0])
            locked = [path for path in matches if self.collection_locked or self.items[path]["locked"]]
            result = GLib.Variant("(aoao)", ([path for path in matches if path not in locked], locked))
        elif name == "Unlock":
            self.unlock_calls += 1
            if self.dismiss_unlock:
                result = GLib.Variant("(aoo)", ([], "/"))
            else:
                self.collection_locked = False
                for target in args[0]:
                    if target in self.items:
                        self.items[target]["locked"] = False
                result = GLib.Variant("(aoo)", (args[0], "/"))
        elif name == "CreateItem":
            if self.confirm_mutation == "create":
                result = GLib.Variant("(oo)", ("/", self.prompt(lambda: self.create_item(*args))))
            else:
                result = GLib.Variant("(oo)", (self.create_item(*args), "/"))
        elif name == "GetSecrets":
            assert args[1] == SESSION
            result = GLib.Variant("(a{o(oayays)})", ({
                item: (SESSION, [], self.items[item]["value"], "text/plain") for item in args[0]
            },))
        elif name == "GetSecret":
            assert args[0] == SESSION and not self.items[path]["locked"]
            result = GLib.Variant("((oayays))", ((SESSION, [], self.items[path]["value"], "text/plain"),))
        elif name == "SetSecret":
            assert args[0][0] == SESSION and not self.items[path]["locked"]
            self.items[path]["value"] = bytes(args[0][2])
            result = GLib.Variant("()", ())
        elif name == "Delete":
            prompt = self.prompt(lambda: self.delete_item(path)) if self.confirm_mutation == "delete" else "/"
            if prompt == "/":
                self.delete_item(path)
            result = GLib.Variant("(o)", (prompt,))
        else:
            raise AssertionError(name)
        if self.lose_reply == name:
            self.lose_reply = None
            reply.return_dbus_error("org.freedesktop.DBus.Error.Failed", "Synthetic lost mutation reply")
        else:
            reply.return_value(result)


def check_client(binary, expected, *args, fixture=None, scenario=None):
    # Iterate the fake service while the synchronous client is waiting.
    launcher = Gio.SubprocessLauncher.new(Gio.SubprocessFlags.STDOUT_PIPE)
    if fixture:
        launcher.setenv("LD_PRELOAD", os.path.abspath(fixture), True)
        launcher.setenv("PLAINROOT_AUTH_DEVICE_SCENARIO", scenario, True)
    app = launcher.spawnv([binary, *args])
    loop = GLib.MainLoop()
    result = []

    def done(_app, async_result):
        result.append(app.communicate_utf8_finish(async_result)[1].strip())
        loop.quit()

    def timeout():
        app.force_exit()
        return GLib.SOURCE_REMOVE

    deadline = GLib.timeout_add_seconds(3, timeout)
    try:
        app.communicate_utf8_async(None, None, done)
        loop.run()
    finally:
        if GLib.MainContext.default().find_source_by_id(deadline) is not None:
            GLib.source_remove(deadline)
    assert app.get_successful() and result == [str(expected)], (args, result)


def run(binary, fixture):
    def call(expected, *args, scenario=None):
        check_client(binary, expected, *args, fixture=fixture if scenario else None, scenario=scenario)
    call(UNAVAILABLE, "github", "default", "probe")
    keyring = Keyring()
    keyring.has_default = False
    call(19, "openai", "first-run", "save", "first-token")
    assert not keyring.has_default and not keyring.items and keyring.prompt_calls == 0
    call(OK, "openai", "first-run", "save-interactive", "first-token")
    assert keyring.has_default and keyring.prompt_calls == 1
    call(OK, "openai", "first-run", "remove")

    keyring.confirm_mutation = "create"
    call(19, "openai", "confirmation", "save", "consent-token")
    assert not keyring.items and keyring.prompt_calls == 1
    call(OK, "openai", "confirmation", "save-interactive", "consent-token")
    assert len(keyring.items) == 1 and keyring.prompt_calls == 2

    keyring.confirm_mutation = "delete"
    call(19, "openai", "confirmation", "remove")
    assert len(keyring.items) == 1 and keyring.prompt_calls == 2
    keyring.dismiss_confirmation = True
    call(6, "openai", "confirmation", "remove-interactive")
    assert len(keyring.items) == 1 and keyring.prompt_calls == 3
    keyring.dismiss_confirmation = False
    call(OK, "openai", "confirmation", "remove-interactive")
    assert not keyring.items and keyring.prompt_calls == 4
    keyring.confirm_mutation = None

    openai_attrs = attributes("openai-api-key", "default")
    github_attrs = attributes("github-personal-access-token", "default")
    old_openai = keyring.seed(openai_attrs, b"legacy-openai")
    old_github = keyring.seed(github_attrs, b"legacy-github", locked=True)

    call(OK, "openai", "default", "view")
    call(LOCKED, "github", "default", "view")
    call(LOCKED, "github", "default", "save", "replacement")
    call(LOCKED, "github", "default", "remove")
    assert keyring.unlock_calls == 0
    keyring.dismiss_unlock = True
    call(6, "github", "default", "unlock")
    call(LOCKED, "github", "default", "view")
    keyring.dismiss_unlock = False
    call(OK, "github", "default", "unlock")
    assert keyring.unlock_calls == 2
    call(OK, "github", "default", "probe")
    call(OK, "openai", "default", "legacy", scenario="legacy-original")
    call(OK, "github", "default", "legacy", scenario="legacy-original")
    call(OK, "github", "default", "legacy-denied", scenario="scope-denied")
    call(INVALID, "openai", "default", "git-config")
    call(OK, "github", "default", "git-config")

    duplicate = keyring.seed(github_attrs, b"other-value", locked=True)
    call(AMBIGUOUS, "github", "default", "probe")
    call(AMBIGUOUS, "github", "default", "save", "replacement")
    call(AMBIGUOUS, "github", "default", "remove")
    assert list(keyring.items) == [old_openai, old_github, duplicate]
    del keyring.items[duplicate]
    keyring.fail_write = True
    call(UNKNOWN, "openai", "default", "save", "replacement")
    assert keyring.items[old_openai]["value"] == b"legacy-openai"
    keyring.lose_reply = "SetSecret"
    call(OK, "openai", "default", "save", "replacement")
    assert keyring.items[old_openai]["value"] == b"replacement"
    assert keyring.items[old_github]["value"] == b"legacy-github"
    call(OK, "openai", "default", "legacy", scenario="legacy-replacement")
    call(OK, "github", "default", "legacy", scenario="legacy-original")

    keyring.collection_locked = True
    call(LOCKED, "openai", "new-profile", "save", "new-token")
    call(OK, "openai", "new-profile", "unlock")
    keyring.lose_reply = "CreateItem"
    call(OK, "openai", "new-profile", "save", "new-token")
    call(OK, "openai", "new-profile", "probe")
    keyring.lose_reply = "Delete"
    call(OK, "openai", "new-profile", "remove")
    call(MISSING, "openai", "new-profile", "probe")

    keyring.release()
    call(UNAVAILABLE, "github", "default", "probe")
    keyring.acquire()
    call(OK, "github", "default", "probe")
    call(OK, "github", "default", "remove")
    call(MISSING, "github", "default", "legacy", scenario="no-legacy")
    call(OK, "openai", "default", "legacy", scenario="legacy-replacement")
    assert list(keyring.items) == [old_openai]


if __name__ == "__main__":
    run(*sys.argv[1:])
