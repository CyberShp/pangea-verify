"""Disposable setup files in source probes. Only the supervisor copies data.

This option is restricted to an OS-isolated original process. It records
creation of new EMPTY files/directories by original project initializers.
No member process, command adapter or execution gateway consumes these paths.
"""
import json
import os
from pathlib import Path
import shutil
import stat
import sys

from precision_adapter import ensure


def tree(root):
    # The limit applies only to duplicating an entire extra working tree per
    # probe. The ordinary project reader keeps its existing file policy.
    pending = [root]
    size = 0
    entries = {}
    while pending:
        folder = pending.pop()
        for item in folder.iterdir():
            s = item.lstat()
            ensure(stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode),
                   "private workspace cannot contain links or special files")
            if stat.S_ISDIR(s.st_mode):
                pending.append(item)
                state = ("directory", s.st_dev, s.st_ino, s.st_mode)
            else:
                ensure(s.st_nlink == 1, "private workspace does not accept hardlinks")
                size += s.st_size
                state = ("file", s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            entries[item.relative_to(root).as_posix()] = state
            ensure(len(entries) <= 30000 and size <= 512 * 1024 * 1024,
                   "private workspace copy exceeds 30000 entries or 512 MiB")
    return entries


class PrivateCopy:
    def __init__(self, cmd, parent):
        ensure(sys.platform == "darwin" and os.path.isfile("/usr/bin/sandbox-exec"),
               "private workspace requires macOS process and filesystem isolation")
        index = cmd.index("--project") + 1
        given = Path(cmd[index])
        self.source = given.resolve(strict=True)
        ensure(self.source.is_dir() and not parent.is_relative_to(self.source)
               and not self.source.is_relative_to(parent), "private workspace overlap")
        self.copy = parent / "stage"
        self.original = tree(self.source)
        self.copy.mkdir(mode=0o700)
        for name, item in self.original.items():
            dest = self.copy / name
            if item[0] == "directory":
                dest.mkdir(mode=0o700)
            else:
                fd = os.open(self.source / name, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as raw, dest.open("xb") as target:
                    src = os.fstat(raw.fileno())
                    ensure((src.st_dev, src.st_ino, src.st_mode, src.st_size, src.st_mtime_ns, src.st_ctime_ns)
                           == item[1:], "source changed before private copy")
                    shutil.copyfileobj(raw, target)
                    os.fchmod(target.fileno(), 0o400)
        self.before = tree(self.copy)
        ensure(set(self.before) == set(self.original), "incomplete private workspace copy")
        cmd[index] = str(self.copy)
        cmd.append("--private-copy")

    def complete(self, child):
        ensure(tree(self.source) == self.original, "reference source changed during preparation")
        after = tree(self.copy)
        ensure(all(after.get(k) == v for k, v in self.before.items()), "private workspace changed a source file")
        if child.returncode:
            return child
        sample = json.loads(child.stdout.splitlines()[-1])
        wire = sample["wire"]
        ensure(wire["root"] == str(self.copy), "invalid private workspace origin")
        touched = set(after).difference(self.before)
        records = wire["workspace"]
        ensure(len(touched) == len(records) and touched == {item["path"] for item in records},
               "private workspace creation history differs from disk")
        for item in records:
            meta = after[item["path"]]
            ensure(meta[0] == item["kind"] and (meta[0] == "directory" or meta[4] == 0),
                   "only new empty initialization files and directories can be recorded")
        # Rebase directory metadata only. Never rewrite argv, environment,
        # stdout, exception, return value, command text or any project bytes.
        wire["root"] = str(self.source)
        for event in wire["events"]:
            for key in ("cwd", "cwdResolved"):
                raw = event.get(key)
                if not raw or not os.path.isabs(raw):
                    continue
                absolute = Path(raw)
                if absolute.is_relative_to(self.copy):
                    event[key] = str(self.source / absolute.relative_to(self.copy))
        child.stdout = json.dumps(sample).encode() + b"\n"
        return child


def journal_creation(root, raw, flags, monitor, invoking):
    if not monitor or invoking or not isinstance(raw, (str, bytes)):
        return False
    if flags is not None and not (flags & os.O_CREAT):
        return False
    target = Path(os.fsdecode(raw))
    if ".." in target.parts:
        return False
    absolute = target.absolute()
    if not absolute.is_relative_to(root) or absolute == root or os.path.lexists(absolute):
        return False
    if not absolute.parent.is_dir() or absolute.parent.resolve() != absolute.parent:
        return False
    name = absolute.relative_to(root).as_posix()
    events = monitor.proof["workspace"]
    if len(name) > 320 or len(events) >= 16 or any(e["path"] == name for e in events):
        return False
    frame = sys._getframe(1)
    while frame:
        filename = Path(frame.f_code.co_filename)
        if filename.is_absolute() and filename.is_relative_to(root) and filename.is_file():
            events.append({"path": name, "kind": "file" if flags is not None else "directory",
                           "after": len(monitor.events), "site": [filename.relative_to(root).as_posix(), frame.f_lineno]})
            return True
        frame = frame.f_back
    return False

def pure_attempt(event, values, root):
    # Standard pathlib uses utime before creating an absent file. Its mkdir
    # also retries missing parents. Only let the native failing probes return
    # their own error, never an update to an existing directory or file.
    if event not in ("os.utime", "os.mkdir") or not isinstance(values[0], (str, bytes)) or values[-1] != -1:
        return False
    requested = Path(os.fsdecode(values[0]))
    target = requested.absolute()
    if ".." in requested.parts or not target.is_relative_to(root) or target.resolve() != target:
        return False
    if event == "os.utime":
        return not os.path.lexists(target)
    return target.is_dir() or not target.parent.is_dir()
