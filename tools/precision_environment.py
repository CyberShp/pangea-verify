"""Expert-only, non-executing Python project discovery and package inventory."""
import configparser
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# Never hand project URLs, requirement file directives, local paths, installers
# or shell fragments to a resolver. The resolver parses actual PEP 508 syntax.
SAFE = re.compile(r"""[a-zA-Z0-9][a-zA-Z0-9._!,; +<>=~'"*()\[\]-]{0,511}""")
MAX_MANIFEST = 1024 * 1024


def distribution_metadata(name):
    # Use a project's own unambiguous, static distribution metadata only.
    # Never consult nested installed distributions or execute the build backend.
    from email.parser import BytesParser
    from email.policy import default
    message = BytesParser(policy=default).parsebytes(name.read_bytes(), headersonly=True)
    if message.defects or any(len(message.get_all(k, [])) != 1 for k in ("Metadata-Version", "Name", "Version")):
        raise ValueError("ambiguous distribution metadata")
    if any(str(v).strip().lower() == "requires-dist" for v in message.get_all("Dynamic", [])):
        raise ValueError("dynamic requirements need an existing environment")
    result = [str(value) for value in message.get_all("Requires-Dist", [])]
    if len(result) > 256 or any(not SAFE.fullmatch(v) or re.search(r"\s-", v) for v in result):
        raise ValueError("unsupported distribution requirement")
    return result, str(message.get("Requires-Python", ""))


def manifest(name):
    if name.stat().st_size > MAX_MANIFEST:
        raise ValueError("oversized dependency manifest")
    if name.name == "PKG-INFO":
        return distribution_metadata(name)
    raw = name.read_text(encoding="utf-8-sig")
    if name.name == "pyproject.toml":
        import tomllib
        section = tomllib.loads(raw).get("project", {})
        declarations = section.get("dependencies", [])
        if not isinstance(declarations, list):
            raise ValueError("invalid dependencies")
        return declarations, section.get("requires-python")
    if name.name == "setup.cfg":
        config = configparser.ConfigParser(interpolation=None)
        config.read_string(raw)
        return config.get("options", "install_requires", fallback="").splitlines(), \
            config.get("options", "python_requires", fallback=None)
    return raw.splitlines(), None


def discover(params):
    root = Path(params["root"]).resolve(strict=True)
    start = (root / params["scripts"]).resolve(strict=True)
    if not start.is_relative_to(root):
        raise ValueError("scope outside snapshot")
    docs = []
    requirements = []
    skipped = 0
    version = sys.version_info
    interpreter = f"{version.major}.{version.minor}"
    requires_python = None
    virtual = None
    directory = start
    while True:
        if not virtual:
            for folder in (".venv", "venv", "env"):
                p = directory / folder
                if not (p / "pyvenv.cfg").is_file():
                    continue
                for packages in [p / "Lib/site-packages", p / "lib" / ("python"+interpreter) / "site-packages"]:
                    if packages.is_dir() and packages.resolve() == packages:
                        virtual = packages.relative_to(root).as_posix()
                        break
                if virtual:
                    break
        if not requirements:
            for filename in ("pyproject.toml", "requirements.txt", "setup.cfg", "PKG-INFO"):
                if filename == "PKG-INFO" and directory != root:
                    continue
                name = directory / filename
                if not name.is_file() or name.resolve() != name:
                    continue
                docs.append(name.relative_to(root).as_posix())
                try:
                    lines, requires = manifest(name)
                except (ValueError, LookupError, configparser.Error, TypeError, AttributeError, ImportError):
                    skipped += 1
                    continue
                if requires and isinstance(requires, str) and SAFE.fullmatch("p"+requires):
                    requires_python = requires
                for line in lines:
                    if not isinstance(line, str):
                        skipped += 1
                        continue
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    if len(requirements) >= 256 or not SAFE.fullmatch(line) or re.search(r"\s-", line):
                        skipped += 1
                        continue
                    requirements.append(line)
                if requirements:
                    break
        if directory == root:
            break
        directory = directory.parent
    return {"python": ".".join(map(str, version[:3])), "requiresPython": requires_python, "virtual": virtual,
            "documents": docs, "requirements": list(dict.fromkeys(requirements)), "unsupported": skipped}


def inventory(folder):
    # Hash the actual files, not package-supplied RECORD claims. Do not run
    # site, process .pth, import package code or copy scripts into members.
    root = Path(folder).resolve(strict=True)
    digest = hashlib.sha256()
    packages = []
    size = count = 0
    def unreadable(error):
        raise error

    for parent, dirs, files in os.walk(root, onerror=unreadable):
        dirs.sort()
        for name in dirs + sorted(files):
            item = Path(parent) / name
            if item.is_symlink():
                raise ValueError("linked dependency")
            if item.is_dir():
                continue
            if not item.is_file():
                raise ValueError("invalid dependency file")
            if item.parent.name.endswith(".dist-info") and name == "METADATA":
                packages.append(item.parent.name.removesuffix(".dist-info"))
            size += item.stat().st_size
            count += 1
            if count > 150000 or size > 2048 * 1024 * 1024:
                raise ValueError("dependency environment too large")
            part = hashlib.sha256()
            with item.open("rb") as stream:
                for data in iter(lambda: stream.read(128 * 1024), b""):
                    part.update(data)
            digest.update(item.relative_to(root).as_posix().encode("utf8") + b"\0" + part.digest())
    return {"digest": digest.hexdigest(), "packages": sorted(set(packages)), "files": count}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    answer = inventory(request["vendor"]) if "vendor" in request else discover(request)
    print(json.dumps(answer))

