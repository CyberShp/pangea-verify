"""Lossless evidence for caller-supplied transports, prior to any selectors."""
import inspect
import math


def snapshot(values, kwargs):
    # Never keep mutable references, invoke properties, or stringify an
    # arbitrary instance. An opaque argument makes this trace ineligible for
    # external qualification but leaves the old investigative capture usable.
    types = []
    remaining = 4096

    def copy(value, path):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or len(path) > 24:
            raise ValueError("callback argument limits exceeded")
        kind = type(value)
        if value is None or kind in (bool, str, int) or kind is float and math.isfinite(value):
            return value
        if kind in (bytes, tuple):
            types.append([path, kind.__name__])
        if kind is bytes:
            return value.decode("utf-8")
        if kind in (tuple, list):
            return [copy(item, [*path, index]) for index, item in enumerate(value)]
        if kind is dict and all(type(key) is str for key in value):
            return {key: copy(item, [*path, key]) for key, item in value.items()}
        raise ValueError("opaque callback argument at " + str(path))

    try:
        return {"args": copy(list(values), ["args"]), "kwargs": copy(kwargs, ["kwargs"]), "types": types}
    except ValueError as error:
        return {"unsupported": str(error)[:160]}


def default_provider(fn, positional, keywords, wire):
    """A project-supplied function default may itself implement the process."""
    try:
        signature = inspect.signature(fn)
        bound = signature.bind(*positional, **keywords)
    except (ValueError, TypeError):
        return None
    for name, value in bound.arguments.items():
        default = signature.parameters[name].default
        if value is wire and default is not inspect.Parameter.empty and callable(default):
            return name
    return None
