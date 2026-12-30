"""Version comparison per ecosystem."""
from __future__ import annotations

import re

import nodesemver
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

_PRE = {"dev": 0, "alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2, "canary": 0,
        "rc": 3, "cr": 3, "pre": 3, "preview": 3, "next": 3, "snapshot": 3}
_FINAL = (4, 0, "")


def _generic_key(text: str) -> list[tuple]:
    """Sort key for npm, Maven, Go etc.: numbers, with pre-release qualifiers below the final release."""
    text = text.strip().lstrip("vV").split("+")[0]
    main = re.match(r"\d+(?:\.\d+)*", text)
    numbers = main.group(0) if main else ""
    head = [int(n) for n in numbers.split(".") if n]
    while head and head[-1] == 0:
        head.pop()
    key = [(5, n, "") for n in head]
    rest = re.findall(r"\d+|[a-z]+", text[len(numbers):].lower())
    tail = []
    for token in rest:
        if token.isdigit():
            tail.append((5, int(token), ""))
        elif token in ("final", "ga", "release"):
            continue
        elif token in _PRE:
            tail.append((_PRE[token], 0, ""))
        elif token == "sp":
            tail.append((4, 1, ""))
        else:
            tail.append((4, 0, token))
    return key + tail


def compare(ecosystem: str, a: str, b: str) -> int:
    if a == b:
        return 0
    if ecosystem == "PyPI":
        try:
            left, right = Version(a), Version(b)
            return (left > right) - (left < right)
        except InvalidVersion:
            pass
    left, right = _generic_key(a), _generic_key(b)
    size = max(len(left), len(right))
    left += [_FINAL] * (size - len(left))
    right += [_FINAL] * (size - len(right))
    return (left > right) - (left < right)


def prerelease(ecosystem: str, version: str) -> bool:
    """Alpha, beta, release candidate and the like."""
    if ecosystem == "PyPI":
        try:
            return Version(version).is_prerelease
        except InvalidVersion:
            return False
    if ecosystem in ("npm", "NuGet", "Pub", "crates.io", "Hex"):  # semver: anything after a hyphen
        return "-" in version.split("+")[0]
    if ecosystem == "Go":  # pseudo-versions such as v0.0.0-20220314234659-1baeb1ce4c0b are plain commits
        version = re.sub(r"[-.]\d{14}-[0-9a-f]{12}", "", version)
    return any(token in _PRE for token in re.findall(r"[a-z]+", version.lower().lstrip("v").split("+")[0]))


def highest(ecosystem: str, versions) -> str | None:
    best = None
    for version in versions:
        if version and (best is None or compare(ecosystem, version, best) > 0):
            best = version
    return best


def allows(ecosystem: str, spec: str, version: str) -> bool | None:
    """Does constraint `spec` accept `version`? None when it cannot be determined."""
    if not spec:
        return None
    try:
        if ecosystem == "PyPI":
            return SpecifierSet(spec).contains(version, prereleases=True)
        if ecosystem == "npm":
            if re.match(r"(npm:|file:|git|https?:|workspace:|link:)", spec):
                return None
            return bool(nodesemver.satisfies(version, spec, False))
    except (InvalidSpecifier, ValueError, TypeError):
        pass
    return None


def jump(ecosystem: str, old: str, new: str) -> str:
    """Size of the upgrade: patch, minor or major (`fix_semver_type` in the paper)."""
    def parts(text):
        numbers = [int(n) for n in re.findall(r"\d+", re.split(r"[-+]|[a-zA-Z]", text.lstrip("v"))[0])[:3]]
        return numbers + [0] * (3 - len(numbers))

    a, b = parts(old), parts(new)
    if a[0] != b[0]:
        return "major"
    return "minor" if a[1] != b[1] else "patch"
