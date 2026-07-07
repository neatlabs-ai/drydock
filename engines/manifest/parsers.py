"""Lockfile parsers. Each parser returns a list of Dependency records.

Supported formats:
  package-lock.json (npm v1/v2/v3), yarn.lock (v1), requirements.txt,
  poetry.lock, Pipfile.lock, go.sum, go.mod, composer.lock
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str            # npm | PyPI | Go | Packagist | RubyGems | crates.io | NuGet | Maven
    source: str = "registry"  # registry | git | url | file | unknown
    resolved: str = ""        # resolution URL if present
    integrity: bool = True    # False when a lockfile normally carries integrity but this entry lacks it
    dev: bool = False
    install_script: bool = False  # npm hasInstallScript flag when present in lockfile

    def to_dict(self):
        return asdict(self)


class ParseError(Exception):
    pass


# ---------------------------------------------------------------- npm

def _npm_source(resolved: str) -> str:
    if not resolved:
        return "unknown"
    if resolved.startswith("git") or "git+" in resolved:
        return "git"
    if "registry.npmjs.org" in resolved or "registry.yarnpkg.com" in resolved:
        return "registry"
    if resolved.startswith("file:"):
        return "file"
    if resolved.startswith("http"):
        return "url"
    return "unknown"


def parse_package_lock(text: str) -> list[Dependency]:
    data = json.loads(text)
    deps: dict[tuple[str, str], Dependency] = {}

    def add(name: str, info: dict):
        version = str(info.get("version", "") or "")
        if not name or not version:
            return
        resolved = info.get("resolved", "") or ""
        key = (name, version)
        if key in deps:
            return
        deps[key] = Dependency(
            name=name,
            version=version,
            ecosystem="npm",
            source=_npm_source(resolved),
            resolved=resolved,
            integrity=bool(info.get("integrity")) or not resolved,
            dev=bool(info.get("dev", False)),
            install_script=bool(info.get("hasInstallScript", False)),
        )

    # v2/v3: "packages" keyed by node_modules path
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, info in packages.items():
            if not isinstance(info, dict):
                continue
            if path == "":
                continue  # root project itself
            name = info.get("name") or path.split("node_modules/")[-1]
            add(name, info)

    # v1 (and v2 keeps this for compat): nested "dependencies"
    def walk(tree: dict):
        for name, info in tree.items():
            if not isinstance(info, dict):
                continue
            add(name, info)
            if isinstance(info.get("dependencies"), dict):
                walk(info["dependencies"])

    if isinstance(data.get("dependencies"), dict):
        walk(data["dependencies"])

    if not deps:
        raise ParseError("No dependencies found in package-lock.json")
    return list(deps.values())


_YARN_HEADER = re.compile(r'^"?([^\s"@]+(?:@[^\s"@/]+/[^\s"@]+)?|@[^\s"]+?)@', re.M)


def parse_yarn_lock(text: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    blocks = re.split(r"\n(?=\S)", text)
    for block in blocks:
        lines = block.strip().splitlines()
        if not lines or lines[0].startswith("#"):
            continue
        header = lines[0].rstrip(":")
        # header like: "left-pad@^1.0.0", "@scope/pkg@^2.0.0", possibly comma-separated
        first = header.split(",")[0].strip().strip('"')
        if "@" not in first:
            continue
        if first.startswith("@"):
            name = "@" + first[1:].split("@")[0]
        else:
            name = first.split("@")[0]
        version = ""
        resolved = ""
        integrity = False
        for ln in lines[1:]:
            ln = ln.strip()
            if ln.startswith("version"):
                version = ln.split(None, 1)[1].strip().strip('"')
            elif ln.startswith("resolved"):
                resolved = ln.split(None, 1)[1].strip().strip('"')
            elif ln.startswith("integrity"):
                integrity = True
        if name and version:
            deps[(name, version)] = Dependency(
                name=name, version=version, ecosystem="npm",
                source=_npm_source(resolved), resolved=resolved,
                integrity=integrity or not resolved,
            )
    if not deps:
        raise ParseError("No dependencies found in yarn.lock")
    return list(deps.values())


# ---------------------------------------------------------------- Python

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9._\-\[\]]+)\s*==\s*([A-Za-z0-9._\-+!]+)")
_REQ_URL = re.compile(r"^\s*([A-Za-z0-9._\-]+)\s*@\s*(\S+)")


def parse_requirements(text: str) -> list[Dependency]:
    deps = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_LINE.match(line)
        if m:
            name = m.group(1).split("[")[0].lower()
            deps.append(Dependency(name=name, version=m.group(2), ecosystem="PyPI"))
            continue
        m = _REQ_URL.match(line)
        if m:
            url = m.group(2)
            src = "git" if url.startswith("git") else "url"
            deps.append(Dependency(name=m.group(1).lower(), version="unpinned",
                                   ecosystem="PyPI", source=src, resolved=url))
            continue
        # loose spec (>=, ~=, bare name) — record as unpinned
        bare = re.match(r"^([A-Za-z0-9._\-\[\]]+)", line)
        if bare:
            deps.append(Dependency(name=bare.group(1).split("[")[0].lower(),
                                   version="unpinned", ecosystem="PyPI"))
    if not deps:
        raise ParseError("No dependencies found in requirements file")
    return deps


def parse_poetry_lock(text: str) -> list[Dependency]:
    deps = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        version = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        src_type = re.search(r'^\[package\.source\][^\[]*?type\s*=\s*"([^"]+)"', block, re.M | re.S)
        if name and version:
            source = "registry"
            if src_type:
                source = {"git": "git", "url": "url", "file": "file"}.get(src_type.group(1), "registry")
            deps.append(Dependency(name=name.group(1).lower(), version=version.group(1),
                                   ecosystem="PyPI", source=source))
    if not deps:
        raise ParseError("No dependencies found in poetry.lock")
    return deps


def parse_pipfile_lock(text: str) -> list[Dependency]:
    data = json.loads(text)
    deps = []
    for section, is_dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version", "")).lstrip("=") or "unpinned"
            source = "git" if "git" in info else "registry"
            deps.append(Dependency(name=name.lower(), version=version, ecosystem="PyPI",
                                   source=source, dev=is_dev,
                                   integrity=bool(info.get("hashes")) or source != "registry"))
    if not deps:
        raise ParseError("No dependencies found in Pipfile.lock")
    return deps


# ---------------------------------------------------------------- Go

def parse_go_sum(text: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        module, version = parts[0], parts[1]
        version = version.replace("/go.mod", "")
        deps[(module, version)] = Dependency(name=module, version=version.lstrip("v"),
                                             ecosystem="Go")
    if not deps:
        raise ParseError("No modules found in go.sum")
    return list(deps.values())


_GO_REQ = re.compile(r"^\s*([\w./\-]+)\s+v([\w.\-+]+)")


def parse_go_mod(text: str) -> list[Dependency]:
    deps = []
    in_require = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("require ("):
            in_require = True
            continue
        if in_require and s == ")":
            in_require = False
            continue
        candidate = s.removeprefix("require ").strip() if s.startswith("require ") else (s if in_require else "")
        if candidate:
            m = _GO_REQ.match(candidate)
            if m and "/" in m.group(1):
                deps.append(Dependency(name=m.group(1), version=m.group(2), ecosystem="Go"))
    if not deps:
        raise ParseError("No modules found in go.mod")
    return deps


# ---------------------------------------------------------------- PHP

def parse_composer_lock(text: str) -> list[Dependency]:
    data = json.loads(text)
    deps = []
    for section, is_dev in (("packages", False), ("packages-dev", True)):
        for pkg in data.get(section, []) or []:
            name = pkg.get("name")
            version = str(pkg.get("version", "")).lstrip("v")
            if not name or not version:
                continue
            dist = (pkg.get("dist") or {}).get("url", "") or (pkg.get("source") or {}).get("url", "")
            source = "registry"
            if pkg.get("source", {}).get("type") == "git" and not pkg.get("dist"):
                source = "git"
            deps.append(Dependency(name=name, version=version, ecosystem="Packagist",
                                   source=source, resolved=dist, dev=is_dev))
    if not deps:
        raise ParseError("No packages found in composer.lock")
    return deps


# ---------------------------------------------------------------- yarn berry / pnpm (YAML)

def _yaml_load(text: str) -> dict:
    import yaml
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ParseError("YAML lockfile did not parse to a mapping")
    return data


_PKG_AT = re.compile(r"^(@?[^@]+(?:/[^@]+)?)@(.+)$")


def parse_yarn_berry(text: str) -> list[Dependency]:
    """yarn.lock v2+ (Berry): YAML with a __metadata block."""
    data = _yaml_load(text)
    deps: dict[tuple[str, str], Dependency] = {}
    for key, info in data.items():
        if key == "__metadata" or not isinstance(info, dict):
            continue
        version = str(info.get("version", "") or "")
        resolution = str(info.get("resolution", "") or "")
        # resolution like "lodash@npm:4.17.21" or "@babel/core@npm:7.23.0" or "pkg@workspace:."
        m = _PKG_AT.match(resolution)
        if not m or not version:
            continue
        name, locator = m.group(1), m.group(2)
        if locator.startswith("workspace:"):
            continue
        source = "registry"
        if locator.startswith(("git", "https://", "http://")):
            source = "git" if "git" in locator.split(":", 1)[0] else "url"
        deps[(name, version)] = Dependency(name=name, version=version, ecosystem="npm",
                                           source=source, resolved=locator,
                                           integrity=bool(info.get("checksum")) or source != "registry")
    if not deps:
        raise ParseError("No dependencies found in yarn.lock (berry)")
    return list(deps.values())


_PNPM_V5 = re.compile(r"^/(@?[^/]+(?:/[^/]+)?)/([^_/(]+)")
_PNPM_V6 = re.compile(r"^/?(@?[^@]+(?:/[^@]+)?)@([^(]+)")


def parse_pnpm_lock(text: str) -> list[Dependency]:
    data = _yaml_load(text)
    deps: dict[tuple[str, str], Dependency] = {}

    def add_key(key: str, info: dict):
        key = key.strip()
        m = _PNPM_V5.match(key) if key.startswith("/") and key.count("/") >= 2 and "@" not in key.split("/")[-1] else None
        if m is None:
            m = _PNPM_V6.match(key)
        if not m:
            return
        name, version = m.group(1), m.group(2).strip()
        if not name or not version:
            return
        resolved = ""
        if isinstance(info, dict):
            res = info.get("resolution") or {}
            resolved = res.get("tarball", "") or res.get("repo", "")
        source = "registry"
        if "git" in resolved:
            source = "git"
        deps[(name, version)] = Dependency(name=name, version=version, ecosystem="npm",
                                           source=source, resolved=resolved,
                                           integrity=bool(isinstance(info, dict) and
                                                          (info.get("resolution") or {}).get("integrity")) or source != "registry")

    for section in ("packages", "snapshots"):
        block = data.get(section)
        if isinstance(block, dict):
            for key, info in block.items():
                add_key(str(key), info if isinstance(info, dict) else {})
    if not deps:
        raise ParseError("No dependencies found in pnpm-lock.yaml")
    return list(deps.values())


# ---------------------------------------------------------------- Ruby

_GEM_SPEC = re.compile(r"^    ([A-Za-z0-9._\-]+) \(([^)]+)\)\s*$")


def parse_gemfile_lock(text: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    section = ""
    git_remote = ""
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.strip()
            git_remote = ""
            continue
        if section in ("GIT", "PATH") and line.strip().startswith("remote:"):
            git_remote = line.split("remote:", 1)[1].strip()
        m = _GEM_SPEC.match(line)
        if m and section in ("GEM", "GIT", "PATH"):
            name, version = m.group(1), m.group(2)
            source = "registry" if section == "GEM" else ("git" if section == "GIT" else "file")
            deps[(name, version)] = Dependency(name=name, version=version, ecosystem="RubyGems",
                                               source=source, resolved=git_remote)
    if not deps:
        raise ParseError("No gems found in Gemfile.lock")
    return list(deps.values())


# ---------------------------------------------------------------- Rust

def parse_cargo_lock(text: str) -> list[Dependency]:
    deps = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        version = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        source = re.search(r'^source\s*=\s*"([^"]+)"', block, re.M)
        if not (name and version):
            continue
        src = "registry"
        resolved = ""
        if source:
            resolved = source.group(1)
            if resolved.startswith("git+"):
                src = "git"
            elif "crates.io" not in resolved:
                src = "url"
        else:
            src = "file"  # path dependency / workspace member
        deps.append(Dependency(name=name.group(1), version=version.group(1),
                               ecosystem="crates.io", source=src, resolved=resolved))
    if not deps:
        raise ParseError("No packages found in Cargo.lock")
    return deps


# ---------------------------------------------------------------- NuGet

def parse_nuget_lock(text: str) -> list[Dependency]:
    data = json.loads(text)
    deps: dict[tuple[str, str], Dependency] = {}
    for framework, packages in (data.get("dependencies") or {}).items():
        if not isinstance(packages, dict):
            continue
        for name, info in packages.items():
            if not isinstance(info, dict):
                continue
            if info.get("type") == "Project":
                continue
            version = str(info.get("resolved", "") or "")
            if not version:
                continue
            deps[(name, version)] = Dependency(name=name, version=version, ecosystem="NuGet",
                                               integrity=bool(info.get("contentHash")))
    if not deps:
        raise ParseError("No packages found in packages.lock.json")
    return list(deps.values())


# ---------------------------------------------------------------- SBOM (CycloneDX / SPDX)

_PURL_ECOSYSTEM = {
    "npm": "npm", "pypi": "PyPI", "golang": "Go", "composer": "Packagist",
    "cargo": "crates.io", "gem": "RubyGems", "nuget": "NuGet", "maven": "Maven",
}


def _parse_purl(purl: str):
    """pkg:type/namespace/name@version -> (ecosystem, name, version) or None."""
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "@" in body:
        path, version = body.rsplit("@", 1)
    else:
        path, version = body, ""
    segs = path.split("/")
    ptype = segs[0].lower()
    eco = _PURL_ECOSYSTEM.get(ptype)
    if not eco:
        return None
    if ptype == "npm" and len(segs) >= 3:
        name = f"@{segs[1]}/{segs[2]}"       # scoped: pkg:npm/%40scope/name -> handle both raw and encoded
        name = name.replace("@%40", "@").replace("%40", "@")
        if not name.startswith("@"):
            name = "@" + name.lstrip("@")
    elif ptype == "maven" and len(segs) >= 3:
        name = f"{segs[1]}:{segs[2]}"
    elif ptype == "golang":
        name = "/".join(segs[1:])
    else:
        name = segs[-1]
    name = name.replace("%40", "@")
    if not name:
        return None
    return eco, name, version or "unpinned"


def parse_cyclonedx(text: str) -> list[Dependency]:
    data = json.loads(text)
    deps: dict[tuple[str, str, str], Dependency] = {}
    for comp in data.get("components", []) or []:
        purl = comp.get("purl", "")
        parsed = _parse_purl(purl) if purl else None
        if parsed:
            eco, name, version = parsed
        else:
            name, version = comp.get("name", ""), comp.get("version", "") or "unpinned"
            eco = ""
        if not name or not eco:
            continue
        deps[(eco, name, version)] = Dependency(name=name, version=version, ecosystem=eco)
    if not deps:
        raise ParseError("No components with recognized package URLs found in CycloneDX SBOM")
    return list(deps.values())


def parse_spdx(text: str) -> list[Dependency]:
    data = json.loads(text)
    deps: dict[tuple[str, str, str], Dependency] = {}
    for pkg in data.get("packages", []) or []:
        purl = ""
        for ref in pkg.get("externalRefs", []) or []:
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator", "")
                break
        parsed = _parse_purl(purl) if purl else None
        if not parsed:
            continue
        eco, name, version = parsed
        if version == "unpinned" and pkg.get("versionInfo"):
            version = str(pkg["versionInfo"])
        deps[(eco, name, version)] = Dependency(name=name, version=version, ecosystem=eco)
    if not deps:
        raise ParseError("No packages with package URLs found in SPDX SBOM "
                         "(purl externalRefs are required for advisory matching)")
    return list(deps.values())


# ---------------------------------------------------------------- dispatch

def _parse_yarn_any(text: str) -> tuple[str, list[Dependency]]:
    if "__metadata" in text:
        return "yarn.lock (berry)", parse_yarn_berry(text)
    return "yarn.lock", parse_yarn_lock(text)


def detect_and_parse(filename: str, text: str) -> tuple[str, list[Dependency]]:
    """Return (format_label, dependencies). Detection by filename, then content."""
    fn = (filename or "").lower()

    if "yarn.lock" in fn:
        return _parse_yarn_any(text)

    table = [
        ("package-lock.json", "npm package-lock.json", parse_package_lock),
        ("npm-shrinkwrap.json", "npm shrinkwrap", parse_package_lock),
        ("pnpm-lock", "pnpm-lock.yaml", parse_pnpm_lock),
        ("pipfile.lock", "Pipfile.lock", parse_pipfile_lock),
        ("poetry.lock", "poetry.lock", parse_poetry_lock),
        ("requirements", "requirements.txt", parse_requirements),
        ("go.sum", "go.sum", parse_go_sum),
        ("go.mod", "go.mod", parse_go_mod),
        ("composer.lock", "composer.lock", parse_composer_lock),
        ("gemfile.lock", "Gemfile.lock", parse_gemfile_lock),
        ("cargo.lock", "Cargo.lock", parse_cargo_lock),
        ("packages.lock.json", "NuGet packages.lock.json", parse_nuget_lock),
        ("bom.json", "CycloneDX SBOM", parse_cyclonedx),
        ("cyclonedx", "CycloneDX SBOM", parse_cyclonedx),
        ("spdx", "SPDX SBOM", parse_spdx),
    ]
    for token, label, fn_parse in table:
        if token in fn:
            return label, fn_parse(text)

    # content sniffing
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ParseError(f"File looks like JSON but failed to parse: {e}")
        if data.get("bomFormat") == "CycloneDX":
            return "CycloneDX SBOM", parse_cyclonedx(text)
        if "spdxVersion" in data:
            return "SPDX SBOM", parse_spdx(text)
        if "lockfileVersion" in data or ("packages" in data and isinstance(data.get("packages"), dict)):
            return "npm package-lock.json", parse_package_lock(text)
        if "_meta" in data and ("default" in data or "develop" in data):
            return "Pipfile.lock", parse_pipfile_lock(text)
        if isinstance(data.get("dependencies"), dict) and data.get("version") in (1, 2):
            return "NuGet packages.lock.json", parse_nuget_lock(text)
        if "packages" in data and isinstance(data.get("packages"), list):
            return "composer.lock", parse_composer_lock(text)
    if "lockfileVersion:" in text and ("packages:" in text or "snapshots:" in text):
        return "pnpm-lock.yaml", parse_pnpm_lock(text)
    if "__metadata" in text and "resolution:" in text:
        return "yarn.lock (berry)", parse_yarn_berry(text)
    if re.search(r"^GEM\s*$", text, re.M) and re.search(r"^\s+specs:", text, re.M):
        return "Gemfile.lock", parse_gemfile_lock(text)
    if "[[package]]" in text and 'source = "registry+' in text:
        return "Cargo.lock", parse_cargo_lock(text)
    if "[[package]]" in text:
        return "poetry.lock", parse_poetry_lock(text)
    if re.search(r"^\S+ v[\d.]+\S* h1:", text, re.M):
        return "go.sum", parse_go_sum(text)
    if "yarn lockfile" in text or re.search(r'^"?[^\s]+@[^\s]+"?:\s*$', text, re.M):
        return _parse_yarn_any(text)
    if re.search(r"^[A-Za-z0-9._\-]+==", text, re.M):
        return "requirements.txt", parse_requirements(text)

    raise ParseError(
        "Unrecognized file. Supported: package-lock.json, yarn.lock (classic & berry), "
        "pnpm-lock.yaml, requirements.txt, poetry.lock, Pipfile.lock, go.sum, go.mod, "
        "composer.lock, Gemfile.lock, Cargo.lock, NuGet packages.lock.json, "
        "CycloneDX SBOM (.json), SPDX SBOM (.json)"
    )
