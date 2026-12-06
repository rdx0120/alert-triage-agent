"""Synthetic-or-public data rules for tracked files (DD-028, threat T30).

CLAUDE.md rule 1 says the repository holds synthetic or public data only. This
module turns that into checks a test can run. It cannot prove that no real
data exists: a real name or a real clinical note looks like any other text.
What it does is make the forms real data most often takes (routable IP
addresses, real email domains, real hosts in URLs, phone and SSN shapes) fail
unless they are in a documentation or reserved range, and bind every
data-bearing file to an exact, reviewed provenance entry.

The rules are a pure function of (path, content bytes, path class), so they can
run on the git index (tests/test_synthetic_data.py) or on files that are not
committed yet. Nothing here reads the working tree on its own.

Evaluation results under eval/results/ (DD-035) get the data-bearing rules,
plus two checks that need a whole directory: each pass directory's
files.sha256 must list exactly its other files with their hashes, so one
provenance entry for that list covers the directory (delegated provenance), and
every redaction placeholder must stand exactly where that directory's
redactions.json lists it.

Usage:
    python scripts/synthetic_data.py --update-hashes PATH...   # refresh sha256 only
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROVENANCE = "provenance.json"

# Path classes. Every tracked file is in exactly one, decided by path alone.
DATA = "data"                 # strict rules and a per-file provenance entry
REFERENCE = "reference"       # as DATA, but URLs may use REFERENCE_HOSTS
METADATA = "metadata"         # provenance.json only: bound by its commit, never by itself
EVAL_OUTPUT = "eval-output"   # evaluation results: data-bearing rules, delegated provenance
OTHER = "other"               # code, tests, docs: IP and email rules only

DATA_PREFIXES = ("data/", "samples/", "tests/data/", "vendor/sigma-detection-pack/fixtures/", "eval/")
REFERENCE_PREFIXES = ("vendor/sigma-detection-pack/rules/", "vendor/sigma-detection-pack/runbooks/")
EVAL_OUTPUT_PREFIX = "eval/results/"
STRICT_CLASSES = (DATA, REFERENCE, METADATA, EVAL_OUTPUT)

# Evaluation results (DD-035). A pass directory is named by its pass ID and
# holds files only; its hash list and redaction list have fixed names. The
# formats are those of evaluation/evidence.py, restated here so this check
# stays independent of the code that wrote the files.
PASS_ID_RE = re.compile(r"(?:baseline|model)-[0-9]{3}")
HASH_LIST = "files.sha256"
REDACTIONS = "redactions.json"
HASH_LINE_RE = re.compile(r"([0-9a-f]{64})  (\S+)")
PLACEHOLDER_RULES = ("inline-allow", "ipv4", "ipv6", "email", "url-host", "phone", "ssn")
PLACEHOLDER_RE = re.compile(r"<<REDACTED:(" + "|".join(PLACEHOLDER_RULES) + r"):([1-9][0-9]{0,5})>>")
PLACEHOLDER_START = "<<REDACTED"

# Public hosts reference content (the vendored rules and runbooks) may link to.
# Each is a public reference or a project's own source host.
REFERENCE_HOSTS = {
    "attack.mitre.org": "MITRE ATT&CK technique pages",
    "github.com": "source repositories",
    "api.github.com": "GitHub REST API documentation and endpoints",
    "raw.githubusercontent.com": "raw files of public repositories",
    "www.first.org": "EPSS documentation",
    "api.first.org": "EPSS API",
    "download.pytorch.org": "CPU-only PyTorch wheel index",
    "huggingface.co": "embedding model source",
    "docs.astral.sh": "uv documentation",
    "mail.google.com": "Gmail settings referenced by mail runbooks",
}

# Reserved names (RFC 2606, RFC 6761). A host is reserved if it equals one of
# RESERVED_NAMES or ends with "." plus one of them or with a reserved TLD.
RESERVED_TLDS = ("test", "example", "invalid", "localhost")
RESERVED_NAMES = ("example.com", "example.net", "example.org", "localhost")

ALLOWED_IPV4 = tuple(ipaddress.ip_network(n) for n in
                     ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32"))
ALLOWED_IPV6 = tuple(ipaddress.ip_network(n) for n in ("2001:db8::/32", "::1/128", "::/128"))

# Built from parts so this file does not itself contain the forbidden marker.
INLINE_ALLOW = "gitleaks" + ":allow"

IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.]*\d)")
# Candidate IPv6 text: hex groups and colons with at least two colons. Parsed
# with ipaddress; anything that does not parse is not an address.
IPV6_RE = re.compile(r"(?<![\w:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w:])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})")
URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://([^/\s\"'<>)\]`]+)")
# North American numbers: "(212)867-5309", "(212) 867-5309", "212-867-5309",
# "212.867.5309", optionally after "+1". The area code is either in
# parentheses (a separator after it is optional) or followed by a separator.
PHONE_RE = re.compile(r"(?<!\d)(?:\+?1[ .-]?)?(?:\((\d{3})\)[ .-]?|(\d{3})[ .-])(\d{3})[ .-](\d{4})(?!\d)")
SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
HOST_KEYS = frozenset({"host", "hostname", "domain", "fqdn"})


def path_class(path: str) -> str:
    """The class of a repository-relative POSIX path."""
    if path == PROVENANCE:
        return METADATA
    if path.startswith(EVAL_OUTPUT_PREFIX):
        return EVAL_OUTPUT
    if path.startswith(REFERENCE_PREFIXES):
        return REFERENCE
    if path.startswith(DATA_PREFIXES):
        return DATA
    return OTHER


def is_reserved_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host in RESERVED_NAMES or host in RESERVED_TLDS:
        return True
    return any(host.endswith("." + n) for n in RESERVED_NAMES + RESERVED_TLDS)


@dataclass
class FileRules:
    """What a file's provenance entry allows beyond the class rules."""
    permitted_hosts: frozenset[str] = field(default_factory=frozenset)


def _host_of(netloc: str) -> str:
    host = netloc.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return host.split(":", 1)[0]


def _host_ok(host: str, cls: str, rules: FileRules) -> bool:
    host = host.lower().rstrip(".")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr is not None:
        # An address is judged by the address ranges, whatever text it came
        # from (a URL, a host field, a decoded JSON escape).
        return _ipv4_ok(host) if addr.version == 4 else _ipv6_ok(host)
    if is_reserved_host(host) or host in rules.permitted_hosts:
        return True
    return cls in (REFERENCE, METADATA) and host in REFERENCE_HOSTS


def _ipv4_ok(text: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return True   # not an address (an octet above 255, a version string)
    return any(addr in net for net in ALLOWED_IPV4)


def _ipv6_ok(text: str) -> bool:
    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError:
        return True
    return any(addr in net for net in ALLOWED_IPV6)


class DecodeError(Exception):
    """A structured file could not be decoded, so its escaped text cannot be checked."""


class _Pairs(list):
    """A JSON object kept as its (key, value) pairs, so a repeated key hides nothing."""


def _decoded_json(text: str):
    # object_pairs_hook keeps every pair: json.loads would otherwise keep only
    # the last value of a repeated key, and an earlier one would go unchecked.
    return json.loads(text, object_pairs_hook=_Pairs)


def _json_items(doc, strings: list[str], hosts: list[str]) -> None:
    """Every string (keys included) and every host-field value, walked iteratively."""
    stack = [doc]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            strings.append(value)
        elif isinstance(value, _Pairs):
            for k, v in value:
                strings.append(k)
                if k.lower() in HOST_KEYS and isinstance(v, str):
                    hosts.append(v)
                stack.append(v)
        elif isinstance(value, list):
            stack.extend(value)


def _yaml_items(text: str, strings: list[str], hosts: list[str]) -> None:
    """Every scalar and host-field value of every YAML document, from the node graph.

    The composed node graph keeps every key of a mapping, repeated ones
    included, and holds each scalar with its escapes already decoded. Nodes
    are visited once each, so an alias that refers back to its own anchor
    cannot loop. Binary scalars are rejected: their content is encoded.
    """
    import yaml   # dev dependency; the tests that call this run with it installed
    seen: set[int] = set()
    stack = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.ScalarNode):
            if node.tag == "tag:yaml.org,2002:binary":
                raise DecodeError("binary YAML scalar")
            strings.append(node.value)
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if (isinstance(key, yaml.ScalarNode) and isinstance(value, yaml.ScalarNode)
                        and key.value.lower() in HOST_KEYS):
                    hosts.append(value.value)
                stack.extend((key, value))
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)


def _decoded_items(path: str, text: str) -> tuple[list[str], list[str]] | None:
    """(strings, host-field values) of a JSON, JSONL or YAML file; None for other types.

    Raises DecodeError when such a file cannot be decoded completely.
    """
    strings: list[str] = []
    hosts: list[str] = []
    try:
        if path.endswith(".json"):
            _json_items(_decoded_json(text), strings, hosts)
        elif path.endswith(".jsonl"):
            for line in text.splitlines():
                if line.strip():
                    _json_items(_decoded_json(line), strings, hosts)
        elif path.endswith((".yml", ".yaml")):
            _yaml_items(text, strings, hosts)
        else:
            return None
    except DecodeError:
        raise
    except ImportError:
        raise DecodeError("YAML support is not installed") from None
    except (ValueError, RecursionError) as error:   # json errors and nesting too deep
        raise DecodeError(type(error).__name__) from None
    except Exception as error:
        # yaml.YAMLError and anything else a parser raises: never let a
        # malformed file stop the check, and never let it pass unchecked.
        raise DecodeError(type(error).__name__) from None
    return strings, hosts


def _line_rules(line: str, cls: str, rules: FileRules) -> list[str]:
    """Rule messages for one line of text. Messages never include the matched value."""
    found = []
    if INLINE_ALLOW in line:
        found.append("inline scanner allow comment")
    for m in IPV4_RE.finditer(line):
        if not _ipv4_ok(m.group(1)):
            found.append("IPv4 address outside documentation and loopback ranges")
    for m in IPV6_RE.finditer(line):
        if not _ipv6_ok(m.group(1)):
            found.append("IPv6 address outside 2001:db8::/32 and loopback")
    for m in EMAIL_RE.finditer(line):
        if not is_reserved_host(m.group(1)):
            found.append("email address outside reserved domains")
    if cls not in STRICT_CLASSES:
        return found
    for m in URL_RE.finditer(line):
        host = _host_of(m.group(1))
        if host and not _host_ok(host, cls, rules):
            found.append("URL host not reserved or permitted")
    for m in PHONE_RE.finditer(line):
        exchange, number_part = m.group(3), int(m.group(4))
        if not (exchange == "555" and 100 <= number_part <= 199):
            found.append("phone number outside 555-0100 to 555-0199")
    if SSN_RE.search(line):
        found.append("SSN-shaped number")
    return found


def check_content(path: str, data: bytes, cls: str, rules: FileRules | None = None) -> list[str]:
    """Rule violations for one file, as "path:line: rule (detail)" strings.

    The detail never quotes surrounding text, so a violation in a real file
    does not copy that file's content into a test log.
    """
    rules = rules or FileRules()
    found: list[str] = []
    name = path.rsplit("/", 1)[-1]
    if name == ".gitattributes":
        # Diff attributes apply to all of history in git log -p: one line can
        # hide every file of a type from the secret scan (H2 amendment A, A2).
        found.append(f"{path}: gitattributes file is not allowed")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if cls in STRICT_CLASSES:
            found.append(f"{path}: binary or non-UTF-8 content in a data-bearing path")
        return found

    strict = cls in STRICT_CLASSES
    for number, line in enumerate(text.split("\n"), start=1):
        found += [f"{path}:{number}: {message}" for message in _line_rules(line, cls, rules)]

    # Escapes such as \u0038 in JSON or YAML hide a value from the line rules,
    # so the same rules also run on every decoded string. A rule already
    # reported for this file from the raw text is not repeated: the file fails
    # either way. A JSON, JSONL or YAML file that cannot be decoded completely
    # fails in every class, since its escaped text cannot be checked.
    try:
        items = _decoded_items(path, text)
    except DecodeError:
        found.append(f"{path}: structured file cannot be decoded, so escaped text cannot be checked")
        items = None
    if items is not None:
        strings, hosts = items
        raw = {f.split(": ", 1)[1] for f in found if ": " in f}
        decoded = []
        for value in strings:
            for line in value.split("\n"):
                decoded += [m for m in _line_rules(line, cls, rules) if m not in raw and m not in decoded]
        found += [f"{path}: {message} (in a decoded string)" for message in decoded]
        if strict:
            for host in hosts:
                if "." in host and not _host_ok(host, cls, rules):
                    found.append(f"{path}: host field not reserved or permitted")
    return found


# --- Evaluation results: layout and redaction placeholders ------------------------

def eval_output_dir(path: str) -> str | None:
    """The pass directory an eval-output path is in (eval/results/<pass-id>/), or None.

    None for a file directly under eval/results/. Raises ValueError for any
    other layout: a deeper path, or a directory not named by a pass ID.
    """
    parts = path[len(EVAL_OUTPUT_PREFIX):].split("/")
    if len(parts) == 1 and parts[0]:
        return None
    if len(parts) == 2 and parts[1] and PASS_ID_RE.fullmatch(parts[0]):
        return EVAL_OUTPUT_PREFIX + parts[0] + "/"
    raise ValueError(path)


def parse_hash_list(data: bytes) -> dict[str, str]:
    """{name: sha256} from a pass's files.sha256; ValueError if it is not exactly that format.

    The format evaluation/evidence.py writes: ASCII lines "<sha256>  <name>",
    newline-terminated, names sorted and unique, no path separators.
    """
    text = data.decode("ascii")   # UnicodeDecodeError is a ValueError
    if not text.endswith("\n"):
        raise ValueError("no final newline")
    listed: dict[str, str] = {}
    for line in text.split("\n")[:-1]:
        m = HASH_LINE_RE.fullmatch(line)
        if m is None or "/" in m.group(2) or m.group(2) in listed:
            raise ValueError("malformed line")
        listed[m.group(2)] = m.group(1)
    if list(listed) != sorted(listed):
        raise ValueError("names not sorted")
    return listed


def _pointer_strings(doc, pointer: str):
    """(is_key, JSON pointer, string) for every key and string value, walked iteratively."""
    stack = [(doc, pointer)]
    while stack:
        value, at = stack.pop()
        if isinstance(value, str):
            yield False, at, value
        elif isinstance(value, _Pairs):
            for k, v in value:
                child = at + "/" + k.replace("~", "~0").replace("/", "~1")
                yield True, child, k
                stack.append((v, child))
        elif isinstance(value, list):
            stack.extend((v, f"{at}/{i}") for i, v in enumerate(value))


def _redaction_items(data: bytes) -> list[tuple[str, str, str, int]]:
    """(file, pointer, rule, n) of each placeholder item in a redactions.json; ValueError if malformed."""
    doc = json.loads(data.decode("utf-8"))
    if not isinstance(doc, dict) or set(doc) != {"version", "items"} or doc["version"] != 1 \
            or not isinstance(doc["items"], list):
        raise ValueError("not a redaction list")
    items = []
    for item in doc["items"]:
        if not (isinstance(item, dict) and isinstance(item.get("file"), str) and isinstance(item.get("pointer"), str)
                and isinstance(item.get("rule"), str) and type(item.get("n")) is int):
            raise ValueError("malformed item")
        if item["rule"] in PLACEHOLDER_RULES:
            items.append((item["file"], item["pointer"], item["rule"], item["n"]))
    return items


def _placeholder_problems(path: str, data: bytes, expected: dict[str, collections.Counter]) -> list[str]:
    """A file's placeholders against the items listed for it, pointer by pointer, counting each.

    A placeholder must be a whole string value's part, in the exact form, at a
    listed pointer; every listed one must be there. Only its literal form
    counts: every placeholder the decoder finds must also stand, character for
    character, in the raw text, and the raw text must hold exactly as many
    placeholder starts as the decoded strings. So an escape anywhere in or
    before a placeholder fails, whichever character it hides. Messages name
    no pointer or value.
    """
    text = data.decode("utf-8", "replace")
    raw = text.count(PLACEHOLDER_START)
    if not path.endswith((".json", ".jsonl")):
        # A YAML file decodes escapes too, so a placeholder can hide behind one;
        # its decoded strings are counted as well as its raw text.
        try:
            decoded = _decoded_items(path, text)
        except DecodeError:
            return [f"{path}: cannot be decoded, so its placeholders cannot be checked"]
        starts = sum(v.count(PLACEHOLDER_START) for v in decoded[0]) if decoded else 0
        return [f"{path}: redaction placeholder outside a JSON file"] if raw or starts or expected else []
    try:
        if path.endswith(".jsonl"):
            # Every line is a record, the last one too when it has no final
            # newline; a blank line does not decode and fails closed.
            lines = text.split("\n")
            if lines[-1] == "":
                lines.pop()
            docs = [(f"L{n}", _decoded_json(line)) for n, line in enumerate(lines, start=1)]
        else:
            docs = [("", _decoded_json(text))]
    except (ValueError, RecursionError):
        return [f"{path}: cannot be decoded, so its placeholders cannot be checked"]
    found: dict[str, collections.Counter] = {}
    decoded_all: collections.Counter = collections.Counter()
    starts = 0
    problems = []
    for prefix, doc in docs:
        for is_key, pointer, value in _pointer_strings(doc, prefix):
            starts += value.count(PLACEHOLDER_START)
            matches = collections.Counter((m.group(1), int(m.group(2))) for m in PLACEHOLDER_RE.finditer(value))
            decoded_all.update(matches)
            if value.count(PLACEHOLDER_START) != sum(matches.values()):
                problems.append(f"{path}: a malformed redaction placeholder")
            if is_key and matches:
                problems.append(f"{path}: a redaction placeholder in an object key")
            elif matches:
                found.setdefault(pointer, collections.Counter()).update(matches)
    # A literal placeholder holds no backslash, so it decodes to itself; equal
    # counts mean every decoded placeholder is a literal one.
    literal = collections.Counter((m.group(1), int(m.group(2))) for m in PLACEHOLDER_RE.finditer(text))
    if starts != raw or literal != decoded_all:
        problems.append(f"{path}: a redaction placeholder is escaped or split")
    if found != expected:
        problems.append(f"{path}: redaction placeholders differ from the items redactions.json lists")
    return problems


def eval_output_problems(files: dict[str, bytes]) -> list[str]:
    """Layout and placeholder problems of the eval-output files among the tracked files (path -> content).

    Each pass directory needs its redactions.json; a placeholder anywhere else
    (a file outside a pass directory, or a file no item names) fails. The hash
    list's delegation is a provenance check (provenance_problems).
    """
    problems = []
    dirs: dict[str, list[str]] = {}
    for path in sorted(p for p in files if path_class(p) == EVAL_OUTPUT):
        try:
            d = eval_output_dir(path)
        except ValueError:
            problems.append(f"{path}: not a file of a pass directory or directly under {EVAL_OUTPUT_PREFIX}")
            continue
        if d is None:
            problems += _placeholder_problems(path, files[path], {})
        else:
            dirs.setdefault(d, []).append(path)
    for d, paths in sorted(dirs.items()):
        if d + REDACTIONS not in files:
            problems.append(f"{d}: no {REDACTIONS}")
            continue
        try:
            items = _redaction_items(files[d + REDACTIONS])
        except (ValueError, KeyError):
            problems.append(f"{d}{REDACTIONS}: not a valid redaction list")
            continue
        expected: dict[str, dict[str, collections.Counter]] = {}
        for name, pointer, rule, n in items:
            expected.setdefault(d + name, {}).setdefault(pointer, collections.Counter())[(rule, n)] += 1
        for name in sorted(set(expected) - set(paths)):
            problems.append(f"{d}{REDACTIONS}: an item names a file that is not in the directory")
        for path in paths:
            problems += _placeholder_problems(path, files[path], expected.get(path, {}))
    return problems


# --- Provenance --------------------------------------------------------------

ENTRY_KEYS = frozenset({"path", "sha256", "class", "source", "permitted_hosts", "unknown_hosts", "notes"})
ENTRY_CLASSES = frozenset({"synthetic", "public", "eval-output"})
SHA256_RE = re.compile(r"[0-9a-f]{64}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def schema_problems(doc) -> list[str]:
    """Structural problems in a parsed provenance document."""
    if not isinstance(doc, dict) or set(doc) != {"version", "files"} or doc.get("version") != 1:
        return ["provenance: top level must be exactly {\"version\": 1, \"files\": [...]}"]
    if not isinstance(doc["files"], list):
        return ["provenance: files must be a list"]
    problems = []
    seen = set()
    for i, entry in enumerate(doc["files"]):
        where = f"provenance entry {i}"
        if not isinstance(entry, dict):
            problems.append(f"{where}: not an object")
            continue
        extra = set(entry) - ENTRY_KEYS
        if extra:
            problems.append(f"{where}: unknown keys {sorted(extra)}")
        path = entry.get("path")
        if not isinstance(path, str) or not path or any(c in path for c in "*?[]") or path.startswith("/"):
            problems.append(f"{where}: path must be an exact relative path")
            continue
        where = f"provenance {path}"
        if path in seen:
            problems.append(f"{where}: duplicate entry")
        seen.add(path)
        if path == PROVENANCE:
            problems.append(f"{where}: the provenance file must not declare itself")
        if not isinstance(entry.get("sha256"), str) or not SHA256_RE.fullmatch(entry["sha256"]):
            problems.append(f"{where}: sha256 must be 64 lowercase hex characters")
        cls = entry.get("class")
        if cls not in ENTRY_CLASSES:
            problems.append(f"{where}: class must be one of {sorted(ENTRY_CLASSES)}")
        if cls in ("public", "eval-output") and not (isinstance(entry.get("source"), str) and entry["source"]):
            problems.append(f"{where}: a {cls} entry needs a source")
        for key in ("permitted_hosts", "unknown_hosts"):
            if key in entry and not (isinstance(entry[key], list) and all(isinstance(h, str) and h for h in entry[key])):
                problems.append(f"{where}: {key} must be a list of names")
        if "notes" in entry and not isinstance(entry["notes"], str):
            problems.append(f"{where}: notes must be a string")
    return problems


def provenance_problems(doc, files: dict[str, bytes]) -> list[str]:
    """Problems binding provenance to the tracked files (path -> content).

    Data-bearing and reference files each need their own entry. An eval-output
    file directly under eval/results/ needs its own eval-output entry too. A
    pass directory's files are covered by one eval-output entry for its
    files.sha256, whose source is the pass ID: that list must then name exactly
    the directory's other files, each with its current hash (delegation).
    """
    problems = schema_problems(doc)
    if problems:
        return problems
    entries = {e["path"]: e for e in doc["files"]}
    needed = {p for p in files if path_class(p) in (DATA, REFERENCE)}
    for path in sorted(needed - entries.keys()):
        problems.append(f"{path}: no provenance entry")
    for path in sorted(entries.keys() - files.keys()):
        problems.append(f"provenance {path}: names a file that is not tracked")
    eval_paths = {p for p in files if path_class(p) == EVAL_OUTPUT}
    for path in sorted(entries.keys() & files.keys()):
        if path in eval_paths:
            continue
        if path not in needed:
            problems.append(f"provenance {path}: file is not in a data-bearing or reference path")
        elif entries[path]["sha256"] != sha256(files[path]):
            problems.append(f"provenance {path}: sha256 does not match the file")
        elif entries[path]["class"] == "eval-output":
            problems.append(f"provenance {path}: an eval-output entry outside {EVAL_OUTPUT_PREFIX}")
    return problems + _eval_output_provenance(entries, files, eval_paths)


def _eval_output_provenance(entries: dict, files: dict[str, bytes], eval_paths: set[str]) -> list[str]:
    problems = []
    for path in sorted(entries.keys() & eval_paths):
        if entries[path]["class"] != "eval-output":
            problems.append(f"provenance {path}: an entry under {EVAL_OUTPUT_PREFIX} must be class eval-output")
        elif entries[path]["sha256"] != sha256(files[path]):
            problems.append(f"provenance {path}: sha256 does not match the file")
    dirs: dict[str, set[str]] = {}
    for path in sorted(eval_paths):
        try:
            d = eval_output_dir(path)
        except ValueError:
            continue   # a layout problem, reported by eval_output_problems
        if d is None:
            if path not in entries:
                problems.append(f"{path}: no provenance entry")
        else:
            dirs.setdefault(d, set()).add(path[len(d):])
    for d, names in sorted(dirs.items()):
        hash_list = d + HASH_LIST
        pass_id = d[len(EVAL_OUTPUT_PREFIX):-1]
        for name in sorted(names - {HASH_LIST}):
            if d + name in entries:
                problems.append(f"provenance {d}{name}: covered by its pass's {HASH_LIST}, so it takes no entry")
        if hash_list not in entries:
            problems.append(f"{d}: no provenance entry for its {HASH_LIST}")
            continue
        if entries[hash_list].get("source") != pass_id:
            problems.append(f"provenance {hash_list}: the source must be the pass ID")
        try:
            listed = parse_hash_list(files[hash_list])
        except ValueError:
            problems.append(f"{hash_list}: not a valid hash list")
            continue
        others = names - {HASH_LIST}
        for name in sorted(others - listed.keys()):
            problems.append(f"{d}{name}: not listed in {HASH_LIST}")
        for name in sorted(listed.keys() - others):
            problems.append(f"{hash_list}: lists a file that is not in the directory")
        for name in sorted(others & listed.keys()):
            if listed[name] != sha256(files[d + name]):
                problems.append(f"{d}{name}: differs from its {HASH_LIST} entry")
    return problems


def file_rules(entry: dict | None) -> FileRules:
    if entry is None:
        return FileRules()
    return FileRules(permitted_hosts=frozenset(h.lower() for h in entry.get("permitted_hosts", [])))


def update_hashes(doc: dict, files: dict[str, bytes]) -> dict:
    """A copy of doc with sha256 refreshed for the given existing entries only.

    Never adds an entry and never touches class, source or any other field:
    declaring what a file is stays a reviewed, manual change.
    """
    out = json.loads(json.dumps(doc))
    by_path = {e["path"]: e for e in out["files"]}
    for path, data in files.items():
        if path not in by_path:
            raise KeyError(f"{path}: no provenance entry; add one by hand with its class and source")
        by_path[path]["sha256"] = sha256(data)
    return out


def render(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--update-hashes", nargs="+", metavar="PATH", required=True,
                        help="repository-relative paths whose provenance sha256 to refresh")
    args = parser.parse_args(argv)
    prov = REPO_ROOT / PROVENANCE
    doc = json.loads(prov.read_text(encoding="utf-8"))
    files = {p: (REPO_ROOT / p).read_bytes() for p in args.update_hashes}
    prov.write_text(render(update_hashes(doc, files)), encoding="utf-8")
    print(f"refreshed {len(files)} provenance hashes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
