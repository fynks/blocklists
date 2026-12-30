#!/usr/bin/env python3
"""Merge blocked domains into url-list.txt and build a hosts-format blocklist.

Usage: url-to-hosts.py [options]

Options:
  -j FILE   Path to the AdGuard DNS blocked export (default: ./blocked.json)
  -k BASE   Additional base domain whose subdomains are skipped (repeatable)
  -s        Show per-section deduplication statistics
  -v        Verbose mode (show duplicates being removed)
  -h        Show this help

Pipeline: blocked export (optional, unioned into the "Blocked JSON" section
of url-list.txt) + url-list.txt -> URL normalization + global dedup ->
blocklists/personal.txt (hosts format).

Supported inputs for -j/--json (auto-detected):
  * blocked.json from agdns blocked --format json, either the current wrapper
    {"items": [{"domain": ...}], ...} or a bare list of query-log objects
  * blocked-urls.txt from agdns blocked --url-only (one domain per line)
  * legacy newline-delimited JSON objects ({"domain": ...} per line)

The export is optional: when it is absent, empty or unparsable the script
works with url-list.txt only. Domains already in url-list.txt are always kept.
"""

from __future__ import annotations

import argparse
import json
import locale
import re
import stat
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_JSON_FILE = SCRIPT_DIR / "blocked.json"
DEFAULT_URLS_FILE = SCRIPT_DIR / "blocked-urls.txt"
INPUT_FILE = SCRIPT_DIR / "url-list.txt"
OUTPUT_FILE = SCRIPT_DIR / ".." / "blocklists" / "personal.txt"

SECTION_MARKER = "#============ Blocked JSON ============"
SECTION_HEADER_RE = re.compile(r"^#=+\s")
SECTION_PREFIX_RE = re.compile(r"^#=+\s*")
SECTION_SUFFIX_RE = re.compile(r"\s*=*$")
SEPARATOR_RE = re.compile(r"^-+$")

# Any *subdomain* of these bases is dropped everywhere; the base itself is
# kept. Both are hosts that publish random machine-generated subdomains that
# would otherwise add thousands of entries.
SKIP_SUBDOMAIN_BASES = (
    "metric.gstatic.com",
    "fbcdn.net",
    "rekhtadictionary.com",
    "rekhta.pc.cdn.bitgravity.com",
    "rekhtastaticcdn.pc.cdn.bitgravity.com",
    "m.stripe.com",
    "counter.dev",
    "app.ahrefs.com",
    "w.hcaptcha.com",
)

# Bare domain: labels of alnum/hyphen, no leading/trailing hyphen per label.
DOMAIN_RE = re.compile(
    r"[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*"
)
SCHEME_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://")
URL_SPLIT_RE = re.compile(r"[/?#:].*")
# Any URL delimiter; absence means the line is already a bare domain.
URL_DELIMITER_RE = re.compile(r"://|[/?#:]")

RED = "\033[0;31m"
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
NC = "\033[0m"


@dataclass(frozen=True, slots=True)
class ExtractionStats:
    total: int
    unique: int
    duplicates: int
    skipped: int


def print_status(color: str, *args: object) -> None:
    """Print a timestamped status line to stdout."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"{color}[{now}]{NC} " + " ".join(str(a) for a in args))


def print_warn(*args: object) -> None:
    print_status(YELLOW, *args)


def print_error(*args: object) -> None:
    print_status(RED, *args)


def load_skip_bases(extra_bases: Iterable[str], verbose: bool) -> tuple[str, ...]:
    """Built-in plus user-supplied base domains, returned as dot suffixes."""
    bases = {
        base.strip().lower()
        for base in (*SKIP_SUBDOMAIN_BASES, *extra_bases)
        if base.strip() and not base.strip().startswith("#")
    }
    suffixes = tuple(f".{base}" for base in sorted(bases))
    if verbose and suffixes:
        print_status(YELLOW, "Skipping subdomains of:")
        for suffix in suffixes:
            print(f"  *{suffix}", file=sys.stderr)
    return suffixes


def is_skipped(lower_domain: str, skip_suffixes: tuple[str, ...]) -> bool:
    """True if domain is a strict subdomain of any skip base."""
    return lower_domain.endswith(skip_suffixes)


def replace_file(temp_path: Path, dest_path: Path) -> None:
    """Move temp_path over dest_path, preserving the destination's mode."""
    try:
        mode = stat.S_IMODE(dest_path.stat().st_mode)
        temp_path.chmod(mode)
    except OSError:
        pass
    temp_path.replace(dest_path)


def file_exists_nonempty(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 0


def gnu_sorted(iterable: Iterable[str]) -> list[str]:
    """Sort like GNU sort: locale collation under the current environment."""
    locale.setlocale(locale.LC_ALL, "")
    return sorted(iterable, key=locale.strxfrm)


def normalize_domain(line: str) -> str:
    """Normalize a URL to a bare domain:
    https://sub.host.tld/path?a=b#anchor:8080 -> sub.host.tld"""
    # Fast path: a bare domain has no URL delimiter and needs no splitting.
    # This is the overwhelmingly common case in both the export and url-list.
    if URL_DELIMITER_RE.search(line) is None:
        return line.rstrip(".")
    if SCHEME_RE.search(line):
        line = SCHEME_RE.sub("", line)
    line = URL_SPLIT_RE.sub("", line)  # path/query/fragment/port
    return line.rstrip(".")  # trailing dot


def valid_domain(domain: str) -> bool:
    return bool(DOMAIN_RE.fullmatch(domain))


def iter_domain_candidates(text: str) -> Iterator[str]:
    """Yield domain strings from an agdns export without assuming its shape.

    Handles standard JSON, newline-delimited JSON, and plain one-domain-per-line
    text (``blocked-urls.txt``). A JSON object's ``items`` and ``stats``
    members are searched so that both the wrapper metadata and the raw
    query-log records are covered.
    """
    stripped = text.lstrip()
    if not stripped:
        return

    if stripped.startswith(("{", "[")):
        try:
            yield from _iter_json_domains(json.loads(text))
            return
        except ValueError:
            pass  # fall through to line-oriented parsing (NDJSON / plain text)

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("{", "[")):
            try:
                yield from _iter_json_domains(json.loads(line))
            except ValueError:
                continue
        else:
            yield line


def _iter_json_domains(data: object) -> Iterator[str]:
    """Walk a parsed JSON value and yield candidate domain strings."""
    if isinstance(data, str):
        yield data
    elif isinstance(data, dict):
        domain = data.get("domain")
        if isinstance(domain, str):
            yield domain
        # `items` holds raw query-log objects (new + old agdns --format json)
        # and `stats` holds /stats/domains entries from older versions. They
        # are the common case, so iterate them directly rather than recursing.
        for key in ("items", "stats"):
            value = data.get(key)
            if isinstance(value, list):
                yield from _iter_record_list(value)
    elif isinstance(data, list):
        yield from _iter_record_list(data)


def _iter_record_list(items: list[object]) -> Iterator[str]:
    """Yield domain strings from a list of query-log records.

    Each item may be a record object with a ``domain`` member, or a bare
    domain string (e.g. a plain list of domains).
    """
    for item in items:
        if isinstance(item, dict):
            domain = item.get("domain")
            if isinstance(domain, str):
                yield domain
        elif isinstance(item, str):
            yield item


def _record_count(data: object) -> int | None:
    """Best-effort count of JSON query-log records, from a parsed value.

    Uses the already-parsed object (no second parse) so the caller can read
    the record count for its summary without re-decoding the whole export.
    """
    if isinstance(data, dict):
        count = data.get("count")
        if isinstance(count, int) and not isinstance(count, bool):
            return count
    elif isinstance(data, list):
        return len(data)
    return None


def validate_input(json_file: Path, have_json: bool) -> None:
    """blocked.json (or blocked-urls.txt) is optional; url-list.txt is only
    required when the export cannot supply domains either."""
    if not file_exists_nonempty(json_file):
        if not json_file.exists():
            print_warn(f"blocked export not found ({json_file}), "
                       "continuing with url-list.txt only")
        else:
            print_warn(f"blocked export is empty ({json_file}), "
                       "continuing with url-list.txt only")

    if not file_exists_nonempty(INPUT_FILE):
        if have_json:
            print_warn("url-list.txt missing or empty, "
                       f"a new list will be created at {INPUT_FILE}")
        else:
            print_error(f"Error: no input available: {json_file} is "
                        f"absent/empty and {INPUT_FILE} is missing or empty")
            sys.exit(1)


def extract_json_domains(
    json_file: Path,
    skip_suffixes: tuple[str, ...],
) -> tuple[list[str], ExtractionStats | None]:
    """Extract unique, valid domains from an agdns export.

    Returns (domains, stats) where domains preserves first-seen order and is
    lowercased for consistent dedup downstream. On failure the list is empty
    and the caller falls back to url-list.txt only.
    """
    if not file_exists_nonempty(json_file):
        return [], None

    print_warn(f"Extracting domains from {json_file}...")

    try:
        text = json_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        print_warn(f"Warning: could not read {json_file}, "
                   "continuing with url-list.txt only")
        return [], None

    total = 0
    skipped = 0
    ordered: dict[str, None] = {}

    # Parse JSON once and reuse the parsed value for both domain extraction
    # and the record count, avoiding a second full decode of the export.
    stripped = text.lstrip()
    parsed: object | None = None
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None

    if parsed is not None:
        candidates = _iter_json_domains(parsed)
        counted = _record_count(parsed)
    else:
        candidates = iter_domain_candidates(text)
        counted = None

    for raw in candidates:
        candidate = normalize_domain(raw.strip())
        if not candidate or not valid_domain(candidate):
            continue

        total += 1
        key = candidate.lower()
        if is_skipped(key, skip_suffixes):
            skipped += 1
            continue
        ordered.setdefault(key, None)

    domains = list(ordered)
    unique = len(domains)
    if unique == 0:
        print_warn(f"No valid domains found in {json_file}, "
                   "continuing with url-list.txt only")
        return [], None

    # For a JSON report with a `count` field (agdns --format json), report
    # the record count rather than the number of domain strings walked.
    if counted is not None:
        total = max(counted, unique + skipped)
    duplicates = max(0, total - unique - skipped)
    print_status(GREEN,
                 f"Extracted {total} entries, {unique} unique valid domains, "
                 f"{duplicates} duplicates and {skipped} skipped subdomains "
                 "dropped")
    # First-seen order, like the awk pass: sort -u is only applied when the
    # fresh domains are unioned with a non-empty old section.
    return domains, ExtractionStats(
        total=total,
        unique=unique,
        duplicates=duplicates,
        skipped=skipped,
    )


def read_blocked_json_section(path: Path) -> list[str]:
    """Domains from the previous "Blocked JSON" section of url-list.txt."""
    domains: list[str] = []
    if not file_exists_nonempty(path):
        return domains
    grab = False
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line == SECTION_MARKER:
                grab = True
                continue
            if grab and SECTION_HEADER_RE.match(line):
                break
            if grab and line.lstrip().startswith("#"):
                continue
            if grab and line.strip():
                domains.append(line.strip())
    return domains


def merge_into_url_list(json_domains: list[str]) -> None:
    """Union the fresh extraction with the previous "Blocked JSON" section
    so domains survive re-runs even after leaving the export."""
    if not json_domains:
        return

    print_warn(f"Merging domains into {INPUT_FILE}...")

    old_section = read_blocked_json_section(INPUT_FILE)
    if old_section:
        print_warn(f"Keeping {len(old_section)} domains already present "
                   "in the Blocked JSON section")

    # Case-insensitive dedup happens in the next pass, so a plain union of
    # both sets is enough here (sort -u); with nothing to union, the fresh
    # domains are kept in export order like the bash cp fallback.
    if old_section:
        union = gnu_sorted({d.lower() for d in old_section}
                           | set(json_domains))
    else:
        union = json_domains

    # Rewrite url-list.txt without the old section, then append the union.
    lines: list[str] = []
    if file_exists_nonempty(INPUT_FILE):
        skip = False
        with INPUT_FILE.open("r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.rstrip("\r\n")
                if line == SECTION_MARKER:
                    skip = True
                    continue
                if skip and SECTION_HEADER_RE.match(line):
                    skip = False
                if skip:
                    continue
                lines.append(line)

    tmp = INPUT_FILE.with_name(INPUT_FILE.name + ".tmp")
    output_lines = [*lines, SECTION_MARKER, *union]
    tmp.write_text("".join(f"{line}\n" for line in output_lines),
                   encoding="utf-8")
    replace_file(tmp, INPUT_FILE)
    print_status(GREEN, f"Updated source list with {len(union)} domains "
                        f"in the Blocked JSON section: {INPUT_FILE}")


def deduplicate_list(
    skip_suffixes: tuple[str, ...],
    show_stats: bool,
    verbose: bool,
) -> list[str]:
    """Normalize URLs, drop skipped subdomains and invalid entries,
    deduplicate globally and case-insensitively.

    Rewrites url-list.txt and returns the unique domains for hosts output.
    """
    if not file_exists_nonempty(INPUT_FILE):
        return []

    print_warn(f"Deduplicating {INPUT_FILE}...")

    removed = 0
    skipped_removed = 0
    invalid_removed = 0
    cleaned: list[str] = []
    domains: list[str] = []
    seen: set[str] = set()

    section = "(top)"
    section_original = 0
    section_unique = 0

    def flush_section_stats() -> None:
        if show_stats:
            print(f"  Section: {section}\n"
                  f"    Original: {section_original}, "
                  f"Unique: {section_unique}, "
                  f"Removed: {section_original - section_unique}",
                  file=sys.stderr)

    with INPUT_FILE.open("r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")

            # Section headers are kept verbatim; their title is extracted
            # for per-section statistics.
            if SECTION_HEADER_RE.match(line):
                flush_section_stats()
                section = SECTION_PREFIX_RE.sub("", line)
                section = SECTION_SUFFIX_RE.sub("", section)
                section_original = 0
                section_unique = 0
                cleaned.append(line)
                continue

            if line.lstrip().startswith("#"):
                continue

            line = line.strip()
            if not line or SEPARATOR_RE.fullmatch(line):
                continue

            section_original += 1

            line = normalize_domain(line)
            if not line:
                continue

            if not valid_domain(line):
                invalid_removed += 1
                if verbose:
                    print(f"  Dropping invalid domain: {line}",
                          file=sys.stderr)
                continue

            key = line.lower()

            # Skipped subdomains are dropped from the list as well
            if is_skipped(key, skip_suffixes):
                skipped_removed += 1
                if verbose:
                    print(f"  Skipping subdomain: {line}", file=sys.stderr)
                continue

            # DNS is case insensitive: dedupe on the lowercased key, keep
            # the original spelling of the first occurrence
            if key in seen:
                removed += 1
                if verbose:
                    print(f"  Removing duplicate domain: {line}",
                          file=sys.stderr)
                continue

            seen.add(key)
            section_unique += 1
            cleaned.append(line)
            domains.append(line)

    flush_section_stats()

    tmp = INPUT_FILE.with_name(INPUT_FILE.name + ".tmp")
    tmp.write_text("".join(f"{line}\n" for line in cleaned),
                   encoding="utf-8")
    replace_file(tmp, INPUT_FILE)
    print_status(GREEN, "Updated source list with normalized, "
                        f"unique domains: {INPUT_FILE}")

    unique_count = len(domains)
    if unique_count == 0:
        print_error("Error: no valid domains found to generate a blocklist")
        sys.exit(1)

    print_status(GREEN,
                 f"Deduplicated list: {unique_count} unique domains, "
                 f"{removed} duplicates removed, "
                 f"{skipped_removed} skipped subdomains dropped, "
                 f"{invalid_removed} invalid entries dropped")
    return domains


def generate_hosts_file(domains: Iterable[str]) -> int:
    output_path = OUTPUT_FILE.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    print_warn("Generating hosts file...")

    # Collate like GNU sort under the current locale so the output ordering
    # matches the previous bash implementation.
    sorted_domains = gnu_sorted(domains)
    unique_count = len(sorted_domains)
    current_date = datetime.now().strftime("%d-%m-%Y")

    tmp = output_path.with_name(output_path.name + ".tmp")
    lines = [
        "# Title: Personal Blocklist (Hosts Format)\n",
        "# Description: Domains blocked based on personal preferences\n",
        f"# Total unique domains: {unique_count}\n",
        f"# Generated at: {current_date}\n",
        "#\n",
        "# Hosts file format: 0.0.0.0 example.com\n",
        "\n",
        *(f"0.0.0.0 {domain}\n" for domain in sorted_domains),
    ]
    tmp.write_text("".join(lines), encoding="utf-8")
    tmp.replace(output_path)

    print_status(GREEN, f"Generated hosts file with {unique_count} "
                        "unique domains")
    print_status(GREEN, f"Output: {OUTPUT_FILE}")
    return unique_count


def validate_output(unique_count: int) -> None:
    if not OUTPUT_FILE.is_file() or unique_count <= 0:
        print_error("Error: Failed to generate output file")
        sys.exit(1)

    print_status(GREEN, "Validation successful!")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="url-to-hosts.py",
        description="Merges domains from blocked.json (optional) into "
                    "url-list.txt, deduplicates the list and generates a "
                    "hosts format blocklist. Existing domains in "
                    "url-list.txt are always kept.",
        epilog="Configured skip bases (subdomains of these are dropped):\n"
               + "\n".join(f"  *.{b}" for b in SKIP_SUBDOMAIN_BASES),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-j", "--json", metavar="FILE",
                        default=DEFAULT_JSON_FILE,
                        help="Path to blocked.json or blocked-urls.txt "
                             f"(default: {DEFAULT_JSON_FILE})")
    parser.add_argument("-k", "--skip-base", metavar="BASE",
                        action="append", default=[],
                        help="Additional base domain whose subdomains are "
                             "skipped (repeatable)")
    parser.add_argument("-s", "--stats", action="store_true",
                        help="Show per-section deduplication statistics")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose mode (show duplicates being removed)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)

    skip_suffixes = load_skip_bases(args.skip_base, args.verbose)
    json_file = Path(args.json)
    default_urls = DEFAULT_JSON_FILE.with_name(DEFAULT_URLS_FILE.name)
    if json_file == DEFAULT_JSON_FILE and not file_exists_nonempty(json_file):
        if file_exists_nonempty(default_urls):
            json_file = default_urls

    print_status(GREEN, "Starting blocklist generation...")

    # Whether the export can contribute domains decides how strict the
    # input validation needs to be.
    have_json = file_exists_nonempty(json_file)
    validate_input(json_file, have_json)

    json_domains, _stats = extract_json_domains(json_file, skip_suffixes)
    merge_into_url_list(json_domains)
    domains = deduplicate_list(skip_suffixes, args.stats, args.verbose)
    unique_count = generate_hosts_file(domains)
    validate_output(unique_count)

    print_status(GREEN, "Done! Blocklist is ready to deploy.")


if __name__ == "__main__":
    main()
