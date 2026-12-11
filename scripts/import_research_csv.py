#!/usr/bin/env python3
"""Build OpenLens' bundled research catalog from the combined research CSV.

The importer deliberately does no fuzzy matching. Names are deduplicated after
Unicode/case/punctuation normalization, and the explicit alias table below is
limited to identifiable products, APIs, and former/current names. Composite
rows such as "Tool A / Tool B" remain separate research entries.

Only metadata is read and written; this script never performs network access.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path
from typing import Iterable


DEFAULT_OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "crates"
    / "sources"
    / "data"
    / "research_catalog.json"
)
NAME_COLUMNS = ("Tool", "tool_or_source", "tool", "Tool_Name")

# Every research-bearing CSV column is assigned to exactly one normalized list.
# Exact duplicate values are collapsed, but differing opinions and caveats are
# retained rather than replaced by a supposedly authoritative summary.
LIST_FIELDS = {
    "categories": ("Category", "category"),
    "input_types": ("Input types", "input_type", "Primary_Inputs", "input_types"),
    "descriptions": ("What it returns",),
    "mechanisms": (
        "How it gets its data (mechanism)",
        "how_data_is_obtained",
        "data_source_model",
        "Data_Collection_Mechanism",
        "how_it_gets_its_data",
    ),
    "data_sources": ("data_origin", "Underlying_Data_Sources"),
    "access_models": ("Access model", "access_model", "access"),
    "costs": ("2026 cost", "Cost_Tier", "pricing_model"),
    "api_availability": ("API?", "API_Availability"),
    "integrability": ("Integrability",),
    "integration_notes": (
        "Integration notes (for your app)",
        "app_integration_pattern",
        "implementation_note",
        "App_Integration_Method",
    ),
    "integration_paths": ("integration_path",),
    "compliance_notes": (
        "Legal / compliance risk",
        "privacy_or_quality_caveat",
        "compliance_note",
        "Legal_Technical_Considerations",
        "legal_tos_risk",
    ),
    "confidence": ("Confidence",),
    "tool_types": ("type",),
    "research_notes": ("notes",),
    "urls": ("url",),
}

# Canonical name -> unambiguous aliases. Do not turn this into substring or
# edit-distance matching: similarly named OSINT products are often unrelated.
CANONICAL_ALIASES = {
    "Abstract Email Validation": ("Abstract Email Verification",),
    "Abstract Phone Validation": ("Abstract Phone Validation / AbstractAPI",),
    "Apollo.io": ("Apollo",),
    "Bing Web Search": ("Bing Web Search API",),
    "Blockchain.com API": ("Blockchain.com Explorer API",),
    "Clearbit": (
        "Clearbit (Breeze Intelligence / HubSpot)",
        "Clearbit (HubSpot Breeze Intelligence)",
        "Clearbit (now Breeze, HubSpot)",
    ),
    "Constella Intelligence": ("Constella Intelligence (formerly Vigilante)",),
    "crt.sh": ("crt.sh (Certificate Transparency Logs)",),
    "Ekata": ("Ekata (Mastercard)",),
    "EmailRep": ("EmailRep.io",),
    "Epieos": ("Epieos API", "Epios"),
    "ExifTool": ("ExifTool (metadata)",),
    "GitHub REST API": ("GitHub REST/GraphQL API",),
    "GLEIF API": ("GLEIF LEI API", "GLEIF LEI Search"),
    "Google libphonenumber": (
        "libphonenumber (Google)",
        "E.164 / libphonenumber (Google)",
    ),
    "Google Programmable Search": (
        "Google Custom Search",
        "Google Programmable Search (CSE)",
    ),
    "Gravatar": ("Gravatar API",),
    "Have I Been Pwned": ("Have I Been Pwned (HIBP)",),
    "Hunter.io": ("Hunter",),
    "Intelligence X (IntelX)": ("Intelligence X",),
    "IPQualityScore Phone Validation": (
        "IPQualityScore (IPQS) Phone Validator",
        "IPQualityScore Phone",
        "IPQualityScore Phone Validator",
    ),
    "LexisNexis Accurint": ("LexisNexis Accurint / Risk Solutions",),
    "MaxMind GeoIP": ("MaxMind",),
    "Melissa Data": ("Melissa",),
    "NeverBounce": ("NeverBounce (ZoomInfo)",),
    "NumLookup": ("NumLookup (numlookupapi)",),
    "Numverify (APILayer)": ("Numverify",),
    "People Data Labs": ("People Data Labs (PDL)",),
    "Pipl": ("Pipl API",),
    "PSBDMP (Pastebin Dump Search)": ("PSBDMP.ws",),
    "Pwned Passwords": ("HIBP Pwned Passwords",),
    "Reverse Phone Lookup": ("Reverse Phone Lookup (reverse.phonenumber)",),
    "SEC EDGAR": ("SEC EDGAR API",),
    "ShadowDragon (Horizon)": ("ShadowDragon SocialNet/Horizon",),
    "Snoop Project": ("Snoop",),
    "Telnyx Number Lookup": ("Telnyx Number Lookup API",),
    "TLOxp": ("TLO (TransUnion TLOxp)", "TLOxp (TransUnion)"),
    "Twilio Lookup": ("Twilio Lookup API", "Twilio Lookup v2"),
    "URLhaus": ("Abuse.ch URLhaus",),
    "URLScan.io": ("URLScan",),
    "ViewDNS.info": ("ViewDNS",),
    "Vonage Number Insight": ("Nexmo/Vonage Lookup",),
    "Wayback Machine": (
        "Internet Archive (Wayback Machine)",
        "Internet Archive Wayback Machine",
        "Wayback Machine (Internet Archive CDX API)",
    ),
    "WhatsMyName": (
        "Whatsmyname (WebBreaches)",
        "WhatsMyName (WMN dataset)",
        "whatsmyname.app",
    ),
    "Whitepages": ("Whitepages (Ekata / Mastercard)",),
    "Whitepages Pro": ("Whitepages Pro API",),
    "WhoisXML API": ("WhoisXMLAPI (Reverse Whois)",),
}

# Live means an exact adapter exists now, not that the remote service is up or
# that every API variant in the merged research row is implemented. IDs are the
# actual OpenLens source/enricher IDs and make this classification auditable.
OPENLENS_LIVE = {
    "BreachDirectory": ("breachdir",),
    "Bluesky (AT Protocol) public API": ("bluesky",),
    "Chess.com public API": ("chesscom",),
    "FastPeopleSearch": ("fastpep",),
    "GitHub REST API": ("github",),
    "GitLab API": ("gitlab",),
    "Google Public DNS": ("dns",),
    "Gravatar": ("gravatar",),
    "Have I Been Pwned": ("hibp",),
    "ICANN Lookup / RDAP": ("whois", "domain"),
    "Keybase": ("keybase",),
    "Mastodon / Fediverse": ("mastodon",),
    "Reddit API": ("reddit",),
    "Roblox API": ("roblox",),
    "Stack Exchange API": ("stackoverflow",),
    "Steam Web API": ("steam",),
    "TinEye": ("tineye",),
    "TruePeopleSearch": ("trpeopl",),
    "TruePeopleSearch / FastPeopleSearch": ("trpeopl", "fastpep"),
    "Whitepages": ("whitepg",),
}

# Adapters that issue a real query but require user-supplied credentials.
OPENLENS_CONFIGURED_LIVE = {
    "AbuseIPDB": ("abuseipdb",),
    "Abstract Email Validation": ("abstract_email",),
    "Abstract Phone Validation": ("abstract_phone",),
    "Brave Search API": ("brave_search",),
    "EmailRep": ("emailrep",),
    "Emailable": ("emailable",),
    "Etherscan": ("etherscan",),
    "Google Programmable Search": ("google_cse",),
    "GreyNoise": ("greynoise",),
    "Hunter.io": ("hunter",),
    "Kickbox": ("kickbox",),
    "LeakCheck": ("leakcheck",),
    "Numverify (APILayer)": ("numverify",),
    "OpenCorporates": ("opencorporates",),
    "People Data Labs": ("peopledatalabs",),
    "SecurityTrails": ("securitytrails",),
    "SerpAPI": ("serpapi",),
    "Shodan": ("shodan", "internetdb"),
    "Twilio Lookup": ("twilio_lookup",),
    "VirusTotal": ("virustotal",),
    "WhoisXML API": ("whoisxml",),
    "ZeroBounce": ("zerobounce",),
}

# Passive, key-free network adapters added by the aggressive research sweep.
OPENLENS_PUBLIC_LIVE = {
    "Common Crawl": ("commoncrawl",),
    "Crossref API": ("crossref",),
    "crt.sh": ("crtsh",),
    "DuckDuckGo (html endpoint)": ("duckduckgo_exact",),
    "GDELT": ("gdelt",),
    "IPinfo": ("ipinfo",),
    "OpenAlex": ("openalex",),
    "OpenPGP / MIT PGP Keyserver": ("openpgp",),
    "RIPEstat": ("ripestat",),
    "Solana JSON-RPC": ("solana_rpc",),
    "URLScan.io": ("urlscan",),
    "Wayback Machine": ("wayback_availability", "wayback_cdx"),
    "Wikidata Action API": ("wikidata",),
    "XposedOrNot": ("xposedornot",),
}

OPENLENS_LIVE.update(OPENLENS_CONFIGURED_LIVE)
OPENLENS_LIVE.update(OPENLENS_PUBLIC_LIVE)
OPENLENS_BUILT_IN = {"WhatsMyName": ("whatsmyname",)}


def clean(value: str | None) -> str:
    """Normalize CSV whitespace without rewriting the research wording."""

    return " ".join((value or "").split())


def ascii_fold(value: str) -> str:
    decomposed = unicodedata.normalize("NFKD", value)
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def normalize_name(value: str) -> str:
    """Conservative identity key: case, Unicode, spacing, and punctuation only."""

    value = ascii_fold(unicodedata.normalize("NFKC", value)).casefold()
    value = value.replace("&", " and ")
    return re.sub(r"[^a-z0-9]+", "", value)


def slugify(value: str) -> str:
    value = ascii_fold(value).casefold().replace("&", " and ")
    return re.sub(r"[^a-z0-9]+", "-", value).strip("-") or "tool"


def build_alias_table() -> tuple[dict[str, str], dict[str, str]]:
    aliases: dict[str, str] = {}
    canonical_names: dict[str, str] = {}
    for canonical, variants in CANONICAL_ALIASES.items():
        canonical_key = normalize_name(canonical)
        canonical_names[canonical_key] = canonical
        for variant in variants:
            variant_key = normalize_name(variant)
            previous = aliases.get(variant_key)
            if previous is not None and previous != canonical_key:
                raise ValueError(f"conflicting alias mapping for {variant!r}")
            if variant_key == canonical_key:
                raise ValueError(f"alias is already normalized-identical: {variant!r}")
            aliases[variant_key] = canonical_key
    return aliases, canonical_names


ALIASES, PREFERRED_NAMES = build_alias_table()


def identity_key(name: str) -> str:
    key = normalize_name(name)
    return ALIASES.get(key, key)


def row_name(row: dict[str, str]) -> str:
    names = [clean(row.get(column)) for column in NAME_COLUMNS]
    names = [name for name in names if name]
    if len(names) != 1:
        raise ValueError(
            f"expected one tool name at {row.get('source_file')}:"
            f"{row.get('source_row_number')}, found {names!r}"
        )
    return names[0]


def unique_sorted(values: Iterable[str]) -> list[str]:
    return sorted(set(values), key=lambda value: (value.casefold(), value))


def integration_class(
    key: str, fields: dict[str, list[str]]
) -> tuple[str, list[str]]:
    live = next((name for name in OPENLENS_LIVE if normalize_name(name) == key), None)
    if live is not None:
        return "live", list(OPENLENS_LIVE[live])
    built_in = next((name for name in OPENLENS_BUILT_IN if normalize_name(name) == key), None)
    if built_in is not None:
        return "built_in", list(OPENLENS_BUILT_IN[built_in])

    paths = {value.upper() for value in fields["integration_paths"]}
    access_text = "\n".join(
        value.casefold()
        for field in (
            "access_models",
            "costs",
            "api_availability",
            "integration_notes",
            "integration_paths",
            "tool_types",
        )
        for value in fields[field]
    )

    restricted_markers = (
        "government/le only",
        "government / law enforcement",
        "licensed only",
        "partner only",
        "enterprise only",
        "approval required",
        "vetted",
        "no public access",
        "restricted enterprise",
    )
    restricted_access = any(
        value.casefold() == "restricted" for value in fields["access_models"]
    )
    if restricted_access or any(marker in access_text for marker in restricted_markers):
        return "restricted", []

    api_values = [value.casefold() for value in fields["api_availability"]]
    explicit_no_api = bool(api_values) and all(
        value.startswith("no") or value.startswith("deprecated") for value in api_values
    )
    no_api_phrases = ("no public api", "no official api", "no api", "no (library)")
    explicit_no_api = explicit_no_api or any(
        phrase in access_text for phrase in no_api_phrases
    )
    api_markers = (
        "api",
        "rest",
        "graphql",
        "sdk",
        "oauth",
        "json-rpc",
        "rdap",
        "sparql",
        "dns over https",
    )
    has_api = bool(paths & {"LICENSED_API", "OFFICIAL_API"}) or (
        any(marker in access_text for marker in api_markers) and not explicit_no_api
    )

    offline_markers = (
        "offline",
        "local cli",
        "local library",
        "local processing",
        "local file",
        "downloadable database",
    )
    if any(marker in access_text for marker in offline_markers) and not has_api:
        return "offline", []
    if "SELF_HOST_OSS" in paths:
        return "self_hosted", []
    self_hosted_markers = (
        "self-host",
        "self host",
        "open-source cli",
        "open source cli",
        "run locally",
        "docker container",
        "python subprocess",
    )
    if any(marker in access_text for marker in self_hosted_markers):
        return "self_hosted", []
    open_source = "open source" in access_text or "open-source" in access_text
    if open_source and any(
        marker in access_text for marker in ("cli", "library", "self-hosted", "server")
    ):
        return "self_hosted", []

    keyed_markers = (
        "api key",
        "apikey",
        "key required",
        "requires authentication",
        "access token",
        "commercial",
        "paid api",
        "paid saas",
        "web paid",
        "paid web",
        "licensed_api",
        "licensed api",
        "if licensed",
        "subscription",
        "enterprise",
        "contract",
        "oauth",
        "bearer token",
        "credentials required",
        "freemium api",
        "freemium saas",
        "freemium/paid",
        "freemium / paid",
    )
    if has_api and (
        "LICENSED_API" in paths
        or any(marker in access_text for marker in keyed_markers)
    ):
        return "keyed_api", []
    if has_api:
        # This is intentionally only a candidate: the CSV suggests an
        # unauthenticated or otherwise usable API, not an OpenLens adapter.
        return "public_api_candidate", []
    if "OPEN_DATASET" in paths:
        return "offline", []
    if "REFERENCE_ONLY" in paths:
        return "reference_only", []

    handoff_markers = (
        "web",
        "portal",
        "browser",
        "saas",
        "desktop",
        "extension",
        "manual",
        "consumer site",
        "search engine",
    )
    if any(marker in access_text for marker in handoff_markers):
        return "handoff", []
    return "reference_only", []


def choose_name(key: str, names: Iterable[str], rows: list[dict[str, str]]) -> str:
    names = list(names)
    preferred = PREFERRED_NAMES.get(key)
    if preferred is not None:
        if preferred not in names:
            raise ValueError(f"preferred name {preferred!r} is absent from its alias group")
        return preferred

    source_priority = {
        "osint_tools_database-arena.csv": 0,
        "osint_tools_database-chatgpt.csv": 1,
        "osint_tools_database-perplexity.csv": 2,
        "osint_tools_database-gemini.csv": 3,
        "osint_tools_database-claude.csv": 4,
    }

    def rank(name: str) -> tuple[int, int, int, str, str]:
        matching = [row for row in rows if row["_name"] == name]
        priority = min(source_priority.get(row["source_file"], 99) for row in matching)
        return (priority, -len(matching), len(name), name.casefold(), name)

    return min(names, key=rank)


def build_catalog(rows: list[dict[str, str]]) -> dict[str, object]:
    grouped: dict[str, list[dict[str, str]]] = defaultdict(list)
    seen_source_rows: set[tuple[str, int]] = set()

    for row in rows:
        name = row_name(row)
        source_file = clean(row.get("source_file"))
        source_row_text = clean(row.get("source_row_number"))
        if not source_file or not source_row_text.isdigit():
            raise ValueError(f"invalid source provenance for {name!r}")
        source_row = int(source_row_text)
        provenance_key = (source_file, source_row)
        if provenance_key in seen_source_rows:
            raise ValueError(f"duplicate source row: {source_file}:{source_row}")
        seen_source_rows.add(provenance_key)
        row = {key: clean(value) for key, value in row.items()}
        row["_name"] = name
        grouped[identity_key(name)].append(row)

    tools: list[dict[str, object]] = []
    used_ids: set[str] = set()
    for key in sorted(grouped):
        group = grouped[key]
        names = unique_sorted(row["_name"] for row in group)
        name = choose_name(key, names, group)
        fields = {
            output_name: unique_sorted(
                row[column]
                for row in group
                for column in columns
                if row.get(column)
            )
            for output_name, columns in LIST_FIELDS.items()
        }
        integration, openlens_ids = integration_class(key, fields)

        tool_id = slugify(name)
        if tool_id in used_ids:
            tool_id = f"{tool_id}-{hashlib.sha256(key.encode()).hexdigest()[:8]}"
        if tool_id in used_ids:
            raise ValueError(f"could not create a unique ID for {name!r}")
        used_ids.add(tool_id)

        provenance = []
        for row in sorted(
            group, key=lambda item: (item["source_file"], int(item["source_row_number"]))
        ):
            source = {
                "source_file": row["source_file"],
                "source_row_number": int(row["source_row_number"]),
                "reported_name": row["_name"],
            }
            source_id = row.get("ID") or row.get("id")
            if source_id:
                source["source_id"] = source_id
            provenance.append(source)

        tool = {
            "id": tool_id,
            "name": name,
            "aliases": [alias for alias in names if alias != name],
            **fields,
            "integration": integration,
            "openlens_ids": openlens_ids,
            "source_rows": provenance,
        }
        tools.append(tool)

    tools.sort(key=lambda tool: (str(tool["name"]).casefold(), str(tool["id"])))
    covered = sum(len(tool["source_rows"]) for tool in tools)
    if covered != len(rows):
        raise AssertionError(f"source-row coverage mismatch: {covered} != {len(rows)}")

    return {
        "schema_version": 1,
        "source_row_count": len(rows),
        "source_files": unique_sorted(row["source_file"] for row in rows),
        "tools": tools,
    }


def render(catalog: dict[str, object]) -> str:
    return json.dumps(catalog, ensure_ascii=False, indent=2) + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="combined source CSV (read only)")
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify that the output is current instead of writing it",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    with args.csv.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {
            "source_file",
            "source_row_number",
            "ID",
            "id",
            *NAME_COLUMNS,
            *(column for columns in LIST_FIELDS.values() for column in columns),
        }
        missing = required.difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"CSV is missing required columns: {sorted(missing)}")
        rows = list(reader)

    output = render(build_catalog(rows))
    if args.check:
        if not args.output.exists() or args.output.read_text(encoding="utf-8") != output:
            print(f"stale or missing catalog: {args.output}", file=sys.stderr)
            return 1
        print(f"catalog is current: {args.output}")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(output, encoding="utf-8", newline="\n")
    catalog = json.loads(output)
    print(
        f"wrote {len(catalog['tools'])} normalized tools from "
        f"{catalog['source_row_count']} source rows to {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
