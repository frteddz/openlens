# OpenLens research coverage

OpenLens keeps two different kinds of research separate on purpose:

1. **Live connectors** actually issue a query and return an evidence-backed card.
2. **Catalog entries** are normalized notes from the supplied OSINT/CSINT CSV. They document tools, costs, access models, caveats, and external resources. A catalog entry is not a claim that OpenLens can run that tool.

Run `openlens-cli catalog <filter>` or open **Session → Research** in the desktop app to search all bundled entries.

## Importing an updated CSV

The importer is deterministic and offline:

```sh
python3 scripts/import_research_csv.py /path/to/osint_tools_database-combined-full.csv
python3 scripts/import_research_csv.py /path/to/osint_tools_database-combined-full.csv --check
```

Every input row is retained as provenance on exactly one normalized tool entry. Conflicting research notes are preserved as separate strings instead of being overwritten by whichever source happened to be last.

## Query selectors

The query node and CLI support `Auto`, `Username`, `Email`, `Phone`, `Domain`, `Url`, `Ip`, `Name` (person or organization), `Keyword`, and `CryptoWallet`. `Auto` infers the selector while still allowing an explicit override.

CLI:

```sh
openlens-cli check all example.com 3 domain
openlens-cli check all "Ada Lovelace" 2 name
openlens-cli check all "site:example.com confidential" 1 keyword
openlens-cli check all 0x... 1 wallet
```

## Aggressive sweep controls

- All bundled WhatsMyName sites run by default. Set `OPENLENS_FAST_SEARCH=1` for the legacy 320-site sweep or `OPENLENS_SITE_LIMIT=N` for a custom cap.
- Default Deep Search follows up to 64 leads per query with a 96-query pending ceiling.
- Email queries pivot to custom-domain infrastructure and the email local part. Free mailbox providers are excluded from domain pivots.
- URL queries pivot to their hostname. Profiles pivot through personal websites, DNS records, structured domains/IPs/wallets, contacts, mentions, and corroborated names.
- Source results are evidence leads, not identity conclusions.

## Optional API credentials

Nothing is requested until every variable needed by a connector is present. Use environment variables, for example:

```sh
export OPENLENS_VIRUSTOTAL_API_KEY='...'
export OPENLENS_ABUSEIPDB_API_KEY='...'
openlens-cli sources
```

Supported variables include:

- Infrastructure: `OPENLENS_VIRUSTOTAL_API_KEY`, `OPENLENS_ABUSEIPDB_API_KEY`, `OPENLENS_SHODAN_API_KEY`, `OPENLENS_SECURITYTRAILS_API_KEY`, `OPENLENS_GREYNOISE_API_KEY`, `OPENLENS_WHOISXML_API_KEY`
- Email/phone/risk: `OPENLENS_HIBP_API_KEY`, `OPENLENS_IPQUALITYSCORE_API_KEY`, `OPENLENS_NUMVERIFY_API_KEY`, `OPENLENS_ABSTRACT_EMAIL_API_KEY`, `OPENLENS_ABSTRACT_PHONE_API_KEY`, `OPENLENS_ZEROBOUNCE_API_KEY`, `OPENLENS_KICKBOX_API_KEY`, `OPENLENS_EMAILABLE_API_KEY`, `OPENLENS_TWILIO_ACCOUNT_SID`, `OPENLENS_TWILIO_AUTH_TOKEN`
- Web search: `OPENLENS_GOOGLE_CSE_API_KEY` + `OPENLENS_GOOGLE_CSE_CX`, `OPENLENS_BRAVE_SEARCH_API_KEY`, `OPENLENS_SERPAPI_API_KEY`
- Enrichment: `OPENLENS_HUNTER_API_KEY`, `OPENLENS_PEOPLEDATALABS_API_KEY`, `OPENLENS_OPENCORPORATES_API_KEY`, `OPENLENS_ETHERSCAN_API_KEY`, `OPENLENS_LEAKCHECK_API_KEY`

Keys are never copied into evidence URLs, error messages, or exports. Responses are sanitized; credential-like fields and raw breach rows are discarded. HIBP is inactive without a key. Breach-oriented connectors expose metadata such as breach names and exposure flags—never passwords.

## Honest labeling

- `live` / `built_in`: an adapter or bundled dataset exists in this checkout. It may still be blocked, rate-limited, or configured by the user.
- `keyed_api`: requires credentials and often a paid plan.
- `public_api_candidate`: promising research, but no live adapter is claimed.
- `self_hosted`, `handoff`, `reference_only`, `restricted`, `offline`: outside automated querying for legal, technical, or architectural reasons.
- Every finding carries an evidence URL and a confidence level. A lead is not proof of identity.

## Legal and operational notes

Use OpenLens only for lawful, authorized research. Respect source terms and rate limits. The catalog includes restricted law-enforcement, background-check, and people-search services only as research metadata—OpenLens does not automate them. Do not use findings for discrimination, harassment, impersonation, or eligibility decisions.
