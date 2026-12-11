# OpenLens

Desktop OSINT workspace. Rust core, Tauri shell, Linux first.

Static website source lives in `site/`. Open `site/index.html` directly or serve that folder. Cloudflare Pages deploy steps are in `site/DEPLOY.md` and `wrangler.toml` is at the repo root.

Search a **username, email address, phone number, domain, IP, URL, name, keyword, or public crypto address** and OpenLens fans out across public sources, a bundled 623-site existence database, public archives/infrastructure APIs, and optional APIs you configure. Profile cards, DNS records, search results, leads, and identity groups stream in with evidence URLs and `discovered from` labels.

> A match is a research lead, not proof of identity. OpenLens accepts no private keys or mailbox logins, and breach connectors never export passwords or raw breach rows. See [docs/RESEARCH.md](docs/RESEARCH.md) for the full coverage and API-key reference.

## Features

- **Aggressive username sweep** — all 623 bundled WhatsMyName modules by default (`OPENLENS_FAST_SEARCH=1` for 320), each hit enriched from OpenGraph/Twitter-card/JSON-LD metadata: avatar, display name, bio, location, followers, join dates.
- **Email checks** — 31 existence probes with nonsense-email baselines, Gravatar enrichment, email-local-part and custom-domain pivots.
- **Phone checks** — E.164 region inference, existence probes, and username pivots on the number itself.
- **Domain and IP research** — DNS over HTTPS (A/AAAA/MX/NS/TXT/SPF/CAA/DMARC/DNSSEC), RDAP, certificate transparency, web archives, Shodan InternetDB, RIPEstat/BGPView, and keyed threat-intel APIs when configured.
- **Name, organization, and keyword research** — public web search, scholarly/entity APIs, company registries, and configured search backends.
- **Public crypto addresses** — BTC/EVM/Solana detection, public-chain lookups, and optional Etherscan. No private keys are ever accepted.
- **Deep Search** — 64 leads/query and a 96-query ceiling by default; follows profile links, @mentions, emails, phones, websites, domains, IPs, wallets, former usernames, and corroborated names, up to three layers deep.
- **Research catalog** — a bundled, searchable normalization of all 777 rows from the supplied OSINT/CSINT CSV into 471 tools/resources, with honest `live` / `keyed_api` / `handoff` / `reference_only` / `restricted` classifications. Rebuild it with `scripts/import_research_csv.py`.
- **Keyed APIs, opt-in** — VirusTotal, AbuseIPDB, Shodan, SecurityTrails, GreyNoise, IPQualityScore, HIBP, Hunter, search APIs, PDL, OpenCorporates, Etherscan, validation services, and more. Disabled until environment credentials are present; secrets never appear in exports.
- **Enrichment hooks** — discovered websites trigger key-free RDAP; discovered avatars trigger reverse-image search.
- **People and breach pages** — TruePeopleSearch, FastPeopleSearch, Whitepages, BreachDirectory, and Leak-Lookup public-page checks, labeled by evidence quality.
- **Login-walled socials** — anonymous public-page scrapes of Instagram, TikTok, LinkedIn, and X with honest detection labels when a login wall limits the data.
- **Identity grouping** — shared email/avatar hash/website/bio/name+location/former username/handle, scored Low/Medium/High.
- **Workspace UI** — monochrome Blender-style node editor with pan/zoom, live status, streaming profile/lead/identity nodes, Possible Locations, Final Results, a draggable Earth hologram, JSON/CSV export, history, and a searchable Research panel.

## Build & Run

```sh
cargo run -p openlens-app                          # desktop app
cargo run -p openlens-cli -- check all <handle> 3  # username sweep
cargo run -p openlens-cli -- check all example.com 2 domain
cargo run -p openlens-cli -- sources               # source + catalog coverage
cargo run -p openlens-cli -- catalog "rdap"        # search bundled research
cargo run -p openlens-cli -- export json <handle>
cargo test --workspace
```

Data lives in `~/.local/share/openlens/openlens.db` (legacy GumShoe databases are migrated automatically).
