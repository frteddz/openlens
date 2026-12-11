# OpenLens

Desktop OSINT tool. Rust core, Tauri shell, Linux first. Search by **username, email, or phone**, fan out across hundreds of public sources, stream profile cards (photos, bios, locations, follower counts), then follow discovered leads automatically. No paid breach databases. No OpenAI dependency for core features (the AI report is optional and points at any OpenAI-compatible endpoint you configure).

## Status

Phase 3 core done. OpenLens is modeled after fingerprint.to's workflow:

- **Wide username sweep** — all 623 bundled WhatsMyName modules by default (`OPENLENS_FAST_SEARCH=1` for the old 320 cap), each hit enriched from the profile page's OpenGraph/Twitter-card/JSON-LD metadata: avatar, display name, bio, location, follower counts.
- **Email checks** — 31 holehe-style existence probes with nonsense-email baselines, plus Gravatar profile (hash, display name, avatar, bio, location, linked accounts) and automatic pivots to the email's local part and custom domain.
- **Phone checks** — E.164 prefix analysis (country + region hints), two existence probes, and automatic username pivots on the number itself.
- **Multi-selector research** — domains, IPs, URLs, names/organizations, keywords and public crypto addresses (BTC/EVM/Solana) have dedicated detectors and connectors; no private keys or mailbox logins are accepted.
- **Aggressive public research** — key-free DNS (A/AAAA/MX/NS/TXT/SPF/CAA/DMARC/DNSSEC), RDAP, crt.sh, Wayback/Common Crawl, urlscan, Shodan InternetDB, RIPEstat, BGPView, IPinfo, EmailRep, XposedOrNot breach metadata, OpenPGP, DuckDuckGo exact search, Wikipedia/Wikidata/OpenAlex/Crossref/GDELT, public chain explorers and website metadata.
- **Optional keyed APIs** — 22 commercial/freemium connectors activate only when their environment variables are present (VirusTotal, AbuseIPDB, Shodan, SecurityTrails, GreyNoise, HIBP, Hunter, Google CSE, Brave, SerpAPI, PDL, Twilio, Etherscan, validators, etc.). Secrets never enter evidence URLs or exports; breach adapters never return credentials.
- **Research catalog** — all 777 rows of the supplied OSINT/CSINT CSV normalized into 471 traceable tools/resources with honest live/keyed/self-hosted/handoff/restricted classifications; rebuild with `scripts/import_research_csv.py`.
- **Deep Search** — leads (profile links for 70+ platforms, @mentions, emails, phones, domains, IPs, wallets, former usernames, corroborated names) are extracted from every hit and searched automatically, up to 3 layers deep, with 64 leads/query and a 96-query ceiling by default; each result stamped `discovered_from`.
- **Enrichment hooks** (`crates/core/src/enrich.rs`, engine runs them per level): a profile's website fires an **RDAP** lookup (`crates/sources/src/domain_lookup.rs` — registrant name/email/phone/address via `rdap.org`, no API key, GDPR-redacted records still yield dates+nameservers); a profile's avatar fires **Google Images reverse search** (`crates/sources/src/image_search.rs`).
- **People search** (`crates/sources/src/people_search.rs`) — TruePeopleSearch, FastPeopleSearch, Whitepages: names, addresses, phones, relatives, ages.
- **Breach directories** (`crates/sources/src/breach_scrape.rs`) — BreachDirectory, Leak-Lookup: breach names, dates, exposed data types (password/email/phone/IP flags).
- **Login-walled socials** (`crates/sources/src/social_scrape.rs`) — anonymous public-page scrapes of Instagram/TikTok/LinkedIn/X; og-meta hits are Medium, existence-only fallbacks are Weak with an honest `detection` label.
- **Identity grouping** — shared email (1.0), avatar hash (1.1), website (0.9), bio (0.5), name+location (0.4), former-username overlap (0.6), handle (0.2). Labels Low/Medium/High.
- SQLite store at `~/.local/share/openlens/openlens.db` (legacy `gumshoe` DB is migrated on first run).

## Backend

- Primary sources: GitHub, GitLab, Hacker News, crates.io, Lichess, Chess.com, Bluesky, Mastodon, Steam, Gravatar, Roblox, ipwho.is, DNS (DoH), HIBP (needs key)
- Aggressive sources: people-search scrapers, breach-directory scrapers, RDAP/DNS/CT/archive/network/ledger public research, optional keyed APIs, Google-Images/TinEye reverse search, anonymous social-page scrapes
- Enriched API sources: npm, PyPI, Docker Hub, Stack Exchange, Reddit, Keybase, **DEV, Codewars, Vimeo, Speedrun.com, Modrinth**
- Site modules: `crates/sources/data/sites.json` (bundled WhatsMyName snapshot, NSFW/archived excluded). All 623 by default; `OPENLENS_FAST_SEARCH=1` for 320 or `OPENLENS_SITE_LIMIT=N` for a custom cap.
- Research catalog: `crates/sources/data/research_catalog.json` (471 normalized tools/resources from 777 CSV rows; regenerate with `scripts/import_research_csv.py`). `crates/sources/src/research_catalog.rs` exposes filtering/stats; `crates/sources/src/public_research.rs` and `keyed_research.rs` contain live adapters; `registry.rs` is the shared source list.
- Engine (`crates/core/src/engine.rs`): concurrent fan-out, bounded module batches (64 at a time, 8 s each), `SearchConfig { max_depth: 3, max_leads_per_query: 64, max_pending: 96, ... }`, tagged `SearchEvent` stream (`Started/SourceStarted/Finding/SourceFinished/Derived/Done` as `{"type":…,"data":…}`)
- Discovery (`crates/core/src/discovery.rs`): `extract_leads`, `summarize`, `stamp_discovery`, `research_email_domain`, `domain_from_url`
- CLI: `check <source|all> <value> [depth] [kind]`, `sources`, `catalog [filter]`, `export <json|csv> <value> [path]`, `report <value>`, `set-ai-key`, `set-ai-endpoint`, `history`, `clear-history`
- Tauri commands: `start_search(query, depth, kind?)`, `coverage`, `research_catalog`, `history`, `delete_history`, `clear_history`, `export_findings`, `set_ai_key`, `set_ai_endpoint`, `has_ai_key`, `generate_report`

## UI

`crates/app/ui/index.html` — single-file, strictly monochrome Blender-style node editor:

- Pure black canvas with a low-opacity white dot grid, pan (drag empty canvas) and zoom (wheel/buttons)
- **Query node**: segmented Auto/Username/Email/Phone/Domain/URL/IP/Name-Org/Keyword/Wallet, depth 1–3, Enter-to-search; stays in place when dragged
- Streaming nodes: profiles (avatar, name, handle, bio, location/email/website chips, stats, `discovered from`), derived leads, identity groups — each created once and connected to the query with sagging bezier edges that follow drags in real time
- Auto-placement avoids overlap; nodes can be rearranged freely; wheel over a node body scrolls it instead of zooming
- **Possible Locations** and **Final Results**: large, internally scrollable nodes, created as connected loading placeholders on search start and populated on completion
- **Earth hologram node** next to Final Results: draggable dot-matrix globe with real country outlines from bundled `crates/app/ui/countries.json`, pulsing approximate location points, plain-text location/IP list
- Text selection disabled globally except input fields; edges live in a full-canvas SVG overlay so they cannot be clipped when zooming
- Desktop entry installed for Hyprland/Wayland (`crates/app/OpenLens.desktop`, app ID `app.openlens.desktop`) and a 512px icon in `~/.local/share/icons/hicolor/512x512/apps/openlens.png`
- Camera-style zoom: nodes scale with the CSS-zoomed world so zooming out looks like moving farther away; pan is pixel-snapped. Off-screen nodes and their edges are culled, layout is rAF-throttled, and unchanged nodes are never rebuilt
- On completion, `tidyGraph()` arranges profiles → identities → finals in clean columns (manually moved nodes are left alone) so edges stay readable
- Top bar: brand + Clear graph button, live status, Stop search button (backend cancellation flag), Session panel; zoom controls are transparent and bottom-left
- Completion sound uses Web Audio with `.ogg` and bundled `.wav` fallbacks (`notification_default.*`)
- Live status: `Searching N/M sources · <current source>` while events stream
- Inline Lucide icons (24×24, stroke 2) and SVGL brand SVGs in their real brand colors (`https://svgl.app/library/{slug}.svg`, Lucide fallback)
- Brand artwork: the exact `Openlens-icon-square-transparent.png` is bundled as `crates/app/ui/Openlens-icon-square-transparent.png` and used for the top-left logo/favicon; `notification_default.ogg` + `.wav` bundled for completion sound
- First launch: scroll-gated Terms of Service + optional notification permission; choices stored in localStorage
- Profile "Open" buttons show a link popup with Copy link / Open link (`open_external` Tauri command via `tauri-plugin-opener`)
- Slide-out panel: History (rerun/delete/clear with selector restore), Export (JSON/CSV to Downloads), and searchable **Research** catalog (471 entries, integration status, compliance notes, configured-key indicators); Report UI removed
- Events: `openlens://start`, `openlens://event`, `openlens://identities`, `openlens://done`, `openlens://log`. Rendering is additive: streamed events only add/update the affected node; no full-DOM rebuilds or polling.

`OpenLens demo UI.html` at the repo root is the original design reference (kept, not wired to the app).

## Build & Run

```sh
cargo run -p openlens-app     # desktop app
cargo run -p openlens-cli -- check all <handle> 3   # CLI sweep
cargo run -p openlens-cli -- check all example.com 2 domain
cargo run -p openlens-cli -- catalog "rdap"
cargo test --workspace
```

## Packaging

- `packaging/cachyos/PKGBUILD` for CachyOS and Arch
- `packaging/fedora/openlens.spec` for Fedora and Bazzite through COPR
- `packaging/windows/README.md` + `.github/workflows/windows.yml` build Windows NSIS/MSI and run a Windows GUI smoke test
- `crates/app/icons/icon.ico` is generated from `Openlens-icon-square-transparent.png` and used by the Windows installer/exe
- `packaging/openlens.desktop` is the canonical installed menu entry
- `packaging/README.md` covers tarball layout and build commands
- `LICENSE` was added for package license fields

## Honest-labeling policy

- Generic module hits found only by status code are labeled `Weak` / "account-existence check"; hits enriched from page metadata are `Medium`.
- Phone results are region hints + existence probes, explicitly not identity proof.
- Every card carries an evidence URL; a match is a lead, not a conclusion.

## Open Questions

- Instagram/X/LinkedIn/TikTok still require login or are IP-blocked; they are checked via WhatsMyName rules only.
- Phone coverage stays thin until reliable anonymous name-by-number endpoints appear; region inference + two probes is the honest v1.
- Discord / Spotify email probes break often on datacenter IPs; the baseline comparison downgrades them to `Weak` instead of hiding them.
