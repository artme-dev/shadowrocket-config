---
name: config-tune
description: Logical update of the server pool - measure every server the providers offer from the user's own network and choose which ones the personal profile and the family/public subscription should use, then apply and publish. Use this whenever the user wants better, faster or more reliable servers, asks to "подобрать серверы", "выбрать лучшие", "пересмотреть пул", "оптимизировать конфиг", "логическое обновление", reports a slow or flaky VPN that is not a stale-key problem, when a provider drops or changes servers, when config-refresh reports dead or pinned entries, or periodically to re-check that the current pool is still the right one.
argument-hint: "[chain]"
---

# config-tune

`config-refresh` renews keys for the servers already chosen. This skill questions
the choice itself. It ends in an edit to `profiles/personal.json` and
`profiles/subscriptions.json`, which is a decision the user makes with your
analysis, not something to apply silently.

## 1. Measure

```sh
uv run tools/survey.py
```

About three minutes. It fetches fresh subscriptions, screens every usable server
with three HTTPS requests outside Shadowrocket, then measures the best twelve
plus everything currently in use in depth: five more requests, 1 MB and 5 MB
downloads, and the URL Shadowrocket's AUTO group uses for health checks. No
traffic goes to the ISP exit. Results land in `out/survey/<time>/`: `report.md`
with the full table, `proposal.json`, raw `samples.json`.

One run is one moment on one network. Numbers move between runs (a server that
failed a download at 10:55 passed it at 10:58 in the first trial of this tool).
Before recommending a change, run it again, ideally at a different time of day,
and trust what repeats. If the user's complaint is about evenings, measure in the
evening.

## 2. Measure the AI chain, sparingly

Entries that carry OpenAI and Claude (`isp_entries`) have to work through the ISP
exit, which the plain survey does not touch:

```sh
uv run tools/survey.py --chain
uv run tools/survey.py --chain-entries blanc:Загреб blanc:Милан
```

Each chain candidate gets six requests that must return the pinned IP, a 1 MB
download and a UDP check through the ISP. The limit is the reason for restraint:
IPRoyal allows four source addresses, and every entry tested adds at least one.
`--chain` therefore tests the current AI entries plus the best newcomers, three
in total. Do not raise that casually, do not run chain tests back to back, and
tell the user before the first one. Exceeding the allowance looked like an ISP
outage on 18 November (`docs/incidents/2026-11-18-iproyal.md`).

## 3. Decide

Read the table with the purpose of each slot in mind.

**Ordinary VPN pool (`servers`, `rotation.priority`, five or six entries).**
AUTO takes the first entry that answers, so order is priority.
- Reliability first: only servers with every request, both downloads and both
  AUTO checks passing.
- Do not chase hundredths of a second. The tool keeps a current server while it
  is within 1.5× of the best median; follow the same spirit.
- Entries should not share an exit (`Выход` column): Blanc's Алматы leaves via
  Frankfurt, so it is no reserve for Frankfurt.
- A second provider near the top is worth a small speed cost: when Blanc as a
  whole has trouble, AUTO needs somewhere else to go. Check what the second
  provider currently offers in a supported transport; the survey lists what it
  skipped and why. Supported are VLESS over TCP/Reality, WebSocket and XHTTP
  (XHTTP entries are probed through `xray`); mux variants are not.
- A transport the profile has never carried on a device needs a native check
  before it goes into the main profile: success in sing-box or xray does not prove
  Shadowrocket reads our line the same way. Publish a separate test file with
  `build_personal.py --filename <name>.conf --output-dir out/<dir>` and have the
  user try it first.

**AI entries (`isp_entries`, two: primary and manual reserve).**
- All chain requests with the pinned IP, UDP working, download completing.
- Prefer entries where Cloudflare saw one exit address (`IP` = 1). Each distinct
  address spends an IPRoyal slot, and an entry that rotates through many can
  exhaust the allowance alone.
- Both must also be in `servers`.

**Family subscription (`artem-public` in `subscriptions.json`).** Other people
use it on other networks, so favour broad reliability over the last bit of speed,
keep at most one server per country, and keep the countries people rely on unless
they stopped working. `artem-personal` is a legacy list; change it only if asked.

Present the user a short comparison: what stays, what leaves and why, what
replaces it and on what evidence, and what you could not establish (single
network, time of day, phone on cellular untested). Then let them choose.

## 4. Apply

Edit `profiles/personal.json`:

- A subscription-backed entry is `{"name": "VPN-BLANC-MILAN", "provider": "blanc",
  "server": "Милан", "protocol": "vless"}`. `name` is uppercase Latin, digits and
  hyphens, `VPN-<PROVIDER>-<CITY>`; `server` is the provider's own label.
- `rotation.priority` must list every entry exactly once; `isp_entries` is a
  subset, primary first.
- Entries marked `"pinned": true` are frozen copies in
  `profiles/secrets.local.json` and never refresh. Prefer subscription-backed
  entries; when removing a pinned entry, leave its secret in place unless the
  user asks to clean it up. No entry is pinned at the moment.
- Leave `routes` alone. The fixed exit for OpenAI and Claude and their REJECT
  fallback are separate decisions.

Edit `servers` in `profiles/subscriptions.json` as `blanc:<город>`.

## 5. Verify and publish

Hand over to `config-refresh`: dry run first. This time the diff is expected to
show changed entries and groups; check that it shows exactly the change agreed
with the user and nothing else. Publish with the user's go-ahead.

After the devices update, the saved selection in Shadowrocket can still point at
a removed entry: ask the user to check `ISP-ENTRY` and `artem-personal`, then run
`net-check`.

## 6. Record

A pool change is a decision worth being able to reconstruct. Add a dated note
under `docs/network-lab/` in the manner of `2026-11-18-pool.md`: conditions of the
measurement, the table for the servers considered, what was chosen and why, and
the limits of the evidence. Keep keys, subscription URLs and the user's own IP
out of it; the repository's remote is public. Update the route table in
`docs/HANDOFF.md`, and commit the profile sources together with the note.
