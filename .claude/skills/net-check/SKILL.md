---
name: net-check
description: Diagnose the user's network chain (Mac → Shadowrocket → VPN entry → ISP exit → OpenAI/Claude) link by link and as a whole, using tools/netcheck.py. Use this whenever the user says the network, VPN, ChatGPT, Codex or Claude stopped working, is slow, drops, "не работает сеть", "отвалилось", "проверь соединение", "что сломалось", asks which link or server is broken, wants to know what happened overnight, or asks whether the chain, an entry server, the ISP exit or the Mac guards are healthy. Also use it before and after changing or publishing profiles to confirm the chain still works.
argument-hint: "[live | link | entries | chain | guards | history] [--deep]"
---

# net-check

`tools/netcheck.py` walks the chain and names the earliest broken link. It only
reads and probes: it never changes the profile, never touches the VPN and never
closes apps. Run it from the repository root.

## Pick the view

| The user wants to know | Command | Takes |
| --- | --- | --- |
| What is broken (default) | `python3 tools/netcheck.py` | ~40 s |
| What apps see right now | `python3 tools/netcheck.py live` | ~20 s |
| Is it the Wi-Fi or the provider | `python3 tools/netcheck.py link` | ~3 s |
| Which entry servers are alive | `python3 tools/netcheck.py entries` | ~15 s |
| Does entry → ISP → service work | `python3 tools/netcheck.py chain` | ~15 s |
| Are the watcher and kill switch running | `python3 tools/netcheck.py guards` | instant |
| What broke and when (overnight, yesterday) | `python3 tools/netcheck.py history --hours 24` | instant |

If the user passed a view as an argument, run that one. Otherwise start with the
full run: the layers explain each other, and a single view often cannot tell the
app from the server.

Use `uv run tools/netcheck.py` instead of `python3` when entries fail. With
PyYAML available the tool refetches the provider subscription and retries the
failed entries with fresh keys, which is the only way to tell "our published
snapshot is stale" from "the server is dead".

`--deep` also tests the reserve ISP entries and a 1 MB download through the
chain. Use it when the first run is healthy but the user still reports trouble,
or when deciding whether a reserve is safe to switch to.

## How to read it

Exit code 0 means every probe passed, 2 means something failed. The `Вывод`
block at the end is the tool's diagnosis; the JSON report path is printed last
and holds every row if you need details.

The key idea is the two independent paths:

- **`live`** goes through the running Shadowrocket, so it shows what apps
  experience, including the rules and group selections on the device.
- **`entries` and `chain`** run an isolated sing-box bound to the physical
  interface, so they test the same servers with Shadowrocket out of the picture.

Comparing them localises the fault:

| live | isolated | Meaning |
| --- | --- | --- |
| fails | works | The servers are fine; the app, its group selection or the profile on the device is the problem |
| fails | primary entry fails, reserve works | Switch `ISP-ENTRY` to the reserve in Shadowrocket |
| fails | entries work, chain fails on all | The ISP exit (IPRoyal) is down or limiting; there is no fallback by design |
| fails | entry fails, fresh keys work | The published profile is stale: rebuild, publish, update Config |
| works | an entry fails | Reserve is reduced, nothing is broken right now |
| wrong IP shown | — | A routing leak: treat as urgent, check Global Routing and the OPENAI/CLAUDE groups |

Entry failure stages matter. "имя сервера больше не существует в DNS" and
"туннель не поднимается" point at stale node parameters. "TLS-рукопожатие не
завершается" from a physical interface in Russia usually means blocking on the
path, so fresh keys for the same server will not help; a different server will.

A healthy chain through the ISP answers in about 2.5–3.6 s. Rows above 6 s are
flagged as slow; sustained slowness with a correct IP was the signature of the
18 November IPRoyal incident (`docs/incidents/2026-11-18-iproyal.md`).

## What to tell the user

Lead with the diagnosis in one or two sentences, then the one action that fixes
it. Show only the rows that failed or were slow, not the whole table. Say plainly
what was not checked (for example the reserve entry without `--deep`, or PF
counters, which need `sudo mac-guards/verify.sh`).

Fixes on the device are the user's to perform: switching `ISP-ENTRY` or
`artem-personal` in Shadowrocket, pressing Update on the Config, turning the VPN
on. Describe the exact taps. Do not stop or restart the VPN yourself; the watcher
closes Codex and ChatGPT when it confirms a wrong exit, and an AI session,
including this one, rides on the same chain.

When the profile is stale, the fix is a rebuild and publish with
`tools/build_personal.py` and `tools/build_subscriptions.py`. That changes what
every device downloads, so confirm with the user before publishing.

## Limits worth respecting

- IPRoyal allows four source addresses. The chain probe goes through one entry
  at a time for that reason. Do not loop `chain` or `--deep`, and do not run
  several copies in parallel.
- `--exit-direct` probes the ISP from the physical interface without a VPN. The
  provider then sees the home IP as one more source. Use it only when the user
  agrees, to separate "ISP is down" from "every entry is down".
- Probes read `out/artme-nodes.json` (or `out/published/` once a publish has
  saved it), which is the last local build. If the profile on the device was
  published from another build, say so when results disagree with what the user
  sees.
- The iPhone cannot run this tool. For the phone, use the four addresses in
  `profiles/README.md` (section «Проверка на iPhone») and compare with a Mac run
  on the same network.

If the user asked to run the check themselves in a separate session, give them
the command and interpret the output they paste back instead of running it.

## Recording an incident

A confirmed, non-trivial outage belongs in `docs/incidents/` following the notes
already there: time with timezone, route, target, expected exit, timings and
sample count, and a cause stated only as far as the comparison supports. The JSON
reports stay in ignored `out/diagnostics/`; they contain IP addresses.
