---
name: config-refresh
description: Technical refresh of the Shadowrocket profiles in this repository, both the personal artme.conf and the family/public server subscriptions - refetch provider subscriptions, rebuild, verify the candidate with live probes, compare with what is published, and publish. Use this whenever the user asks to update, refresh, rebuild or republish the configs or subscriptions, says servers or keys went stale ("устарели серверы", "обнови конфиги", "обнови подписку", "перевыпусти профиль", "пересобери"), when net-check reports a stale profile, or after any edit under profiles/. The set of servers and the rules stay as they are; to change which servers are used, use config-tune instead.
argument-hint: "[personal | subscriptions] [publish]"
---

# config-refresh

Provider subscriptions are snapshots. Blanc hands out new tokens on every fetch
and retires old ones, so a published profile quietly goes stale; the device then
fails without anything having changed in this repository. This skill replaces the
snapshot with a fresh, verified one. It does not decide which servers belong in
the pool; that is `config-tune`.

Everything is done by `tools/refresh.py`. Run from the repository root.

## 1. Dry run

```sh
uv run tools/refresh.py
```

Add `--only personal` or `--only subscriptions` if the user asked for one of them.
Nothing is published. The run fetches the subscriptions and the OpenAI voice
networks, builds both outputs into `out/refresh/<time>/`, probes every entry of
the candidate outside Shadowrocket, sends three requests through each AI entry
and the ISP exit, and prints how the candidate differs from the published
version.

Read four things in the output:

- **Проверка кандидата.** The personal profile is publishable only if the primary
  AI chain returns the pinned exit IP. A subscription is publishable if at least
  70% of its servers answer.
- **Отличия от опубликованного.** For a pure refresh expect "новые ключи или
  адреса" on the subscription-backed entries and nothing else. Changed groups,
  added or removed entries, or rule changes mean the sources in `profiles/`
  differ from what is deployed. Tell the user what will change beyond keys before
  publishing, because it changes behaviour on every device.
- **Warnings (`!`).** Dead entries in the candidate, pinned nodes that no refresh
  can update, and Mac kill-switch drift.
- **Exit code.** 0: everything requested passed. 2: something failed the gate and
  will not be published.

## 2. Publish

Publishing replaces what every device downloads, so get the user's go-ahead for
this run unless they already asked to publish in the same request, or the run is
the scheduled unattended refresh they set up.

```sh
uv run tools/refresh.py --publish
```

This repeats the whole pipeline on a fresh fetch and publishes only what passes.
The script takes the `artme-dev` token itself, so there is no need to switch the
`gh` account. Each published file is read back from the gist and compared byte for
byte; a record of what devices now download is kept in `out/published/`, and the
run is appended to `out/refresh/history.jsonl`.

If the dry run and the publishing run are minutes apart, the publishing run is
the one that counts: read its output, not the earlier one.

## 3. After publishing

- Devices do not pick the new profile up by themselves unless auto-update is on.
  Tell the user: Shadowrocket → Config → update `artme.conf`; subscriptions →
  Update. On the phone the saved group selection can override the file, so
  `ISP-ENTRY` and `artem-personal` are worth a glance after a pool change.
- Once the Mac has the new Config, confirm with `python3 tools/netcheck.py live`
  (or the `net-check` skill).
- If the run reported kill-switch drift, the PF tables on the Mac no longer match
  the profile's AI networks. The fix needs sudo, so hand the user the command:
  `mac-guards/enable.sh`. Until then protection is narrower than the profile, but
  nothing is broken.

The same pipeline runs unattended every day at 11:00 when `scheduled/enable.sh` has been
run: `python3 tools/netcheck.py guards` shows whether the schedule is loaded and
how old the published profile is, and `~/Library/Logs/custom-network-refresh.log`
holds the output of each run. A manual refresh is still the right tool after an
edit under `profiles/` or when the scheduled run reported a failure.

A refresh changes no tracked files, so there is nothing to commit. If you edited
`profiles/` as part of the request, commit that separately from the publication.

## When the gate fails

Do not publish around a failed gate. Find out why first:

- **AI chain fails, entries pass.** The ISP exit is the problem, not the keys.
  Run `net-check`; a refresh cannot help and the published profile is no worse.
- **A subscription entry fails with fresh keys.** The server itself is gone or
  blocked. That is a pool decision: use `config-tune`.
- **Pinned nodes fail.** They are frozen in `profiles/secrets.local.json` and are
  never refetched. Replacing them is also `config-tune`.
- **Fetch fails.** The subscription URL in `profiles/secrets.local.json` may have
  been reissued by the provider; the user has to supply the new one.

The fixed exit IP for OpenAI and Claude and the REJECT fallback are user
decisions. If a refresh would change either, stop and ask.
