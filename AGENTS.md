# Working in custom-network

Start with [the handoff](docs/HANDOFF.md), then open the relevant profile, guard,
or incident notes. The [README](README.md) maps the layout and commands. The
GitHub remote of this repository is public.

- Keep account credentials, private subscription and Gist URLs or IDs, complete generated
  profiles, raw logs, and screenshots out of Git. Use the ignored `out/` directory
  for local evidence. Keep incident summaries safe to publish.
- `profiles/` holds the inputs: `personal.json` (entries, routes), `base.conf`
  (rules input), `subscriptions.json` (server-only subscriptions). The complete
  personal profile is generated under `out/`. Publishing a profile and applying it
  on a device are separate from committing source changes. The family subscription
  is published separately from the personal profile.
- Preserve the agreed fixed exit for each AI group and its REJECT fallback. A
  different exit IP is a user decision. Preserve existing DIRECT exceptions.
- Do not stop or restart Shadowrocket's VPN without the user's explicit permission.
  Diagnose with read-only checks or isolated probes first. The watcher can close
  Codex and ChatGPT, so verify live routing and the expected IP before rearming it.
- The installed watcher runs `mac-guards/guard.py` from this checkout and the
  status app reads `out/mac-guards/`. Moving or renaming those paths requires
  reinstalling the LaunchAgent and rebuilding the app.
- Check the working tree before generating or publishing. Do not fold unrelated
  local rule changes into an incident or deployment. Validate a candidate in a
  separate ignored output directory and review what differs before publication.
- Gists belong to `artme-dev`, which is usually not the active `gh` account. Prefix
  publishing commands with `GH_TOKEN=$(gh auth token -u artme-dev)` instead of
  switching the global account.
- Updating has two meanings. `tools/refresh.py` renews keys for the servers already
  chosen and publishes only a candidate whose AI chain shows the fixed exit.
  `tools/survey.py` measures servers to change the pool itself; that choice is the
  user's. Publishing changes what every device downloads: confirm it unless the
  user asked for it or it is their scheduled refresh (`scheduled/`, a LaunchAgent
  that runs `refresh.py --publish` daily at 11:00 and is bound to this checkout's path).
- For "the network is broken" start with `python3 tools/netcheck.py`: it probes each
  link read-only and names the earliest broken one. It needs no VPN change.
- Record the time, route, target, expected exit, timings and sample count for
  diagnostic results. Attribute a fault only as far as the comparison supports.
