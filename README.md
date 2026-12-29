# Soc: per-app firewall and privacy monitor for Linux and Android

See which programs use the network, decide what each one may reach, and check what personal data they use. If you know Little Snitch on macOS or NetGuard on Android, this is the same idea.

<p>
  <img src="docs/images/gnome-firewall-menu.png" width="380" alt="Soc in the GNOME top bar: two programs wait for an answer, with Block and Allow buttons, above switches for malware, trackers and packet recording">
  <img src="docs/images/per-app-firewall-levels.png" width="380" alt="Firewall levels for one program, Full, Standard, Limited and Blocked, and the addresses it contacted today">
</p>

*Example data.*

## Which version do you need?

| | Linux laptop | Android phone |
|---|---|---|
| Works on | Arch Linux with GNOME 51 | Android 6 or newer, no root |
| Based on | [OpenSnitch](https://github.com/evilsocket/opensnitch) | [RethinkDNS](https://github.com/celzero/rethink-app) |
| Also shows | Personal data a program sends | Apps that slow the phone down |
| Status | First release | Early version, not yet tested on a real phone |
| Get it | [Install](#install) | [Download](https://github.com/UbaidBinWaris/soc/releases) and [guide](mobile/README.md) |

## What it does on Linux

The rest of this page is about the laptop. OpenSnitch does the blocking there, and Soc takes the place of its window:

- **Per-app firewall:** allow everything, only what you approve, or nothing, for each program.
- **Tracker and malware blocking:** with lists that update every day.
- **Connection log:** which program connected where, and when.
- **Personal data check:** finds emails, tokens, tracking IDs and locations in what a program sends.
- **Packet capture:** records traffic for Wireshark.
- **GNOME top bar menu** and a `soc` command.

## Install

For Arch Linux with GNOME 51. Download the `soc-firewall` file from the [releases page](https://github.com/UbaidBinWaris/soc/releases), then run in that folder:

```sh
sudo pacman -S --needed base-devel wireshark-cli
tar xf soc-firewall-*.src.tar.gz
cd soc-firewall
makepkg -si                             # builds and installs it
sudo usermod -aG wireshark "$USER"      # lets Soc record packets
sudo systemctl enable --now opensnitchd
soc-setup
```

Log out and back in once to see the shield in the top bar.

`soc-setup` asks for sudo once, to change three OpenSnitch settings: where its socket is, whether it reports traffic from unknown programs, and whether a restart cuts all connections. The old settings are kept in `/etc/opensnitchd/default-config.json.before-soc`.

Soc works for one user per computer. To remove it, run `soc-setup --undo` and then `sudo pacman -R soc-firewall`.

To build it yourself instead, install `go` and `jq` and run `./packaging/install.sh`. That puts everything in your home folder; `./packaging/uninstall.sh` removes it again.

## Use

| Command | What it does |
|---|---|
| `soc status` | Shows whether everything is running |
| `soc apps` | Lists today's programs and how much each one connects |
| `soc hosts firefox` | Lists where one program connects |
| `soc events -f` | Shows connections as they happen |
| `soc level spotify standard` | Sets what a program may reach |
| `soc block code example.com` | Blocks one address for one program |
| `soc trackers on` | Blocks known trackers for every program except those set to Full |
| `soc inspect chromium` | Runs a program and reports the personal data it sends |
| `soc packets` | Shows the recorded packets |

**Modes** decide what happens to programs you have not set a level for:

- **Observe** (default): allowed and logged.
- **Ask**: blocked until you answer.
- **Lockdown**: blocked. After a restart they are allowed until Soc connects again.

**Levels** decide what one program may reach:

- **Full**: everything except known malware sites.
- **Standard**: everything except malware and trackers.
- **Limited**: only addresses you allow.
- **Blocked**: nothing.

## Finding personal data

Put your details in `~/.config/soc/personal.json`, then run a program through `soc inspect`. Soc also recognises hashed and encoded forms of them, sign-in tokens, tracking IDs, exact locations and passwords.

- It saves the kind of data and the site. It never saves the data itself.
- Sites that handle money are recognised by name and not opened. Check that yours are covered, and add others under `never_open`.
- The certificate that makes this possible is given only to the program you inspect. It is not added to the system.
- Browsers open with a separate, empty profile, so sign in there if you want to test a signed-in session.
- Some programs refuse to be inspected. They keep working, and the report lists the sites.

## Limits

- **Programs that run as you can change your rules**, because they can use the same interface as `soc`. This protects you from nosy programs, not from malware that targets Soc.
- **A program can hide behind another one.** If it runs `curl`, the rules for `curl` apply.
- **The first connection to a new tracker address can get through.** OpenSnitch matches exact names, so Soc learns a new subdomain when it first sees it.
- **Docker containers are not covered.** Their traffic takes a different path through the system.
- **Blocklists apply while Soc runs**, which is from login. Levels also apply before login.
- **Recorded packets are not encrypted.** They stay in `~/.local/share/soc/packets`, up to 1 GB. Turn recording off with `soc capture off`.

## Speed

OpenSnitch checks only the first packet of each connection. On the development laptop, recording used 0.4% of one CPU core during a download and made no measurable difference to its speed. Loading a blocklist of 324,000 names delays new connections by about 0.15 seconds, once a day.

## Development

```sh
go test -race ./...
(cd internal/inspect && python3 scan_test.py)
```

`cmd/socd` is the service and `cmd/soc` the command. `internal/rules` turns the policy into OpenSnitch rules, `internal/firewall` talks to OpenSnitch, and `extension/` is the GNOME menu.

`packaging/arch` holds the Arch package.

## License

Soc for the laptop is under GPL-3.0, like OpenSnitch, whose `proto/ui.proto` it uses.
