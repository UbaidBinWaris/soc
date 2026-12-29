# Soc

See which programs on your Linux laptop use the network, decide what each one may reach, and find out what personal data they send.

There is also a version for Android phones, on the [releases page](https://github.com/UbaidBinWaris/soc/releases). Its source and guide are in `mobile/`. The rest of this page is about the laptop.

Soc works with the [OpenSnitch](https://github.com/evilsocket/opensnitch) firewall. OpenSnitch does the blocking. Soc replaces its window with your policy, a log, a command (`soc`) and a GNOME top bar menu.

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
