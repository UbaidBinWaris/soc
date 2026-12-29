# Soc for Android: a firewall without root that finds apps slowing your phone

See what the apps on your phone do: where they connect, which personal data they use, and which ones slow the phone down. No root needed.

Soc is [RethinkDNS](https://github.com/celzero/rethink-app), an open source firewall, with one screen added: **App activity**. It installs beside the original, under its own name.

<p>
  <img src="../docs/images/android-app-activity.png" width="270" alt="App activity on Android: apps that slow the phone while closed, marked Not needed or Some">
  <img src="../docs/images/android-app-details.png" width="270" alt="Details of one app: personal data used, processor time, wake-ups and data while closed">
</p>

*Shown with two test apps.*

## Install

The quick way is the ready-made app on the [releases page](https://github.com/UbaidBinWaris/soc/releases), with its own short guide. To build it yourself, you need a computer with `git`, a JDK (17 or newer) and the Android SDK in `~/Android/Sdk`.

1. On the phone, turn on **Developer options** (tap *Settings > About phone > Software information > Build number* seven times), then **USB debugging**.
2. On Samsung phones, also turn off *Settings > Security and privacy > Auto Blocker*. It blocks installs over USB. You can turn it on again afterwards.
3. Connect the phone and run:

```sh
./build.sh      # the first build downloads about 1 GB and takes several minutes
./install.sh
```

`install.sh` also gives the app three permissions that Android only accepts from a computer. App activity needs them. They stay on after a restart, but not after uninstalling.

The first build makes a signing key in `~/.config/soc/`. Back up `android.jks` and `android.jks.pass`: without them you cannot update the app, only remove it and start again.

## Use

| To do this | Go to |
|---|---|
| Find apps that slow the phone | Configure > App activity |
| See which apps used your location, contacts or copied text | Configure > App activity > Personal data |
| Block an app, or limit it to Wi-Fi | Configure > Apps |
| Block all apps you are not using | Configure > Firewall > Universal firewall rules |
| Block ads, trackers and malware | Configure > DNS |
| See every connection | Configure > Logs |
| Record packets to a file | Configure > Settings > Packet capture |
| Use your own VPN server or proxy | Configure > Proxy |

To keep apps from connecting while Soc is not running, open *Settings > Connections > More connection settings > VPN*, tap the gear next to Soc, and turn on **Always-on VPN** and **Block connections without VPN**.

## How App activity judges an app

It uses Android's own battery and process reports, since the last full charge.

- **Not needed**: works in the background although you have not opened it for a day.
- **Heavy**: you use it, but it does a lot while closed.
- **Some** and **Quiet**: nothing to worry about.
- **System**: the phone needs it.

An app is heavy if, per hour on battery, it uses 72 seconds of processor time while closed, wakes the phone 10 times, keeps it awake for 5 minutes, or moves 50 MB. The two limits for waking come from Google Play's rules for badly behaved apps. Smaller amounts, from about a tenth to a third of these, count as "Some". The numbers are in [Judge.kt](overlay/app/src/main/java/io/github/ubaidbinwaris/soc/load/Judge.kt).

Apps that Android has paused are not blamed. They wait in memory and do not slow the phone.

## Limits

- **It shows which data an app used and where the app connects, not what it sent.** Android apps do not accept the certificate needed to look inside their connections. On the laptop, `soc inspect` can do that.
- **Connections from an unknown app are blocked.** An app that sends something and hangs up at once can be gone before Android says which app it was. RethinkDNS lets such connections through, which gives blocked apps a way out, so Soc blocks them. This can also stop a connection from an app you allow. If something stops working, look for "Unknown" in Configure > Logs. To allow these connections again, turn off *Block when source app is unknown* under Configure > Firewall > Universal firewall rules.
- **It cannot stop an app by itself.** Android allows that only from its own settings, so Soc opens the right page for you.
- **Android runs one VPN app at a time.** Soc uses that place. To use your own VPN, add it inside Soc as a WireGuard connection.
- **DNS questions go to RethinkDNS's servers by default.** Change this under Configure > DNS.
- **Packet recording stops by itself after 3 hours.**
- **The app does not look for updates.** `build.sh` tells you when a newer RethinkDNS is out.

## Speed

Measured in the Android emulator, on a connection of about 180 Mbit/s:

- Downloads were as fast with Soc on as with it off.
- Each new connection took about 4 milliseconds longer.
- Recording packets made downloads about 6% slower. A recording takes as much space as the traffic itself, so turn it off when you are done.

A phone has a different processor and may have a faster connection, so test yours: run a speed test with Soc on and off.

## Development

RethinkDNS is not copied into this repository. `build.sh` downloads the version named in `upstream.env`, checks it, applies `patches/` and adds the files from `overlay/`.

```sh
./build.sh test       # tests of the added parts
./build.sh debug      # debug version
./build.sh prepare    # only fetch and patch the source, into build/rethink
```

To move to a newer RethinkDNS, change the version and commit in `upstream.env`. The build stops if a patch no longer fits.

RethinkDNS is under the Apache License 2.0, and so are the changes in `patches/`.
