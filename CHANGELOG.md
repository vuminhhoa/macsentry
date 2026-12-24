# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.4.0] - 2026-12-24

### Added

- New keyboards ring, on any transport and including virtual ones, to catch devices that pose as a keyboard.
- New Thunderbolt devices and newly paired Bluetooth devices ring; Bluetooth connections are logged.
- Another machine connecting to an open port for the first time is reported, with sound if it comes from the
  Internet. Touching four or more ports within a minute is reported as a port scan.
- AirPlay connections that last more than ten seconds, files received over AirDrop, and AirDrop being opened to
  everyone. Changes to the AirPlay Receiver, Handoff and Universal Control settings are reported silently, as is
  Universal Control or iPhone Mirroring starting.

### Changed

- USB devices are recognized by name, vendor and product ID and serial number instead of the name alone. A device
  with the name of a known one but other IDs now rings, and a device can no longer hide by calling itself a hub.
  The first start after updating records the connected devices as a new baseline.

### Fixed

- Alerts with IP details (remote connections, reverse shells) no longer wait behind the slow login items scan, which
  could delay them by up to a minute.

## [1.3.0] - 2026-12-24

### Added

- Hotspot (Internet Sharing) monitoring. macOS says nothing when a device joins the Mac's own Wi-Fi hotspot; the
  daemon now sends an alert with sound within seconds when an unknown device joins, with its self-reported name,
  IP and MAC address, whether it has been seen before, and how many devices are connected. Turning the hotspot on
  or off is reported silently, and the daily report lists the connected devices. Devices that set a static IP and
  never ask for a DHCP lease are found through the bridge's address table and ARP. Bridges of virtual machines are
  ignored.
- `/etc/macsentry.devices`: known hotspot devices by MAC address. They are only logged. Alerts are limited to one
  per device per hour and ten per hour in total, so a device that keeps changing its MAC address cannot flood
  Telegram.

### Fixed

- The Message column of the Events page no longer collapses to a few pixels. The first time the page opened, the
  table was laid out before it had a width, and the collapsed width was then saved and restored on every launch.
  The last column of each table now always fills the remaining space and its width is no longer saved; widths saved
  by earlier versions are ignored. The Time column can no longer become too narrow for a date.

## [1.2.1] - 2026-12-14

### Security

- Every code signature check in the daemon now goes through one helper that is safe for paths a user controls.
  The checks of a running process's executable (remote access and port alerts), of new items in
  `/Library/PrivilegedHelperTools` and other persistence folders, and of LaunchDaemon programs still called the
  Security framework without a time limit, so a FIFO or a file swapped for one could hang the daemon's queue. The
  helper opens the path non-blocking and checks the descriptor itself: FIFOs, devices and sockets (also behind a
  symlink) are reported as unverified at once, without starting a thread. A single file is then checked through
  `/dev/fd`, so the framework reads exactly the file that was checked and a swap of the path no longer matters.
  App bundles must be read by path: the folders the framework reads are scanned for FIFOs first, and the check
  runs on its own thread for at most 10 seconds. A check that timed out used to leave its thread blocked until
  someone opened the FIFO; the daemon now opens such FIFOs for writing and closes them, so the thread ends, and
  at most four checks can run at once.
- Code signatures are now validated (`SecStaticCodeCheckValidity`, without hashing every resource of a bundle).
  The daemon only read the signing information, which the framework does not verify, so a modified copy of an
  Apple binary that kept Apple's signature block was reported as "Apple". It is now reported as an invalid
  signature, as is any other file `codesign --verify` rejects; the first check after updating can therefore report
  a LaunchDaemon program whose signature was already broken. `tests/run.sh` covers FIFOs, symlinks swapped to a
  FIFO, bundles containing a FIFO, a swap after the scan, the thread limit, and signed and modified binaries, and
  fails if code outside `daemon/Sources/Signature.swift` calls the framework.
- The Endpoint Security helper's raw-byte prefilter no longer drops commands that its rules would match. The
  "download and run" rule used needles such as `| sh`, while its pattern allows any whitespace after the pipe, so
  `curl … |  sh` (two spaces) or a tab skipped the rule; its needles are now `curl` and `wget`. Lines containing a
  JSON escape of a printable ASCII character (` `–`~`) now always take the JSON path, since no needle
  can match the raw bytes of an escaped character.
- Prefilter needles are now matched in their JSON-escaped form (`\\` for a backslash, `\"` for a quote inside
  the text), so a future rule whose needle contains either character cannot silently skip matching lines.
  `tests/run.sh` checks every needle against lines produced by a real JSON serializer, and runs in CI.
- `daemon/install.sh` validates the Telegram token, chat ID and heartbeat URL before writing a new
  `/etc/macsentry.conf`, not only before the `sed` that fills an existing one. A value with a newline, for
  example in the user's `telegram.json`, could add lines such as `ES_EXEC=0` to the root-owned config. With
  `--auto`, invalid app values are skipped (the daemon starts without Telegram); interactively, the script stops.
- The daemon no longer follows links planted in a home folder when it reads a watched file. A user could point
  `~/.zshrc`, `~/.ssh/authorized_keys`, a LaunchAgent plist or a remote-access log (or a file in `/Users/Shared`)
  at a file only root can read, such as the SSH host keys or another user's files, and the daemon copied its
  first lines or diff into the world-readable `/var/log/macsentry.log` and Telegram. Content of files under
  `/Users` is now shown only for regular files owned by that home's owner; others are still hashed, so a change
  is still reported. All checks run on the opened file descriptor, so there is no race.
- A FIFO or device in a watched location (for example `~/.zshrc` or `~/.anydesk/x.trace`) no longer hangs the
  daemon. Opening it blocked the daemon's queue, which silently stopped every check. Files are opened
  non-blocking and only regular files are read, at most 32 MB.
- The Endpoint Security helper skips commands started by MacSentry only when a parent process really is
  `/usr/local/libexec/macsentryd` or `macsentry-es` running as root (checked through libproc). It used to look for
  that path in the parents' command lines, which any process can set, so wrapping a command in, for example,
  `sh -c '…' /usr/local/libexec/macsentry` hid it from every exec rule.
- The helper matches exec rules against the first 16 KB of a command line. A command line of up to 1 MB, crafted
  by any user, made some rules take minutes, stalling the helper while it still looked alive to the daemon.
- The daemon checks that the menu bar app is running by its executable path (`~/Applications` or
  `/Applications`), not only by process name, so a user process named `MacSentry` no longer hides that the app
  was stopped.
- `daemon/install.sh` and `daemon/uninstall.sh` use a fixed system `PATH`. `sudo` on macOS keeps the user's
  `PATH`, so a `plutil` or `sed` planted in a user-writable folder such as `/opt/homebrew/bin` ran as root.
- `daemon/install.sh` refuses to install when `/usr/local` is not owned by root or is writable by others, and
  resets `/usr/local/libexec` to `root:wheel 755`. Whoever can write these folders can replace the binaries the
  LaunchDaemons run as root.
- `macsentryd` and `macsentry-es` are signed with the hardened runtime, so no foreign library can be loaded into
  the root processes.

## [1.2.0] - 2026-10-27

### Added

- The app installs the monitoring daemon by itself on first launch, with one administrator prompt and no
  Terminal. **Monitoring Components** in Settings gets an **Install Now** / **Reinstall** button.
- `daemon/install.sh --auto` runs without prompts (also used automatically when there is no terminal). It keeps
  an existing `/etc/macsentry.conf` and, on a fresh install, reuses the app's Telegram bot.

### Changed

- **Update Now** updates in one click: it pulls and builds the source, reinstalls the daemon (one administrator
  prompt), replaces the app and relaunches it, without opening Terminal. Settings, Telegram, history and
  `/etc/macsentry.*` are kept.

## [1.1.0] - 2026-10-26

### Added

- English localization of the app, alongside Vietnamese. The language follows the system by default and can be
  changed in Settings without restarting the app. Telegram alerts from the daemon are still in Vietnamese.
- Update check. The app looks for a newer GitHub release once a day (can be turned off in Settings), notifies
  once per version and shows it in the menu bar menu. **MacSentry → Check for Updates…** checks on demand, and
  **Update…** in Settings opens Terminal to run `git pull --ff-only && ./build.sh && sudo ./daemon/install.sh`
  in the source folder. The app never downloads or replaces binaries by itself.

## [1.0.0] - 2026-10-24

First public release.

### Added

- Menu bar app: remote access sessions with popups for unknown IPs, connection history, trusted IPs, screen
  lock and unlock, camera and microphone, sleep, a Console-style event viewer and in-app Telegram settings.
- `macsentryd`, an event-driven root daemon: boot and shutdown, logins and failed passwords, remote access
  services, listening ports, reverse shells, persistence (launch items, profiles, extensions, sensitive files
  with diffs), security posture, Wazuh and other critical agents, remote control tools and tunnels, hardware and
  network changes, a daily report, an append-only log and an optional heartbeat.
- `macsentry-es`, an Endpoint Security helper based on `eslogger`: authentication with the calling process, TCC
  grants, XProtect, Gatekeeper, launch items, profiles, users and groups, and dangerous commands.
- `uninstall.sh` to remove the app and the daemon, with `--purge` to remove app data.
- `build.sh --no-install` and `ARCHS` for CI and universal builds.
- Project documentation, contribution guidelines, a security policy, issue forms and CI (build, ShellCheck,
  actionlint, CodeQL).

### Changed

- Bundle identifier and launchd labels are now `io.github.vuminhhoa.macsentry*`. `build.sh` and
  `daemon/install.sh` remove jobs left by earlier labels.
- The minimum macOS version is stated as 26.0 and used as the build target for all binaries.
- The default `/etc/macsentry.allow` ships with its example rule commented out.

### Security

- The app's data folder is created with mode 0700 and its files, including the Telegram token, are written
  with mode 0600 from the start.
- The daemon masks Telegram bot tokens and secret values (`TOKEN=`, `PASSWORD:`...) in everything it writes to
  its world-readable log and sends to Telegram, including process command lines.

[Unreleased]: https://github.com/vuminhhoa/macsentry/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/vuminhhoa/macsentry/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/vuminhhoa/macsentry/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/vuminhhoa/macsentry/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/vuminhhoa/macsentry/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/vuminhhoa/macsentry/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/vuminhhoa/macsentry/releases/tag/v1.0.0
