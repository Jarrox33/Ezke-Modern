# QuestPatch

Root hiding for Meta Quest apps, loaded with Frida from Termux.

QuestPatch is a Frida script (`questpatch.js`) plus a Termux launcher (`qp`) and
installer (`setup.sh`). You run it from Termux on the headset. It injects the
script into one game process and makes root and Frida files, packages, properties,
`/proc` files, directory entries and shell probes look absent. It also hides local
VPN signals from the game.

## Why the old script failed

The old setup (`sillybypass.js` + `setupsb.sh`) had four problems:

1. It attached to `com.oculus.appsafety`, not to the game. The game process never
   saw any hook, so games that check root themselves still saw it.
2. It only hooked Java (`File.exists` and one `PackageManager.getPackageInfo`
   overload). Most Quest games are Unity IL2CPP or Unreal apps and check root
   from native C/C++ code (`open`, `stat`, `access`, `getprop`).
3. `File.exists` is called constantly. The hot hook plus an `inHook` flag was
   easy to re-enter and could hang or crash the app.
4. `frida-server` ran under its real name on the default port, and the launcher
   used a fixed `sleep 2`. Any game that checks for Frida found it quickly.

QuestPatch fixes all four: it targets the game process, hooks both Java and
native checks, keeps the hooks non-recursive and cheap, and runs a renamed
helper copy on a random port with a token.

## Files

| File | Purpose |
| --- | --- |
| `questpatch.js` | Frida script: Java hooks + native libc hooks + thread rename |
| `qp` | Termux launcher: starts the hidden helper, spawns or attaches to the app |
| `setup.sh` | Termux installer: installs Frida, copies files to `~/questpatch`, links `qp` |
| `README.md` | This file |

## Requirements

- A rooted Quest (Magisk, Singularity, or another root with a working `su`).
- Termux installed on the headset.
- Root manager permission for Termux (`su` is requested on first use).
- Frida from Termux (`setup.sh` installs it from `root-repo`).
- Android 10 or newer firmware. On old builds without `memfd_create`, the
  `/proc` filter falls back to a pipe for small files and leaves larger ones
  unfiltered; everything else works the same.

## Install

Copy this folder into Termux, then run:

```sh
bash setup.sh
```

`setup.sh` enables `root-repo`, installs `frida` (CLI, tools and
`frida-server`), copies `questpatch.js` and `qp` to `~/questpatch`, and links
`qp` into `$PREFIX/bin`.

If `pkg install frida` fails, run it by hand:

```sh
pkg update
pkg install root-repo
pkg update
pkg install frida
```

## Use

```sh
qp list                    # list VR apps (falls back to third-party packages)
qp com.beatgames.beatsaber # spawn the game with QuestPatch (best)
qp attach com.beatgames.beatsaber   # attach to a running game instead
qp status                  # show frida, helper and script state
qp stop                    # stop the background helper
```

Keep the Termux `qp` window open while you play. `Ctrl+C` detaches; the app
keeps running.

Use `qp <package>` (spawn) when possible. The script is loaded before the game
starts, so root checks at startup are covered. Use `qp attach` only for apps
that crash when spawned or that refuse to start fresh.

Example `questpatch.js` log on a working run (counts vary by firmware):

```
[qp] QuestPatch 2.1.0 pid 12345 (arm64)
[qp] renamed 3 helper thread(s)
[qp] native hooks: 36 active
[qp] hid access -> /system/bin/su
[qp] hid proc maps -> 6 line(s) hidden
[qp] hid vpn transport -> hasTransport(VPN) -> false
[qp] java hooks: 32 active
```

The `[qp] hid ...` lines show what the game checked. The script prints the first
10 hidden hits, one line per `/proc` file kind and one line per VPN signal, and
stops logging at 80 lines.

## What it hides

Java layer (apps that use the Android SDK):

- `java.io.File`: `exists`, `isFile`, `isDirectory`, `canRead`, `canExecute`,
  `list()`, `listFiles()` for root / Frida paths.
- `PackageManager`: root manager packages look uninstalled (`getPackageInfo`,
  `getApplicationInfo`, installed / query lists).
- `Runtime.exec` and `ProcessBuilder.start`: commands that probe for `su`,
  `magisk`, `busybox`, `/data/adb`, `frida` and similar fail like a missing
  program. Every `getprop` command is also blocked.
- `SystemProperties`: root-check properties report production values
  (`ro.debuggable=0`, `ro.secure=1`, `ro.build.tags=release-keys`,
  `ro.build.type=user`, verified boot green/locked, warranty bits 0, and more).
- `Build.TAGS` and `Build.TYPE` are set to `release-keys` / `user`.
- VPN signals: `NetworkCapabilities.hasTransport(VPN)` returns false,
  `hasCapability(NOT_VPN)` returns true, `NetworkInfo` reports Wi-Fi instead of
  VPN, and `NetworkInterface` / `LinkProperties` hide `tun*`, `ppp*`, `wg*` and
  similar interfaces.

Native layer (Unity IL2CPP, Unreal, C++ checks):

- libc file calls on hidden paths return "not found" (`ENOENT`): `access`,
  `faccessat`, `stat`, `lstat`, `fstatat`, `statx`, `__xstat`, `open`, `openat`,
  `__open_2`, `__openat_2`, `fopen`, `opendir`, `readlink`, `realpath`,
  `execve`, `execv`, `execvp`.
- `readdir` / `readdir64` skip entries named `su`, `magisk`, `frida*` and
  similar root artifacts.
- Properties: `__system_property_get`, `__system_property_read` and
  `__system_property_read_callback` return the same spoofed production values.
- `/proc` files: `/proc/self/maps`, `smaps`, `smaps_rollup` drop lines that
  mention Frida, Magisk, Zygisk, KernelSU, APatch, Shamiko, SuperSU, BusyBox or
  `/data/adb`; `/proc/self/mounts` and `mountinfo` drop root-manager mounts;
  `/proc/self/status` reports `TracerPid: 0`; `/proc/net/dev`, `route`,
  `if_inet6` and `ipv6_route` drop VPN interfaces. Reads through `open`,
  `openat`, `fopen` return a filtered copy from an anonymous memory file.
- `getifaddrs` removes VPN tunnel interfaces.
- `system` and `popen` return a failure result (wait status 32512, which is
  exit status 127, or `NULL` with `ENOENT`) for commands that probe root or
  Frida. `execve`, `execv` and `execvp` also check the command line, not only
  the program path, and point the call at a missing file so it fails with
  `ENOENT`. The probe normally does not start.

Hidden paths and names include `su`, `magisk`, `.magisk`, `magiskd`,
`magiskhide`, `resetprop`, `supersu`, `superuser`, `busybox`, `kernelsu`,
`apatch`, `/data/adb`, `/debug_ramdisk`, `/sbin/.magisk`, and anything with
`frida` in the path.

Helper side (`qp`):

- Frida's helper runs from a private copy named `.qd` in `~/.questpatch`.
- It listens on `127.0.0.1` on a random port, not the default `27042`.
- It requires a random token (`--token`), stored in a private file.
- `qp` records the helper's PID and a fingerprint (Frida version + helper size +
  token). A helper that does not match the current fingerprint is restarted,
  and `qp stop` kills it by PID.
- On Android, Frida's helper threads (`gum-js-loop`, `gmain`, `gdbus`,
  `pool-frida`) are renamed to `Binder:1_N` at script load.

The script also logs one `[qp] anti-cheat modules: ...` line when it sees a
native anti-cheat library such as Tomahawk, BattlEye or Easy Anti-Cheat.

## Tomahawk and Animal Company

Tomahawk is a third-party anti-cheat SDK from Combat Waffle Studios. It is used
by Animal Company, Ghosts of Tabor, Yeeps, Breachers and other Quest titles. It
does six things: root detection, APK and asset integrity checks, runtime
protection, device trust, detection routing and session enforcement. The
studio's own dashboard decides the action (monitor, kick, timeout, ban, block).

Things to know before you try to bypass it:

- **There is no on-device "enforce" switch for Tomahawk.** Its site lists
  enforcement as "Studio controlled". If you saw advice to "set enforce 1",
  that is Magisk's **Enforce DenyList** setting (a root-hiding option), not a
  Tomahawk setting. QuestHide manages that setting if you use the Magisk
  module; QuestPatch does not need it.
- **Do not patch the game APK or its files to remove Tomahawk.** Tomahawk
  validates the APK and game files; a modified APK is a direct detection.
  QuestPatch does not touch the game's files.
- **QuestPatch hides the local signals Tomahawk-style checks look for.** The
  v2.1 hooks add `/proc/self/maps` filtering, `TracerPid` clearing, mount
  filtering, directory filtering, extra property hooks and extra boot props.
  If the game still blocks or crashes on a rooted headset, the check is one of:
  - server-side enforcement (the account or device was flagged),
  - hardware-backed attestation (TEE / verified boot keys),
  - a raw syscall or static libc that bypasses the libc hooks,
  - a Frida scan that reads memory or uses `dl_iterate_phdr`,
  - a check of something not covered here (see Limits).

## Animal Company VPN error

Animal Company shows a "turn off VPN" message or a connection error when it
sees a VPN. QuestPatch hides the local VPN signals from the game: VPN
transport, VPN network type, tunnel interface names in Java and native
interface lists, and VPN lines in `/proc/net/*`. If the game only checks those
local signals, the message should not appear.

QuestPatch does **not** change routing or your IP address. If Tomahawk's backend
or Animal Company rejects VPN IP ranges, or treats an IP change as a cheat
(the old VPN item-duplication glitch), no hook inside the game can hide that.
For that case, turn the VPN off, use split tunneling so only the game bypasses
the VPN, or use a network the game accepts.

## Limits

Read this before blaming the script for a game that still fails:

- **Frida itself is detectable.** The Frida agent is mapped into the game
  process, and part of it lives on anonymous pages that `/proc/self/maps`
  filtering cannot hide. Games with strong anti-tamper that scans its own
  memory, walks loaded ELF images with `dl_iterate_phdr`, or checks server-side
  verdicts can detect it no matter what this script hooks. A Frida-only
  solution cannot fully hide Frida from its own process.
- **Server-side and hardware checks cannot be changed locally.** TEE-backed
  attestation, hardware-backed integrity tokens, Meta Attestation, Tomahawk
  cloud verdicts and VPN IP bans need a different approach. A Frida script
  cannot fake them. If Tomahawk has already blocked the account or device, a
  local script cannot undo that.
- **Attach mode misses early checks.** `qp attach` runs after the game has
  already started. If the game checks root in its first seconds, use spawn
  mode (`qp <package>`).
- **Raw syscalls and static libc are not covered.** Hooks sit on libc exports.
  Code that issues raw syscalls (`svc`), ships its own static libc, or reads
  `/proc` with a file descriptor passed in from elsewhere can bypass them.
  Property dumps through `__system_property_foreach` are not filtered.
- **`/proc` filtering only covers read-only opens.** `/proc/self/maps`,
  `mounts`, `mountinfo`, `status` and the listed `/proc/net/*` files are
  filtered when opened through libc `open`, `openat` or `fopen` for reading.
  `pread`, file descriptors inherited from another process, or `mmap` of those
  files are not intercepted.
- **VPN hiding changes what the app sees, not the network.** The VPN tunnel
  still carries traffic and the server still sees the VPN IP.
- **Spawn mode can upset some games.** Some Unity titles crash or behave oddly
  when spawned under Frida. Try `qp attach <package>` for those.
- **One app per session.** Each `qp` run patches one target. Do not expect it
  to cover other apps or system services.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `frida not found` | Run `bash setup.sh` (or `pkg install root-repo && pkg install frida`). |
| `su failed: root access is required` | Approve the root prompt for Termux in your root manager, then run `qp` again. |
| `helper did not start` | Run `qp stop`, then `qp <package>` again. Check root still works with `su -c id`. |
| Game crashes when spawned | Use `qp attach <package>` after starting the game normally. |
| Game still finds root | Check the `[qp] hid ...` lines in the `qp` output. If the game checks something not listed above (raw syscalls, memory scans, attestation), it will not be hidden. |
| Animal Company or Ghosts of Tabor blocks a rooted headset | Send the full `qp` log. `hid proc maps`, `hid proc status` or `hid proc mounts` lines confirm local checks were hit; if they are present and the game still blocks, the verdict is likely server-side or hardware-backed. Do not patch the APK. |
| Animal Company says turn off VPN | Look for `[qp] hid vpn ...` lines in the log. If they are present and the error stays, the server is seeing your VPN IP; turn the VPN off or split-tunnel the game. |
| Game detects Frida itself | Expected limit. Use a non-Frida method (for example the QuestHide module) if the game only checks root and you do not need Frida. |
| `qp list` fails | Start the game's package directly: `qp com.example.game`. |
| Frida version changed after `pkg upgrade` | The next `qp` run copies the new `frida-server`, sees that the running helper does not match it, and restarts the helper automatically. Use `qp stop` if you want it stopped instead. |

## Safety

The helper runs as root, so keep it local: it binds to `127.0.0.1` only, uses
a random port and a token, and its files are in a `0700` directory. Stop it
with `qp stop` when you are done. Do not expose its port to other devices.
