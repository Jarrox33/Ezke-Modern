<p align="left">
  <img src="extension_icon.png" width="160" alt="Ezke Modern icon">
</p>

# Ezke Modern
Ezke is an Anti-Root Bypasser for Rooted Meta Quests's.

# Tutorial

A step-by-step guide to install and test Ezke Modern on a rooted Meta Quest headset.

Ezke Modern is a Frida script. It hides root and Frida traces from one Android app. It also hides local VPN signals. You run it from Termux on the headset.

This guide covers:

- installing Ezke Modern with Termux;
- starting a game with Ezke Modern;
- checking the log;
- testing with Animal Company;
- common problems and fixes;
- limits of what a Frida script can hide.

> Test Ezke Modern only on your own headset. Ezke Modern does not modify game files.

## Contents

- [How Ezke Modern works](#how-ezke-modern-works)
- [What you need](#what-you-need)
- [Files in this project](#files-in-this-project)
- [Step 1: Put the files on the Quest](#step-1-put-the-files-on-the-quest)
- [Step 2: Install Ezke Modern](#step-2-install-ezke-modern)
- [Step 3: Check the install](#step-3-check-the-install)
- [Step 4: Find the game package name](#step-4-find-the-game-package-name)
- [Step 5: Start the game with Ezke Modern](#step-5-start-the-game-with-ezke-modern)
- [Step 6: Read the log](#step-6-read-the-log)
- [Step 7: Test Animal Company with a VPN](#step-7-test-animal-company-with-a-vpn)
- [Test checklist](#test-checklist)
- [Common problems](#common-problems)
- [Stop and uninstall](#stop-and-uninstall)
- [Tomahawk and anti-cheat limits](#tomahawk-and-anti-cheat-limits)
- [Report a problem](#report-a-problem)

## How Ezke Modern works

Frida is a tool that loads a script into a running app.

Ezke Modern has three parts:

- `questpatch.js` is the Frida script. It runs inside the game process.
- `qp` is the launcher. It starts a private Frida helper (a local Frida server on the headset) and loads the script into the game.
- `setup.sh` installs Frida in Termux and copies the files to `~/questpatch`.

The files and commands still use the name `questpatch` (`questpatch.js` and `qp`).
The script log still prints `QuestPatch 2.1.0` and `[qp]` lines. This guide keeps
the real names so every command works.

A hook changes the result of a function call inside the app. The script hooks
common root checks:

- file checks for `su`, `magisk`, `busybox`, `/data/adb` and Frida files;
- package checks for root manager apps;
- property checks for `ro.debuggable`, boot state and warranty bits;
- `/proc` file reads such as `/proc/self/maps` and `/proc/self/status`;
- directory lists and shell commands such as `su`, `magisk` and `getprop`;
- local VPN signals such as VPN transport, tunnel interfaces and `/proc/net` lines.

The script does not change the game APK (the file that holds an Android app). It does not change your network or your IP address.

## What you need

- A rooted Meta Quest with a working `su`.
  Root options include Magisk, KernelSU, APatch and Singularity. The exact root
  method does not matter, but `su -c id` must work.
- Termux installed on the headset.
  Install Termux from F-Droid or the Termux GitHub page. The old Play Store
  version is out of date.
- Root access for Termux.
  The root manager will show a prompt the first time `qp` starts. Approve it.
- Android 10 or newer firmware.
- A network connection for the first setup, so Termux can install Frida.

## Files in this project

| File | What it does |
| --- | --- |
| `questpatch.js` | The Frida script with the root and VPN hooks |
| `qp` | The Termux launcher |
| `setup.sh` | The Termux installer |
| `README.md` | Full reference for all hooks and limits |
| `TUTORIAL.md` | This step-by-step guide |

If the files are in a `questpatch/` folder in the repository, download that whole folder.

## Step 1: Put the files on the Quest

You need the Ezke Modern files inside Termux. The install folder is
`~/questpatch`. Pick one method.

### Option A: Copy the folder with a file manager or USB

Copy the folder to the Quest `Download` folder. Then open Termux and copy it to
your home folder:

```sh
termux-setup-storage
mkdir -p ~/questpatch
cp -r ~/storage/downloads/FOLDER_NAME/. ~/questpatch/
```

Replace `FOLDER_NAME` with the name of the folder you copied to the `Download`
folder. If the folder is in a different place, change `~/storage/downloads` to
the real path. This command also works when `~/questpatch` already exists.

### Option B: Download a ZIP from GitHub

1. On the Quest browser or on a computer, download the repository ZIP.
2. Put the ZIP in the Quest `Download` folder.
3. In Termux, run:

```sh
termux-setup-storage
pkg install unzip
mkdir -p ~/questpatch
unzip ~/storage/downloads/ZIP_NAME.zip -d ~/questpatch
```

Change `ZIP_NAME.zip` to the real ZIP file name. A ZIP from GitHub often
creates a subfolder inside `~/questpatch`. Go into that subfolder in the next
step if `setup.sh` is inside it.

### Option C: Use Git

Install Git and clone the repository:

```sh
pkg install git
git clone REPOSITORY_URL ~/questpatch
```

Replace `REPOSITORY_URL` with the URL of your GitHub repository.

## Step 2: Install Ezke Modern

Go to the folder that holds `setup.sh`, `qp` and `questpatch.js`. All three
install options in Step 1 put the files under `~/questpatch`.

```sh
cd ~/questpatch

# Check that setup.sh is in this folder.
ls setup.sh
```

If `ls setup.sh` says `No such file or directory`, find `setup.sh` inside your
`questpatch` folder:

```sh
find ~/questpatch -name setup.sh 2>/dev/null
```

Then `cd` to the folder that the command prints. Check for `setup.sh` again:

```sh
ls setup.sh
```

Stay in that folder. Run the installer:

```sh
bash setup.sh
```

The installer does four things:

1. It installs `root-repo` and `frida` in Termux if they are missing.
2. It copies `questpatch.js` and `qp` to `~/questpatch`.
3. It makes both files private to your Termux user.
4. It links `qp` into `$PREFIX/bin`, so you can run `qp` from any folder.

The first install can take a few minutes. Frida is a large package.

If `pkg install frida` fails, install Frida by hand from the folder that holds
`setup.sh`:

```sh
pkg update
pkg install root-repo
pkg update
pkg install frida
bash setup.sh
```

## Step 3: Check the install

Run:

```sh
qp status
```

A good result looks like this:

```text
qp: frida: 17.x.x
qp: frida-server: 17.x.x
qp: helper: stopped
qp: script: /data/data/com.termux/files/home/questpatch/questpatch.js
```

The version numbers can be different. The important parts are:

- `frida` is not `missing`;
- `frida-server` is not `missing`;
- `script` shows the full path to `questpatch.js`.

The `helper` line can also show `running on 127.0.0.1:<port>` if you already
started the helper. This is normal.

You can also run `qp help` to see all commands.

## Step 4: Find the game package name

A package name is the app ID used by Android. For example, `com.example.game`.

Run:

```sh
qp list
```

This prints the package names of VR apps on the headset. Find the line for your
game and copy the full name.

If `qp list` fails, run:

```sh
/system/bin/pm list packages -3 animal
```

Change `animal` to part of the game name. Copy the name after `package:`.

Spawn mode (`qp <package>`) starts the game fresh with the script loaded. Attach
mode (`qp attach <package>`) loads the script into a game that is already open.
Use spawn mode first, because early startup checks run before attach can load
the script.

## Step 5: Start the game with Ezke Modern

With the game closed, run:

```sh
qp <package>
```

Use the package name from your own `qp list` output. For example, if `qp list`
prints `com.example.game`, run:

```sh
qp com.example.game
```

This package name is only an example.

What happens next:

1. Termux asks for root access. Approve the prompt.
2. `qp` starts a private Frida helper on `127.0.0.1` with a random port.
3. Frida starts the game and loads `questpatch.js`.
4. The game opens. Keep the Termux window open while you play.

You should see lines like these in Termux. The log still prints
`QuestPatch 2.1.0`; the files keep that internal name.

```text
qp: starting helper on 127.0.0.1:34567 (root prompt may appear)
qp: spawning com.example.game with QuestPatch
[qp] QuestPatch 2.1.0 pid 12345 (arm64)
[qp] renamed 3 helper thread(s)
[qp] native hooks: 36 active
[qp] hid access -> /system/bin/su
[qp] hid proc maps -> 6 line(s) hidden
[qp] hid vpn transport -> hasTransport(VPN) -> false
[qp] java hooks: 32 active
```

Counts and package names will be different on your headset.

To detach from the game, press `Ctrl+C` in Termux. The game keeps running.

To stop the background helper later:

```sh
qp stop
```

If the game crashes at startup, use attach mode instead:

1. Start the game normally from your Quest library.
2. Switch to Termux.
3. Run:

```sh
qp attach <package>
```

Attach mode loads the script into a game that is already open. Early startup
checks can run before the script loads. Use spawn mode when the game allows it.

## Step 6: Read the log

The `[qp]` lines tell you what the script did.

`libc` is the system C library. `TracerPid` is a `/proc` value that shows if a
debugger is attached to the process.

Here is what the common lines mean.

| Log line | Meaning |
| --- | --- |
| `[qp] QuestPatch 2.1.0 pid ...` | The script loaded in the game process |
| `[qp] renamed N helper thread(s)` | Frida helper threads got neutral names |
| `[qp] native hooks: 36 active` | The `libc` hooks are on |
| `[qp] java hooks: 32 active` | The Java hooks are on. The number can change |
| `[qp] hid access -> ...` | The game checked a hidden file or path |
| `[qp] hid proc maps -> N line(s) hidden` | The game read `/proc/self/maps`; Frida lines were removed |
| `[qp] hid proc status -> N line(s) hidden` | The game read `/proc/self/status`; `TracerPid` was set to 0 |
| `[qp] hid proc mounts -> N line(s) hidden` | The game read `/proc/self/mounts`; root mounts were removed |
| `[qp] hid vpn transport -> ...` | The game asked if the network uses a VPN; the answer was false |
| `[qp] hid vpn iface native -> N interface(s) hidden` | Tunnel interfaces were removed from the native interface list |
| `[qp] anti-cheat modules: ...` | A native anti-cheat library was seen in the game process |
| `[qp] more hidden hits follow silently` | The first 10 hidden hits were printed; more were hidden without a line |

Important log details:

- The script prints the first 10 hidden hits. After that, it prints one line
  for each `/proc` file type and one line for each VPN signal.
- The log stops at 80 lines.
- `skipped: ...` after `java hooks` means some Java classes did not exist in
  that app. This is normal for some games.
- `not in this libc` after `native hooks` means some C library functions were
  not found on that firmware.
- If you see `native hooks: 0 active`, the script did not find the C library
  hooks. Do not use that run. Send the log for help.
- If you see `Java bridge not loaded: native hooks only`, the script could not
  access the Java runtime in this process. Native hooks still run. Java checks
  are not covered in that run.

## Step 7: Test Animal Company with a VPN

Animal Company can show a VPN error when it detects a VPN. Ezke Modern hides
local VPN signals. Follow these steps to test it:

1. Turn your VPN on.
2. Close Animal Company fully.
3. Start Animal Company with Ezke Modern:

```sh
qp <package>
```

4. Look for VPN lines in the Termux log:

```text
[qp] hid vpn transport -> hasTransport(VPN) -> false
[qp] hid vpn capability -> hasCapability(NOT_VPN) -> true
[qp] hid vpn iface native -> 2 interface(s) hidden
[qp] hid vpn iface java -> 1 interface(s) hidden
```

You may not see all of these lines. The game calls only some of these Android
functions. A line appears only when the game makes that check.

5. Try to log in and join a game.

What the result means:

- **The VPN error is gone.** The game checks local VPN signals. Ezke Modern
  hides them.
- **The VPN error stays, and you see `hid vpn ...` lines.** The game or its
  server sees your VPN IP address. Ezke Modern does not change your IP address.
  Turn the VPN off, or use split tunneling so only Animal Company skips the
  VPN. If your VPN app has no split tunneling, use a network without a VPN.
- **The VPN error stays, and you see no `hid vpn ...` lines.** The game may
  check the VPN in a way not covered here, or the server blocks VPN IP ranges.
  Send the full log and the exact error text.

Ezke Modern does not change routing. Your game traffic still goes through the
VPN when the VPN is on.

## Test checklist

Use this list to check a test run:

- [ ] `qp status` shows Frida, `frida-server` and the script path.
- [ ] `qp list` shows the game package name.
- [ ] `qp <package>` starts the game without a crash.
- [ ] The log shows `[qp] QuestPatch 2.1.0`.
- [ ] The log shows `native hooks: 36 active` or a number above 0.
- [ ] The log shows `hid proc maps`, `hid proc status` or `hid proc mounts`
      when the game checks root.
- [ ] If Animal Company checks the VPN locally, the log shows at least one
      `hid vpn ...` line.
- [ ] Animal Company reaches the login screen or the game.
- [ ] The VPN error is gone, or you know that the server still sees your VPN IP.

## Common problems

| Problem | Fix |
| --- | --- |
| `frida not found` | Go to the folder that holds `setup.sh` (see Step 2). Run `bash setup.sh`. If it still fails, use the manual Frida commands in Step 2. |
| `su failed: root access is required` | Approve the root prompt for Termux in your root manager. Test root with `su -c id`. |
| `helper did not start` | Run `qp stop`, then run `qp <package>` again. Check that root works. |
| `missing .../questpatch.js` | Run `setup.sh` again from the folder with the files. |
| `qp list` fails or is empty | Use `/system/bin/pm list packages -3 <name>` and pass the package name to `qp`. |
| The game crashes when started with `qp <package>` | Start the game normally, then run `qp attach <package>`. |
| The game still finds root | Check the `[qp] hid ...` lines. If the game uses raw system calls, memory scans or hardware checks, local hooks cannot hide them. See the limits below. |
| Animal Company says "turn off VPN" | Look for `hid vpn ...` lines. If they are there, the server sees your VPN IP. Turn the VPN off or split-tunnel the game. |
| `pkg install frida` fails | Use the manual Frida commands in Step 2. |
| A game works with `qp attach` but not `qp <package>` | Some Unity games crash when spawned under Frida. Use attach mode for that game. |
| Frida changed after `pkg upgrade` | The next `qp` run sees the new Frida version and restarts the helper. Run `qp stop` to stop it. |
| Game closes right after the log starts | Send the full log. Try `qp attach <package>` to see if the crash is from spawn mode. |

## Stop and uninstall

Stop the background helper:

```sh
qp stop
```

Check that it stopped:

```sh
qp status
```

The line `helper: stopped` confirms it.

To remove Ezke Modern from the headset:

```sh
qp stop
rm -rf ~/questpatch ~/.questpatch
rm -f "$PREFIX/bin/qp"
```

This removes the script, the launcher, the helper copy and the saved state. It
does not remove Frida or Termux.

## Tomahawk and anti-cheat limits

Some games, such as Animal Company, Ghosts of Tabor, Yeeps and Breachers, use
Tomahawk anti-cheat from Combat Waffle Studios.

Ezke Modern can hide local root signals. It cannot fully disable Tomahawk. Read
these limits before you test:

- **There is no on-device "enforce" switch for Tomahawk.** The studio controls
  enforcement from its dashboard. If you saw advice to "set enforce 1", that is
  Magisk's Enforce DenyList setting, not a Tomahawk setting.
- **Do not patch the game APK.** Tomahawk checks the game files. A modified APK
  or asset file can be detected. Ezke Modern does not change game files.
- **Server checks cannot be changed by this script.** If Tomahawk already
  flagged the account or device, a local script cannot undo that.
- **Hardware-backed checks cannot be faked by this script.** These include TEE
  attestation (a hardware security check), verified boot keys and hardware
  integrity tokens.
- **Frida is visible in memory.** The script hides Frida lines in
  `/proc/self/maps` and sets `TracerPid` to 0. A strong memory scan can still
  find Frida inside its own process.
- **Raw system calls are not covered.** The hooks sit on normal C library
  functions. Code that calls the kernel directly can bypass them.
- **VPN hiding changes what the app sees, not the network.** The server still
  sees your VPN IP address.

If the game still blocks the headset, the check is likely one of these limits.
Send the full log so the check can be identified.

## Report a problem

When you ask for help, include:

- the game name and package name;
- the Quest firmware version;
- your root method (Magisk, KernelSU, APatch, Singularity);
- the output of `qp status`;
- the full `qp` log from the launch to the failure;
- the exact error text on screen;
- whether a VPN was on;
- whether `qp <package>` or `qp attach <package>` was used.

Remove personal information before you post the log.
