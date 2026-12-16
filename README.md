# QuestHide

Root hiding for Meta Quest (Horizon OS) games. It hides root at the layer Android
actually checks: the app's mount namespace, with guidance for the package-manager
view. No Frida, no injected agent in the game process, nothing to crash.

Built for Quest headsets rooted with Singularity / Magisk, but the controller
works on any Magisk 28+ install.

---

## Why the old Frida build crashed and missed games

1. **It attached to the wrong process.** `com.oculus.appsafety` is the App Safety
   system service (on-device sideload scanning). Games run their own checks
   inside their own process. Hooking appsafety never hid `su` from a game.
2. **Games do not check root in Java.** Unity (IL2CPP) and Unreal games call
   `stat`/`access`/`open` on `/system/bin/su`, `/data/adb`, `/proc/mounts` in
   native code. Hooking `java.io.File` and `ApplicationPackageManager` covers none
   of that.
3. **The Java hooks were too broad and too hot.** Overriding `File.exists` for
   every path in a system service adds a JS round trip to every file lookup, and
   throwing `NameNotFoundException` for any package containing "magisk" breaks
   callers inside that service that query such packages during startup.
4. **Only one overload was hooked.** `getPackageInfo(String, int)` misses the
   `PackageInfoFlags` overload (Android 13+) and all of `getInstalledPackages`,
   `getInstalledApplications`, `getApplicationInfo`.
5. **`frida-server` is itself a root signal.** Running it as root as a visible
   process with open ports gets a game's anti-tamper to kill or crash the app,
   even if root looks hidden.
6. **The launcher was racy.** `su -c "frida-server &"` + `sleep 2` + attach makes
   the attach fail often. It also blocks on the running process.

## What QuestHide does instead

* Adds each target app to **Magisk's DenyList**. When the app forks, it gets a
  mount namespace with Magisk's binds unmounted and its `su`/`magisk` applets gone.
  `open("/system/bin/su")` returns `ENOENT` in C, C#, Java and Kotlin alike.
* Picks the right **Enforce DenyList** setting automatically: **on** for plain
  Magisk (works without Zygisk since Magisk 28) and whenever no working Zygisk
  layer is injecting; **off** when Shamiko, Zygisk Assistant or NoHello is loaded,
  or when an active NeoZygisk / Zygisk Next owns the DenyList itself.
* Finds every installed **VR app** (`com.oculus.intent.category.VR`) and hides it,
  and seeds `com.oculus.appsafety` by default.
* Stops a newly hidden app so it restarts in the clean namespace.
* Reports the remaining root signals that live outside the mount namespace:
  visible manager package, running `frida-server`, non-stock props, the Horizon OS
  Zygisk bug below.

## Requirements

| Item | Why |
|---|---|
| Rooted Quest with Magisk 28+ (Singularity) | DenyList CLI and enforcement |
| Zygisk that actually injects on Quest | Needed for Shamiko / Zygisk Assistant / Zygisk Next |
| Manager package hidden | Hides the manager from `getInstalledPackages` / `getPackageInfo`: Magisk <= 31.0 -> **Hide the Magisk app**; Magisk 31.1+ removed that feature (grant `su` in the Superuser tab, then uninstall the Magisk app) or use **HMA-OSS** |
| Shamiko or Zygisk Assistant (optional) | Hides Zygisk traces and deep mounts from targets; needs a Zygisk layer that actually injects |

**Horizon OS Zygisk caveat.** Quest 3 / 3S boot a separate *untrusted-app* zygote
lazily, after boot, so Magisk's built-in Zygisk does not inject third-party apps
before **Magisk 31.0**. Magisk shows `Zygisk: N/A` and Zygisk modules never load.
Fix it with one of:

* Singularity -> AIO Tweaks -> Utils -> **Fix Magisk Zygisk** -> Apply, then reboot.
* Update to a build with Magisk 31+ (upstream added Horizon OS lazy zygote support).
* Install **NeoZygisk** and turn built-in Zygisk off. NeoZygisk uses ptrace, works
  on Quest, and has its own DenyList handling.

`qh doctor` checks your Magisk version code and prints this warning when it applies.

## Install

### A. From Termux (no zip needed)

```sh
# push/copy the questhide folder to the headset, then in Termux:
cd questhide
bash install.sh
# reboot the headset
qh doctor
```

`install.sh` creates a `qh` wrapper in `$PREFIX/bin`, copies the module to
`/data/adb/modules/questhide`, seeds the list and asks `su` once. After reboot the
module is live and `/system/bin/qh` exists.

### B. Flashable zip (Magisk app)

```sh
sh build-zip.sh          # -> dist/questhide-1.0.0.zip
adb push dist/questhide-1.0.0.zip /sdcard/Download/
```

On the headset: **Magisk -> Modules -> Install from storage -> questhide-1.0.0.zip**,
reboot. No Termux wrapper is made in this path; run `su -c qh doctor`.

## Use

```sh
qh status                     # state summary
qh doctor                     # state + live probes + warnings
qh autohide --dry-run         # list VR apps that would be hidden
qh autohide                   # hide every installed VR app (and appsafety)
qh autohide --all             # hide every user-installed app instead
qh hide com.beatgames.beatsaber
qh unhide com.beatgames.beatsaber
qh addproc com.example.app com.example.app:remote
qh list
qh sync                       # re-apply targets and enforcement policy
qh reset                      # remove QuestHide entries, keep targets cleared
```

Targets are stored in `/data/adb/questhide/targets`; QuestHide only removes
DenyList entries it added itself, so entries you made by hand in the Magisk app
survive `unhide` and module removal.

## Detection coverage

| Signal | Covered by |
|---|---|
| `su` paths, `which su`, `Runtime.exec("su")` | DenyList (mount namespace) |
| Magisk bind mounts, module files, `/debug_ramdisk` | DenyList |
| `/proc/self/mountinfo` Magisk entries | DenyList; deeper with Shamiko / Zygisk Assistant |
| Zygisk / module library traces in `/proc/self/maps` | Shamiko / Zygisk Assistant / NeoZygisk |
| Manager package in `getInstalledPackages` / `getPackageInfo` | Hide the Magisk app (<= 31.0), uninstall manager (31.1+), or HMA-OSS |
| `ro.debuggable`, `ro.secure`, `ro.build.tags`, verified boot props | Checked by `qh doctor` (stock on Quest) |
| Frida threads, ports, mapped agent | Not hidden: do not run Frida on protected games |

What no local hide can fix: **Meta's Attestation API** (the game's server checks
a hardware-backed token; a hook inside the game cannot change what the TEE signs)
and SDKs that act on server-side verdicts or their own telemetry (for example
**Tomahawk**, which added rooted-headset detection for Quest games in 2026) may
still block a rooted headset. `qh doctor` covers the local root signals above; if
a game blocks while the doctor report is clean, the rest of its check is not a
local root signal.

## Legacy Frida supplement

`extras/frida-legacy.js` is the repaired version of the old JS for apps that only
check root from Java. `extras/frida-run.sh <package>` spawns one package with it.

What changed:

* Original methods are captured per overload (`method.overloads` loop) and called
  with `orig.call(this, ...)`; the redundant shared `inHook` flag is gone.
* `File.exists/isFile/isDirectory/canRead/canExecute` only answer `false` for real
  root paths (segment match: `su`, `magisk`, `.magisk`, `/data/adb`, `/debug_ramdisk`,
  frida files, superuser artifacts). Normal paths pay one regex test.
* `PackageManager`: hooks every overload of `getPackageInfo` / `getPackageInfoAsUser`
  / `getApplicationInfo` / `getApplicationInfoAsUser`, and filters list results of
  `getInstalledPackages`, `getInstalledApplications`, `queryIntentActivities`,
  `queryIntentServices`, `queryBroadcastReceivers`, `queryIntentContentProviders`.
* `Runtime.exec` and `ProcessBuilder.start` throw `IOException` for `su` / `magisk`
  / `busybox` / `which su` probes.
* Every hook is installed in its own `try/catch`; a missing API on one OS build
  skips that hook and keeps the rest.

Do **not** attach it to games with native anti-tamper. Frida is still Frida.

## Troubleshooting

| Symptom | Check |
|---|---|
| Game still says rooted | `qh doctor`; force-stop the game; confirm the game is in `qh list`; reboot |
| Zygisk shows N/A in Magisk | Apply the Horizon OS Zygisk fix above, or install NeoZygisk |
| `qh doctor` says manager visible | Magisk <= 31.0: Magisk -> Settings -> Hide the Magisk app. Magisk 31.1+: allow `su` in the Superuser tab, then uninstall the Magisk app, or use HMA-OSS. Re-run `qh status` after |
| Non-stock props warning | Undo Singularity's build-type spoofer or reset the prop to stock |
| Per-app mods stopped working | DenyList hides Magisk/Vector modules from that app; `qh unhide <pkg>` |
| `qh` not found in Termux | Wrapper was skipped; use `su -c qh status` or rerun `bash install.sh` |

Module files live in `/data/adb/modules/questhide`; state in `/data/adb/questhide`.
Uninstalling the module calls `qh purge`, which removes only QuestHide's DenyList
entries and deletes its state.
