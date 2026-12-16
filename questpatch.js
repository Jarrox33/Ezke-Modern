/*
 * QuestPatch 2.1.0 - root hiding for Meta Quest apps, loaded with Frida from Termux.
 *
 * Run it through the qp launcher. Target one app process:
 *   qp com.example.game              (spawn fresh, recommended)
 *   qp attach com.example.game       (attach to a running app)
 *
 * Layers:
 *   1. Java hooks: File, PackageManager, Runtime.exec / ProcessBuilder,
 *      SystemProperties, Build, and VPN signals (NetworkCapabilities,
 *      NetworkInfo, NetworkInterface, LinkProperties).
 *   2. Native hooks: libc file calls, readdir, property reads, command probes,
 *      interface enumeration, and /proc file filtering (maps, mounts, status).
 *
 * Limits: Frida is inside the process. It leaves traces (agent mappings on
 * anonymous pages, helper threads, a localhost server) and strong anti-cheat
 * that scans the process or checks server-side / hardware attestation can still
 * detect or block it. Hardware / server-side checks (TEE attestation, Play
 * Integrity servers, Tomahawk cloud verdicts, VPN IP checks) cannot be changed
 * by this script.
 */
'use strict';

(function () {
  var VERSION = '2.1.0';
  var LOG_LIMIT = 80;
  var logCount = 0;

  function log(msg) {
    if (logCount >= LOG_LIMIT) return;
    logCount++;
    try { console.log('[qp] ' + msg); } catch (e) {}
  }

  // ------------------------------------------------------------ path rules
  // Shared by the Java hooks and the native hooks. Pure JS only, so it is safe
  // to call from inside any hooked function.

  var SEG = Object.create(null);
  [
    'su', '.su', 'magisk', '.magisk', 'magiskd', 'magiskhide', 'magiskpolicy',
    'magiskinit', 'magisk32', 'magisk64', 'resetprop', 'supersu', 'superuser',
    'superuser.apk', 'supersu.apk', 'daemonsu', 'sugote', 'supolicy', 'busybox',
    'su-backup', '.ext', 'kernelsu', 'ksud', 'apatch', 'sukisu'
  ].forEach(function (s) { SEG[s] = true; });

  var PREFIX = [
    '/data/adb', '/debug_ramdisk', '/sbin/.magisk', '/su/bin',
    '/system/xbin/su', '/system/sbin/su', '/vendor/xbin/su'
  ];

  var QUICK = /su|magisk|frida|super|busybox|\.ext|debug_ramdisk|adb|kernelsu|ksud|apatch|resetprop|daemonsu|sugote|supolicy/i;
  var FRIDA_PATH = /frida|linjector/i;
  var HIDDEN_PKG = /magisk|superuser|supersu|kingroot|kingo\.root|kernelsu|ksunext|ksud|apatch|sukisu|rootcloak|shamiko|zygisk|riru|frida/i;

  var PROPS = {
    'ro.debuggable': '0',
    'ro.secure': '1',
    'ro.build.tags': 'release-keys',
    'ro.build.type': 'user',
    'ro.boot.verifiedbootstate': 'green',
    'vendor.boot.verifiedbootstate': 'green',
    'ro.boot.flash.locked': '1',
    'ro.boot.vbmeta.device_state': 'locked',
    'vendor.boot.vbmeta.device_state': 'locked',
    'ro.boot.veritymode': 'enforcing',
    'ro.boot.warranty_bit': '0',
    'ro.warranty_bit': '0',
    'ro.adb.secure': '1',
    'service.adb.root': '0',
    'ro.kernel.qemu': '0'
  };

  function hasProp(key) {
    return typeof key === 'string' && Object.prototype.hasOwnProperty.call(PROPS, key);
  }

  function hiddenPath(path) {
    if (path === null || path === undefined) return false;
    var p = String(path);
    if (p.length < 2 || p.length > 4096) return false;
    if (!QUICK.test(p)) return false;
    if (FRIDA_PATH.test(p)) return true;
    if (p.charAt(0) !== '/') p = '/' + p;
    var i;
    for (i = 0; i < PREFIX.length; i++) {
      if (p === PREFIX[i] || p.indexOf(PREFIX[i] + '/') === 0) return true;
    }
    var parts = p.toLowerCase().split('/');
    for (i = 0; i < parts.length; i++) {
      if (SEG[parts[i]] === true) return true;
    }
    return false;
  }

  function isHiddenPkg(name) {
    return typeof name === 'string' && HIDDEN_PKG.test(name);
  }

  // A shell command that looks for root or Frida. Used by Runtime.exec,
  // ProcessBuilder, native system() and popen().
  function isRootCommand(cmd) {
    if (!cmd) return false;
    var s = String(cmd);
    if (s.length > 2048) s = s.slice(0, 2048);
    var tokens = s.split(/[\s;|&()`'\"<>]+/);
    var i, t, low;
    // Shelling out to getprop exposes the real property table. Block every
    // getprop command; normal games read properties through the hooks above.
    for (i = 0; i < tokens.length; i++) {
      low = tokens[i].toLowerCase();
      if (low === 'getprop' || low.slice(-8) === '/getprop') return true;
    }
    if (!QUICK.test(s)) return false;
    for (i = 0; i < tokens.length; i++) {
      t = tokens[i];
      if (!t || t.charAt(0) === '-') continue;
      low = t.toLowerCase();
      if (SEG[low] === true) return true;
      if (FRIDA_PATH.test(low)) return true;
      if (t.indexOf('/') !== -1 && hiddenPath(t)) return true;
    }
    return false;
  }

  // VPN interface names used by Android VPN apps (VpnService -> tunN, WireGuard,
  // OpenVPN, PPP, IPsec, Tailscale and common commercial VPNs).
  var VPN_IFACE_RE = /^(tun|tap|ppp|wg|utun|ipsec|vpn|tailscale|nordlynx|proton|mullvad)[a-z0-9_-]*$/i;

  function isVpnIface(name) {
    if (!name) return false;
    return VPN_IFACE_RE.test(String(name));
  }

  // Names that should not show up in a native directory listing.
  function hiddenDirEntry(name) {
    if (!name) return false;
    var low = String(name).toLowerCase();
    if (SEG[low] === true) return true;
    return FRIDA_PATH.test(low);
  }

  // ----------------------------------------------------------- native layer

  function findExport(name) {
    var i;
    try {
      var libcNames = ['libc.so', 'libc.so.6'];
      for (i = 0; i < libcNames.length; i++) {
        var mod = Process.findModuleByName(libcNames[i]);
        if (mod) {
          var a = mod.findExportByName(name);
          if (a) return a;
        }
      }
    } catch (e) {}
    try {
      if (typeof Module !== 'undefined') {
        if (Module.findGlobalExportByName) {
          var g = Module.findGlobalExportByName(name);
          if (g) return g;
        }
        if (Module.findExportByName) {
          var old = Module.findExportByName(null, name);
          if (old) return old;
        }
      }
    } catch (e) {}
    try {
      var mods = Process.enumerateModules();
      for (i = 0; i < mods.length; i++) {
        var n = mods[i].name;
        if (n.indexOf('libc') === 0 || n.indexOf('libprop') === 0) {
          var p = mods[i].findExportByName(name);
          if (p) return p;
        }
      }
    } catch (e) {}
    return null;
  }

  var errnoFn = null;
  try {
    var errnoAddr = findExport('__errno') || findExport('__errno_location');
    if (errnoAddr) errnoFn = new NativeFunction(errnoAddr, 'pointer', []);
  } catch (e) {}

  function setErrno(value) {
    if (!errnoFn) return;
    try { errnoFn().writeS32(value); } catch (e) {}
  }

  // Calls into libc from inside a hook set this counter so nested hooks skip
  // their work. Frida runs JS callbacks one at a time, so a plain counter is safe.
  var nativeBusy = 0;

  function nativeFn(sym, ret, args) {
    var addr = findExport(sym);
    if (!addr) return null;
    try { return new NativeFunction(addr, ret, args); } catch (e) { return null; }
  }

  var nOpen = nativeFn('open', 'int', ['pointer', 'int', 'int']);
  var nRead = nativeFn('read', 'long', ['int', 'pointer', 'ulong']);
  var nWrite = nativeFn('write', 'long', ['int', 'pointer', 'ulong']);
  var nClose = nativeFn('close', 'int', ['int']);
  var nLseek = nativeFn('lseek', 'long', ['int', 'long', 'int']);
  var nMemfd = nativeFn('memfd_create', 'int', ['pointer', 'uint']);
  var nPipe = nativeFn('pipe', 'int', ['pointer']);
  var nFdopen = nativeFn('fdopen', 'pointer', ['int', 'pointer']);
  var nFclose = nativeFn('fclose', 'int', ['pointer']);

  // Rename Frida's own helper threads before any hook is attached. Simple
  // checks look for thread names such as "gum-js-loop", "gmain" or "gdbus".
  function stealthThreadNames() {
    var openAddr = findExport('open');
    var readAddr = findExport('read');
    var writeAddr = findExport('write');
    var closeAddr = findExport('close');
    if (!openAddr || !readAddr || !writeAddr || !closeAddr) return 0;
    var openFn = new NativeFunction(openAddr, 'int', ['pointer', 'int', 'int']);
    var readFn = new NativeFunction(readAddr, 'long', ['int', 'pointer', 'ulong']);
    var writeFn = new NativeFunction(writeAddr, 'long', ['int', 'pointer', 'ulong']);
    var closeFn = new NativeFunction(closeAddr, 'int', ['int']);
    var threads = Process.enumerateThreads();
    var renamed = 0;
    var seq = 0;
    for (var i = 0; i < threads.length; i++) {
      try {
        var tid = threads[i].id;
        var commPath = '/proc/self/task/' + tid + '/comm';
        var rfd = openFn(Memory.allocUtf8String(commPath), 0, 0);
        if (rfd < 0) continue;
        var buf = Memory.alloc(64);
        var n = readFn(rfd, buf, 63);
        closeFn(rfd);
        if (n <= 0) continue;
        var name = buf.readUtf8String(Number(n)).replace(/\s+$/, '');
        if (!/frida|gum-js|gmain|gdbus|linjector|pool-frida/i.test(name)) continue;
        var wfd = openFn(Memory.allocUtf8String(commPath), 1, 0);
        if (wfd < 0) continue;
        var fake = 'Binder:1_' + (++seq);
        writeFn(wfd, Memory.allocUtf8String(fake), fake.length);
        closeFn(wfd);
        renamed++;
      } catch (e) {}
    }
    if (renamed > 0) log('renamed ' + renamed + ' helper thread(s)');
    return renamed;
  }

  var ENOENT = 2;
  var hiddenEvents = 0;

  function noteHidden(what, detail) {
    hiddenEvents++;
    if (hiddenEvents <= 10) log('hid ' + what + ' -> ' + detail);
    else if (hiddenEvents === 11) log('more hidden hits follow silently');
  }

  // Some categories (proc files, VPN) always deserve one log line, even after
  // the first 10 hidden hits have used up noteHidden's budget.
  var onceLogged = Object.create(null);
  function noteOnce(what, detail) {
    if (onceLogged[what] === true) return;
    onceLogged[what] = true;
    log('hid ' + what + ' -> ' + detail);
  }

  var installedHooks = [];
  var skippedHooks = [];

  function finishHidden(retval, kind, ctx) {
    try { ctx.errno = ENOENT; } catch (e) {}
    setErrno(ENOENT);
    try {
      if (kind === 'ptr') retval.replace(ptr(0));
      else retval.replace(-1);
    } catch (e) {}
  }

  // ---------------------------------------------------- /proc file filtering
  // Some anti-cheat SDKs parse /proc/self/maps, /proc/self/mounts and
  // /proc/self/status themselves. Those reads go through libc open/fopen, so
  // we serve a filtered copy from an anonymous memory file.

  var MAPS_BAD = /frida|gum-js|linjector|questpatch|magisk|shamiko|zygisk|riru|kernelsu|ksud|apatch|supersu|superuser|\.ext|busybox|\/data\/adb/i;
  var MOUNTS_BAD = /magisk|magiskd|magiskhide|shamiko|zygisk|riru|kernelsu|ksud|apatch|supersu|superuser|frida|questpatch|\/data\/adb|debug_ramdisk/i;

  function procKind(path) {
    if (!path || path.length < 14 || path.indexOf('/proc/') !== 0) return null;
    var rest = path.slice(6);
    var slash = rest.indexOf('/');
    if (slash < 1) return null;
    var who = rest.slice(0, slash);
    if (who !== 'self' && who !== 'thread-self' && who !== String(Process.id)) return null;
    var rel = rest.slice(slash + 1);
    if (rel === 'maps' || rel === 'smaps' || rel === 'smaps_rollup') return 'maps';
    if (rel === 'mounts' || rel === 'mountinfo') return 'mounts';
    if (rel === 'status') return 'status';
    if (rel === 'net/dev' || rel === 'net/route' || rel === 'net/if_inet6' || rel === 'net/ipv6_route') return 'net';
    return null;
  }

  function netLineHidden(line) {
    var trimmed = line.replace(/^\s+/, '');
    if (!trimmed) return false;
    var first = trimmed.split(/[\s:]+/)[0];
    if (isVpnIface(first)) return true;
    var toks = trimmed.split(/\s+/);
    if (toks.length > 1 && isVpnIface(toks[toks.length - 1])) return true;
    return false;
  }

  function sanitizeProc(kind, text) {
    var removed = 0;
    var i;
    if (kind === 'status') {
      var out = text.replace(/TracerPid:\s*\d+/g, function () {
        removed++;
        return 'TracerPid:\t0';
      });
      return { text: out, removed: removed };
    }
    var lines = text.split('\n');
    var kept = [];
    for (i = 0; i < lines.length; i++) {
      var line = lines[i];
      var bad = false;
      if (kind === 'maps') bad = MAPS_BAD.test(line);
      else if (kind === 'mounts') bad = MOUNTS_BAD.test(line);
      else if (kind === 'net') bad = netLineHidden(line);
      if (bad) removed++;
      else kept.push(line);
    }
    return { text: kept.join('\n'), removed: removed };
  }

  function readOrigFile(path) {
    if (!nOpen || !nRead || !nClose) return null;
    var fd = -1;
    nativeBusy++;
    try {
      fd = nOpen(Memory.allocUtf8String(path), 0, 0);
      if (fd < 0) return null;
      var chunks = [];
      var buf = Memory.alloc(16384);
      var maxChunks = 512;
      for (var i = 0; i < maxChunks; i++) {
        var n = Number(nRead(fd, buf, 16384));
        if (n <= 0) break;
        chunks.push(buf.readUtf8String(n));
        if (n < 16384) break;
        if (i === maxChunks - 1) return null;
      }
      return chunks.join('');
    } catch (e) {
      return null;
    } finally {
      if (fd >= 0) { try { nClose(fd); } catch (e2) {} }
      nativeBusy--;
    }
  }

  function utf8Len(s) {
    var n = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) n += 1;
      else if (c < 0x800) n += 2;
      else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) { n += 4; i++; }
      else n += 3;
    }
    return n;
  }

  // Write text to an anonymous memory file (regular file, seekable) or, on
  // old libc builds without memfd_create, to a pipe.
  function makeFakeFd(text) {
    if (!nWrite || !nClose) return -1;
    var len = utf8Len(text);
    if (len <= 0) return -1;
    var fd = -1;
    nativeBusy++;
    try {
      if (nMemfd) fd = nMemfd(Memory.allocUtf8String('qp'), 0);
      // A blocking pipe write would hang when the text is larger than the
      // pipe buffer, so only small files use the pipe fallback.
      if (fd < 0 && nPipe && len <= 49152) {
        var pfd = Memory.alloc(8);
        if (nPipe(pfd) === 0) {
          var wfd = pfd.readInt();
          var rfd = pfd.add(4).readInt();
          var pbuf = Memory.allocUtf8String(text);
          var poff = 0;
          while (poff < len) {
            var pw = Number(nWrite(wfd, pbuf.add(poff), len - poff));
            if (pw <= 0) break;
            poff += pw;
          }
          try { nClose(wfd); } catch (e) {}
          if (poff === len) return rfd;
          try { nClose(rfd); } catch (e) {}
          return -1;
        }
      }
      if (fd < 0) return -1;
      var buf = Memory.allocUtf8String(text);
      var off = 0;
      while (off < len) {
        var w = Number(nWrite(fd, buf.add(off), len - off));
        if (w <= 0) break;
        off += w;
      }
      if (off !== len) { try { nClose(fd); } catch (e) {} return -1; }
      if (nLseek) nLseek(fd, 0, 0);
      return fd;
    } catch (e) {
      if (fd >= 0) { try { nClose(fd); } catch (e2) {} }
      return -1;
    } finally {
      nativeBusy--;
    }
  }

  function makeProcFd(path) {
    if (!nOpen || !nRead || !nClose) return null;
    var kind = procKind(path);
    if (!kind) return null;
    var text = readOrigFile(path);
    if (text === null) return null;
    var res = sanitizeProc(kind, text);
    if (res.removed <= 0) return null;
    var fd = makeFakeFd(res.text);
    if (fd < 0) return null;
    return { fd: fd, kind: kind, removed: res.removed };
  }

  function openProcFake(path) {
    var info = makeProcFd(path);
    if (!info) return -1;
    noteOnce('proc ' + info.kind, info.removed + ' line(s) hidden');
    return info.fd;
  }

  function makeProcFile(path, modePtr) {
    if (!nFdopen) return null;
    var info = makeProcFd(path);
    if (!info) return null;
    nativeBusy++;
    try {
      var fp = nFdopen(info.fd, modePtr);
      if (fp.isNull()) {
        try { if (nClose) nClose(info.fd); } catch (e) {}
        return null;
      }
      noteOnce('proc ' + info.kind, info.removed + ' line(s) hidden');
      return fp;
    } catch (e) {
      try { if (nClose) nClose(info.fd); } catch (e2) {}
      return null;
    } finally {
      nativeBusy--;
    }
  }

  // ------------------------------------------------------------- attach

  // Join an exec argv vector so execve/execv/execvp can check the command,
  // not only the program path.
  function argvText(argv) {
    if (!argv || argv.isNull()) return null;
    var parts = [];
    try {
      for (var i = 0; i < 64; i++) {
        var sp = argv.add(i * Process.pointerSize).readPointer();
        if (sp.isNull()) break;
        var s = sp.readUtf8String();
        if (s !== null) parts.push(s);
      }
    } catch (e) { return null; }
    return parts.join(' ');
  }

  // execve() replaces the process on success, so onLeave never runs. Point the
  // path argument at a missing file in onEnter so the call fails with ENOENT.
  var execBlockPath = null;
  function blockExecInPlace(args) {
    try {
      if (execBlockPath === null) execBlockPath = Memory.allocUtf8String('/nonexistent/questpatch');
      args[0] = execBlockPath;
    } catch (e) {}
  }

  function attachPathHook(sym, argIndex, kind, flagsIndex) {
    var addr = findExport(sym);
    if (!addr) { skippedHooks.push(sym); return false; }
    var isFopen = (sym === 'fopen' || sym === 'fopen64');
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.qp_hide = false;
          this.qp_skip = nativeBusy > 0;
          this.qp_fakefd = -1;
          this.qp_fakefile = null;
          if (this.qp_skip) return;
          try {
            var p = args[argIndex];
            if (p.isNull()) return;
            var s = p.readUtf8String();
            if (s === null) return;
            var isExec = (sym === 'execve' || sym === 'execv' || sym === 'execvp');
            if (hiddenPath(s)) {
              this.qp_hide = true;
              noteHidden(sym, s);
              if (isExec) blockExecInPlace(args);
              return;
            }
            if (isExec) {
              var cmd = argvText(args[1]);
              if (cmd !== null && isRootCommand(cmd)) {
                this.qp_hide = true;
                noteHidden(sym + ' argv', cmd);
                blockExecInPlace(args);
                return;
              }
            }
            if (isFopen) {
              var mp = args[1];
              if (!mp.isNull()) {
                var mode = mp.readUtf8String();
                if (mode !== null && mode.charAt(0) === 'r' && mode.indexOf('+') === -1) {
                  this.qp_fakefile = makeProcFile(s, mp);
                }
              }
            } else if (flagsIndex !== undefined) {
              var fl = args[flagsIndex].toInt32();
              if ((fl & 3) === 0) {
                this.qp_fakefd = openProcFake(s);
              }
            }
          } catch (e) {}
        },
        onLeave: function (retval) {
          if (this.qp_skip) return;
          if (this.qp_hide === true) {
            finishHidden(retval, kind, this);
            return;
          }
          if (this.qp_fakefile !== null) {
            nativeBusy++;
            try {
              if (nFclose && !retval.isNull()) nFclose(retval);
            } catch (e) {}
            finally { nativeBusy--; }
            try { retval.replace(this.qp_fakefile); } catch (e) {}
            return;
          }
          if (this.qp_fakefd >= 0) {
            nativeBusy++;
            try {
              var realfd = retval.toInt32();
              if (realfd >= 0 && nClose) nClose(realfd);
            } catch (e) {}
            finally { nativeBusy--; }
            try { retval.replace(this.qp_fakefd); } catch (e) {}
          }
        }
      });
      installedHooks.push(sym);
      return true;
    } catch (e) {
      skippedHooks.push(sym);
      return false;
    }
  }

  function attachPropGetHook() {
    var sym = '__system_property_get';
    var addr = findExport(sym);
    if (!addr) { skippedHooks.push(sym); return false; }
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.qp_skip = nativeBusy > 0;
          this.qp_prop = null;
          this.qp_out = null;
          if (this.qp_skip) return;
          try {
            if (args[0].isNull() || args[1].isNull()) return;
            var name = args[0].readUtf8String();
            if (name !== null && hasProp(name)) {
              this.qp_prop = PROPS[name];
              this.qp_out = args[1];
              noteHidden('getprop', name + '=' + this.qp_prop);
            }
          } catch (e) { this.qp_prop = null; }
        },
        onLeave: function (retval) {
          if (this.qp_skip) return;
          // Write after the original call: it has just filled the buffer with
          // the real value.
          if (this.qp_prop === null || this.qp_out === null) return;
          try {
            this.qp_out.writeUtf8String(this.qp_prop);
            retval.replace(this.qp_prop.length);
          } catch (e) {}
        }
      });
      installedHooks.push(sym);
      return true;
    } catch (e) {
      skippedHooks.push(sym);
      return false;
    }
  }

  // prop_info pointers for spoofed properties, keyed by pointer string.
  var propAddrMap = Object.create(null);

  function buildPropAddrMap() {
    var out = Object.create(null);
    var findFn = nativeFn('__system_property_find', 'pointer', ['pointer']);
    if (!findFn) return out;
    nativeBusy++;
    try {
      for (var k in PROPS) {
        if (!Object.prototype.hasOwnProperty.call(PROPS, k)) continue;
        try {
          var pi = findFn(Memory.allocUtf8String(k));
          if (!pi.isNull()) out[pi.toString()] = { key: k, value: PROPS[k] };
        } catch (e) {}
      }
    } finally {
      nativeBusy--;
    }
    return out;
  }

  // int __system_property_read(const prop_info* pi, char* name, char* value)
  function attachPropReadHook() {
    var sym = '__system_property_read';
    var addr = findExport(sym);
    if (!addr) { skippedHooks.push(sym); return false; }
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.qp_skip = nativeBusy > 0;
          this.qp_prop = null;
          if (this.qp_skip) return;
          try {
            if (args[0].isNull()) return;
            var hit = propAddrMap[args[0].toString()];
            if (!hit) return;
            this.qp_prop = hit;
            this.qp_nameOut = args[1];
            this.qp_valOut = args[2];
            noteHidden('getprop', hit.key + '=' + hit.value);
          } catch (e) { this.qp_prop = null; }
        },
        onLeave: function (retval) {
          if (this.qp_skip || this.qp_prop === null) return;
          try {
            if (!this.qp_nameOut.isNull()) this.qp_nameOut.writeUtf8String(this.qp_prop.key);
            if (!this.qp_valOut.isNull()) this.qp_valOut.writeUtf8String(this.qp_prop.value);
            retval.replace(this.qp_prop.value.length);
          } catch (e) {}
        }
      });
      installedHooks.push(sym);
      return true;
    } catch (e) {
      skippedHooks.push(sym);
      return false;
    }
  }

  // void __system_property_read_callback(const prop_info* pi, void (*cb)(void*, const char*, const char*, uint32_t), void* cookie)
  function attachPropReadCallbackHook() {
    var sym = '__system_property_read_callback';
    var addr = findExport(sym);
    if (!addr) { skippedHooks.push(sym); return false; }
    var serialFn = nativeFn('__system_property_serial', 'uint', ['pointer']);
    // Swap the app callback for a no-op while the original runs, so the app
    // callback is called once, with the fake value, from onLeave. If args cannot
    // be changed on this Frida build, the app callback runs twice and the fake
    // value still wins because it is written last.
    var noopCb = null;
    try { noopCb = new NativeCallback(function () {}, 'void', ['pointer', 'pointer', 'pointer', 'uint']); } catch (e) {}
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.qp_skip = nativeBusy > 0;
          this.qp_prop = null;
          if (this.qp_skip) return;
          try {
            if (args[0].isNull() || args[1].isNull()) return;
            var hit = propAddrMap[args[0].toString()];
            if (!hit) return;
            this.qp_prop = hit;
            this.qp_cb = args[1];
            this.qp_cookie = args[2];
            this.qp_serial = 1;
            if (serialFn) {
              nativeBusy++;
              try { this.qp_serial = serialFn(args[0]); } catch (e) {}
              finally { nativeBusy--; }
            }
            if (noopCb) {
              try { args[1] = noopCb; } catch (e) {}
            }
            noteHidden('getprop', hit.key + '=' + hit.value);
          } catch (e) { this.qp_prop = null; }
        },
        onLeave: function () {
          if (this.qp_skip || this.qp_prop === null) return;
          try {
            var cb = new NativeFunction(this.qp_cb, 'void', ['pointer', 'pointer', 'pointer', 'uint']);
            var namePtr = Memory.allocUtf8String(this.qp_prop.key);
            var valPtr = Memory.allocUtf8String(this.qp_prop.value);
            cb(this.qp_cookie, namePtr, valPtr, this.qp_serial);
          } catch (e) {}
        }
      });
      installedHooks.push(sym);
      return true;
    } catch (e) {
      skippedHooks.push(sym);
      return false;
    }
  }

  function attachCmdHook(sym, returnsPointer) {
    var addr = findExport(sym);
    if (!addr) { skippedHooks.push(sym); return false; }
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.qp_skip = nativeBusy > 0;
          this.qp_block = false;
          if (this.qp_skip) return;
          try {
            if (args[0].isNull()) return;
            var s = args[0].readUtf8String();
            if (s !== null && isRootCommand(s)) {
              this.qp_block = true;
              noteHidden('block ' + sym, s);
            }
          } catch (e) {}
        },
        onLeave: function (retval) {
          if (this.qp_skip || this.qp_block !== true) return;
          if (returnsPointer) {
            try { retval.replace(ptr(0)); } catch (e) {}
            try { this.errno = ENOENT; } catch (e) {}
            setErrno(ENOENT);
          } else {
            // system() returns a waitpid status, not an exit code. Exit code
            // 127 (command not found) is 127 << 8 in wait status form.
            try { retval.replace(127 << 8); } catch (e) {}
          }
        }
      });
      installedHooks.push(sym);
      return true;
    } catch (e) {
      skippedHooks.push(sym);
      return false;
    }
  }

  // readdir / readdir64: skip directory entries named su, magisk, frida, ...
  function attachReaddirHook(sym) {
    var addr = findExport(sym);
    if (!addr) { skippedHooks.push(sym); return false; }
    if (Process.pointerSize !== 8) return false;
    try {
      var origReaddir = new NativeFunction(addr, 'pointer', ['pointer']);
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.qp_skip = nativeBusy > 0;
          this.qp_dirp = args[0];
        },
        onLeave: function (retval) {
          if (this.qp_skip) return;
          try {
            var cur = retval;
            var guard = 0;
            while (!cur.isNull() && guard < 256) {
              guard++;
              var name = cur.add(19).readUtf8String();
              if (name === null || !hiddenDirEntry(name)) break;
              noteHidden('readdir', name);
              nativeBusy++;
              try { cur = origReaddir(this.qp_dirp); }
              finally { nativeBusy--; }
            }
            if (!cur.equals(retval)) {
              try { retval.replace(cur); } catch (e) {}
            }
          } catch (e) {}
        }
      });
      installedHooks.push(sym);
      return true;
    } catch (e) {
      skippedHooks.push(sym);
      return false;
    }
  }

  // getifaddrs: remove VPN tunnel interfaces from the linked list.
  function attachGetifaddrsHook() {
    var sym = 'getifaddrs';
    var addr = findExport(sym);
    if (!addr) { skippedHooks.push(sym); return false; }
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this.qp_skip = nativeBusy > 0;
          this.qp_out = args[0];
        },
        onLeave: function (retval) {
          if (this.qp_skip) return;
          if (retval.toInt32() !== 0) return;
          try {
            if (this.qp_out.isNull()) return;
            var psize = Process.pointerSize;
            var cur = this.qp_out.readPointer();
            var prev = ptr(0);
            var removed = 0;
            while (!cur.isNull()) {
              var next = cur.readPointer();
              var namePtr = cur.add(psize).readPointer();
              var name = namePtr.isNull() ? '' : namePtr.readUtf8String();
              if (name !== null && isVpnIface(name)) {
                if (prev.isNull()) this.qp_out.writePointer(next);
                else prev.writePointer(next);
                removed++;
              } else {
                prev = cur;
              }
              cur = next;
            }
            if (removed > 0) noteOnce('vpn iface native', removed + ' interface(s) hidden');
          } catch (e) {}
        }
      });
      installedHooks.push(sym);
      return true;
    } catch (e) {
      skippedHooks.push(sym);
      return false;
    }
  }

  function installNativeHooks() {
    if (typeof Interceptor === 'undefined' || typeof Process === 'undefined' || !Process.findModuleByName) return;
    var i;
    // int-returning calls: [symbol, path argument index, flags argument index]
    // flags index is set only for open-like calls that can leak /proc files.
    var intHooks = [
      ['access', 0], ['faccessat', 1],
      ['stat', 0], ['lstat', 0], ['stat64', 0], ['lstat64', 0],
      ['fstatat', 1], ['fstatat64', 1], ['statx', 1],
      ['__xstat', 1], ['__lxstat', 1], ['__xstat64', 1], ['__lxstat64', 1],
      ['open', 0, 1], ['open64', 0, 1], ['openat', 1, 2], ['openat64', 1, 2],
      ['__open_2', 0, 1], ['__openat_2', 1, 2],
      ['execve', 0], ['execv', 0], ['execvp', 0]
    ];
    // pointer-returning calls
    var ptrHooks = [
      ['fopen', 0], ['fopen64', 0], ['opendir', 0], ['realpath', 0]
    ];
    // ssize_t-returning calls
    var ssizeHooks = [
      ['readlink', 0], ['readlinkat', 1]
    ];
    for (i = 0; i < intHooks.length; i++) {
      attachPathHook(intHooks[i][0], intHooks[i][1], 'int', intHooks[i][2]);
    }
    for (i = 0; i < ptrHooks.length; i++) attachPathHook(ptrHooks[i][0], ptrHooks[i][1], 'ptr');
    for (i = 0; i < ssizeHooks.length; i++) attachPathHook(ssizeHooks[i][0], ssizeHooks[i][1], 'ssize');
    propAddrMap = buildPropAddrMap();
    attachPropGetHook();
    attachPropReadHook();
    attachPropReadCallbackHook();
    attachCmdHook('system', false);
    attachCmdHook('popen', true);
    attachGetifaddrsHook();
    attachReaddirHook('readdir');
    attachReaddirHook('readdir64');
  }

  // ------------------------------------------------------------- Java layer

  function callOrig(method, self, args) {
    // Forward to the captured original wrapper from inside its replacement.
    return Function.prototype.apply.call(
      method.call, method, [self].concat(Array.prototype.slice.call(args))
    );
  }

  function argPkg(a) {
    if (typeof a === 'string') return a;
    try {
      if (a && typeof a.getPackageName === 'function') return String(a.getPackageName());
      if (a && a.packageName) return String(a.packageName);
    } catch (e) {}
    return null;
  }

  function cmdText(args) {
    try {
      var out = [];
      for (var i = 0; i < args.length; i++) {
        var a = args[i];
        if (typeof a === 'string') {
          out.push(a);
        } else if (a && typeof a.length === 'number') {
          for (var j = 0; j < a.length; j++) out.push(String(a[j]));
        }
      }
      return out.join(' ');
    } catch (e) {
      return '';
    }
  }

  var javaState = { installed: 0, skipped: [] };

  function installJavaHooks() {
    var File = null;
    try { File = Java.use('java.io.File'); } catch (e) { javaState.skipped.push('File'); }
    if (File) {
      // Leaf checks on root / Frida paths say "not there".
      ['exists', 'isFile', 'isDirectory', 'canRead', 'canExecute'].forEach(function (name) {
        try {
          var orig = File[name];
          if (!orig) return;
          File[name].implementation = function () {
            var p = null;
            try { p = this.getPath(); } catch (e) {}
            if (hiddenPath(p)) return false;
            return orig.call(this);
          };
          javaState.installed++;
        } catch (e) { javaState.skipped.push('File.' + name); }
      });
      // Directory listings drop root / Frida entries.
      try {
        var listOrig = File.list.overload();
        listOrig.implementation = function () {
          var r = callOrig(listOrig, this, arguments);
          if (r === null) return r;
          try {
            var dir = '';
            try { dir = String(this.getPath()); } catch (e) {}
            var out = [];
            for (var i = 0; i < r.length; i++) {
              var n = String(r[i]);
              if (!hiddenPath(n) && !hiddenPath(dir + '/' + n)) out.push(n);
            }
            return Java.array('java.lang.String', out);
          } catch (e) { return r; }
        };
        javaState.installed++;
      } catch (e) { javaState.skipped.push('File.list'); }
      try {
        var lfOrig = File.listFiles.overload();
        lfOrig.implementation = function () {
          var r = callOrig(lfOrig, this, arguments);
          if (r === null) return r;
          try {
            var dir2 = '';
            try { dir2 = String(this.getPath()); } catch (e) {}
            var out2 = [];
            for (var i = 0; i < r.length; i++) {
              var f = r[i];
              var n = '';
              try { n = String(f.getName()); } catch (e) {}
              if (!hiddenPath(n) && !hiddenPath(dir2 + '/' + n)) out2.push(f);
            }
            return Java.array('java.io.File', out2);
          } catch (e) { return r; }
        };
        javaState.installed++;
      } catch (e) { javaState.skipped.push('File.listFiles'); }
    }

    // PackageManager: root manager packages look uninstalled.
    var PM = null;
    try { PM = Java.use('android.app.ApplicationPackageManager'); } catch (e) { javaState.skipped.push('PackageManager'); }
    if (PM) {
      var NameNotFound = null;
      try { NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException'); } catch (e) {}

      var hookSingle = function (name) {
        try {
          var method = PM[name];
          if (!method || !method.overloads) return;
          method.overloads.forEach(function (ov) {
            ov.implementation = function () {
              var pkg = argPkg(arguments[0]);
              if (isHiddenPkg(pkg) && NameNotFound) throw NameNotFound.$new(pkg);
              return callOrig(ov, this, arguments);
            };
          });
          javaState.installed++;
        } catch (e) { javaState.skipped.push('PM.' + name); }
      };

      function itemPkg(item) {
        try {
          if (item === null || item === undefined) return null;
          if (item.packageName) return String(item.packageName);
          if (item.activityInfo && item.activityInfo.packageName) return String(item.activityInfo.packageName);
          if (item.serviceInfo && item.serviceInfo.packageName) return String(item.serviceInfo.packageName);
          if (item.applicationInfo && item.applicationInfo.packageName) return String(item.applicationInfo.packageName);
          if (typeof item.getPackageName === 'function') return String(item.getPackageName());
        } catch (e) {}
        return null;
      }

      var hookList = function (name) {
        try {
          var method = PM[name];
          if (!method || !method.overloads) return;
          method.overloads.forEach(function (ov) {
            ov.implementation = function () {
              var result = callOrig(ov, this, arguments);
              if (!result) return result;
              try {
                var List = Java.use('java.util.List');
                var removeAt = List.remove.overload('int');
                for (var i = result.size() - 1; i >= 0; i--) {
                  if (isHiddenPkg(itemPkg(result.get(i)))) removeAt.call(result, i);
                }
              } catch (e) {}
              return result;
            };
          });
          javaState.installed++;
        } catch (e) { javaState.skipped.push('PM.' + name); }
      };

      ['getPackageInfo', 'getPackageInfoAsUser', 'getApplicationInfo', 'getApplicationInfoAsUser']
        .forEach(hookSingle);
      ['getInstalledPackages', 'getInstalledPackagesAsUser', 'getInstalledApplications',
       'getInstalledApplicationsAsUser', 'queryIntentActivities', 'queryIntentServices',
       'queryBroadcastReceivers', 'queryIntentContentProviders'].forEach(hookList);
    }

    // System properties: root-check properties report production values.
    try {
      var SP = Java.use('android.os.SystemProperties');
      ['get', 'getInt', 'getLong', 'getBoolean'].forEach(function (mname) {
        try {
          var method = SP[mname];
          if (!method || !method.overloads) return;
          method.overloads.forEach(function (ov) {
            ov.implementation = function () {
              try {
                if (arguments.length > 0) {
                  var key = String(arguments[0]);
                  if (hasProp(key)) {
                    var v = PROPS[key];
                    if (mname === 'getBoolean') return v === '1' || v === 'true';
                    if (mname === 'getInt' || mname === 'getLong') return parseInt(v, 10) || 0;
                    return v;
                  }
                }
              } catch (e) {}
              return callOrig(ov, this, arguments);
            };
          });
          javaState.installed++;
        } catch (e) { javaState.skipped.push('SystemProperties.' + mname); }
      });
    } catch (e) { javaState.skipped.push('SystemProperties'); }

    // Build constants read by some root checks.
    try {
      var Build = Java.use('android.os.Build');
      try { Build.TAGS.value = 'release-keys'; } catch (e) {}
      try { Build.TYPE.value = 'user'; } catch (e) {}
    } catch (e) {}

    // Runtime.exec / ProcessBuilder: root probes fail as "no such program".
    var IOException = null;
    try { IOException = Java.use('java.io.IOException'); } catch (e) { javaState.skipped.push('IOException'); }
    if (IOException) {
      try {
        var Runtime = Java.use('java.lang.Runtime');
        Runtime.exec.overloads.forEach(function (ov) {
          ov.implementation = function () {
            if (isRootCommand(cmdText(arguments))) {
              throw IOException.$new('Cannot run program: No such file or directory');
            }
            return callOrig(ov, this, arguments);
          };
        });
        javaState.installed++;
      } catch (e) { javaState.skipped.push('Runtime.exec'); }

      try {
        var PB = Java.use('java.lang.ProcessBuilder');
        var startOrig = PB.start;
        PB.start.implementation = function () {
          var text = '';
          try {
            var cmd = this.command();
            var parts = [];
            for (var i = 0; i < cmd.size(); i++) parts.push(String(cmd.get(i)));
            text = parts.join(' ');
          } catch (e) {}
          if (isRootCommand(text)) {
            throw IOException.$new('Cannot run program: No such file or directory');
          }
          return startOrig.call(this);
        };
        javaState.installed++;
      } catch (e) { javaState.skipped.push('ProcessBuilder.start'); }
    }

    // VPN signals. Some games (for example Animal Company) block or kick when
    // they see a VPN. Report "no VPN transport" and hide tunnel interfaces.
    // This does not change routing: traffic still uses the VPN if one is on.
    try {
      var NC = Java.use('android.net.NetworkCapabilities');
      try {
        var ncTransport = NC.hasTransport.overload('int');
        ncTransport.implementation = function (type) {
          if (Number(type) === 4) {
            noteOnce('vpn transport', 'hasTransport(VPN) -> false');
            return false;
          }
          return callOrig(ncTransport, this, arguments);
        };
        javaState.installed++;
      } catch (e) {}
      try {
        var ncCap = NC.hasCapability.overload('int');
        ncCap.implementation = function (cap) {
          if (Number(cap) === 15) {
            noteOnce('vpn capability', 'hasCapability(NOT_VPN) -> true');
            return true;
          }
          return callOrig(ncCap, this, arguments);
        };
        javaState.installed++;
      } catch (e) {}
    } catch (e) {}

    try {
      var NI = Java.use('android.net.NetworkInfo');
      try {
        var niType = NI.getType.overload();
        niType.implementation = function () {
          var t = niType.call(this);
          if (Number(t) === 17) {
            noteOnce('vpn type', 'NetworkInfo type VPN -> WIFI');
            return 1;
          }
          return t;
        };
        javaState.installed++;
      } catch (e) {}
      try {
        var niName = NI.getTypeName.overload();
        niName.implementation = function () {
          var t = niName.call(this);
          try {
            if (String(t).toLowerCase() === 'vpn') {
              noteOnce('vpn name', 'NetworkInfo name VPN -> WIFI');
              return Java.use('java.lang.String').$new('WIFI');
            }
          } catch (e2) {}
          return t;
        };
        javaState.installed++;
      } catch (e) {}
    } catch (e) {}

    try {
      var JNIF = Java.use('java.net.NetworkInterface');
      var SockEx = null;
      try { SockEx = Java.use('java.net.SocketException'); } catch (e) {}
      try {
        var gni = JNIF.getNetworkInterfaces.overload();
        gni.implementation = function () {
          var en = callOrig(gni, this, arguments);
          try {
            var ArrayList = Java.use('java.util.ArrayList');
            var Collections = Java.use('java.util.Collections');
            var list = ArrayList.$new();
            var hiddenCount = 0;
            while (en.hasMoreElements()) {
              var ni = en.nextElement();
              var nm = '';
              try { nm = String(ni.getName()); } catch (e2) {}
              if (isVpnIface(nm)) { hiddenCount++; continue; }
              list.add(ni);
            }
            if (hiddenCount > 0) noteOnce('vpn iface java', hiddenCount + ' interface(s) hidden');
            return Collections.enumeration(list);
          } catch (e2) {
            return en;
          }
        };
        javaState.installed++;
      } catch (e) {}
      try {
        var gbn = JNIF.getByName.overload('java.lang.String');
        gbn.implementation = function (name) {
          var nm = '';
          try { nm = String(name); } catch (e2) {}
          if (isVpnIface(nm)) {
            noteOnce('vpn iface java', nm + ' hidden');
            if (SockEx) throw SockEx.$new('No such interface: ' + nm);
            return null;
          }
          return callOrig(gbn, this, arguments);
        };
        javaState.installed++;
      } catch (e) {}
    } catch (e) {}

    try {
      var LP = Java.use('android.net.LinkProperties');
      var lpName = LP.getInterfaceName.overload();
      lpName.implementation = function () {
        var n = lpName.call(this);
        try {
          var nm = String(n);
          if (isVpnIface(nm)) {
            noteOnce('vpn link', nm + ' hidden (LinkProperties)');
            return Java.use('java.lang.String').$new('wlan0');
          }
        } catch (e2) {}
        return n;
      };
      javaState.installed++;
    } catch (e) {}

    log('java hooks: ' + javaState.installed + ' active' +
      (javaState.skipped.length ? ' (skipped: ' + javaState.skipped.join(', ') + ')' : ''));
  }

  function startJavaHooks() {
    // With frida-tools 14+ (Frida 17+) the CLI loads the Java bridge on demand
    // when this script touches the Java global.
    if (typeof Java === 'undefined') {
      log('Java bridge not loaded: native hooks only');
      return;
    }
    var installed = false;
    function install() {
      if (installed) return;
      installed = true;
      try {
        // In an app process Java.perform also queues the callback until the
        // app class loader is ready, so early Java checks stay covered.
        Java.perform(function () {
          try {
            installJavaHooks();
          } catch (e) {
            log('Java hooks failed: ' + e.message);
          }
        });
      } catch (e) {
        installed = false;
        throw e;
      }
    }
    try {
      install();
      return;
    } catch (e) {
      // VM not visible yet (early spawn phase): retry until it is.
    }
    var tries = 0;
    var timer = setInterval(function () {
      tries++;
      var ready = false;
      try { ready = Java.available; } catch (e) {}
      if (ready) {
        clearInterval(timer);
        try {
          install();
        } catch (e) {
          log('Java.perform failed: ' + e.message);
        }
      } else if (tries > 1200) {
        clearInterval(timer);
        log('Java VM not detected: native hooks only');
      }
    }, 25);
  }

  // ------------------------------------------------------------------ start

  // Log anti-cheat native libraries when they are loaded. This is diagnostic
  // only; it tells us whether Tomahawk/BattlEye/EAC have their own .so here.
  var lastAcHits = '';
  function logAntiCheatModules() {
    try {
      var mods = Process.enumerateModules();
      var hits = [];
      for (var i = 0; i < mods.length; i++) {
        if (/tomahawk|anti[-_ ]?cheat|battleye|easyanti/i.test(mods[i].name)) hits.push(mods[i].name);
      }
      var s = hits.join(', ');
      if (s && s !== lastAcHits) {
        lastAcHits = s;
        log('anti-cheat modules: ' + s);
      }
    } catch (e) {}
  }

  function main() {
    log('QuestPatch ' + VERSION + ' pid ' + Process.id + ' (' + Process.arch + ')');
    try { stealthThreadNames(); } catch (e) { log('thread rename skipped: ' + e.message); }
    try { installNativeHooks(); } catch (e) { log('native hooks failed: ' + e.message); }
    log('native hooks: ' + installedHooks.length + ' active' +
      (skippedHooks.length ? ' / ' + skippedHooks.length + ' not in this libc' : ''));
    logAntiCheatModules();
    try { setTimeout(logAntiCheatModules, 2000); } catch (e) {}
    startJavaHooks();
  }

  main();
})();
