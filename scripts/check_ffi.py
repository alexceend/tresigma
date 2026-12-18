#!/usr/bin/env python3
"""Static FFI signature check: Rust `extern "C"` declarations against the C prototypes they bind.

Why: a Rust `i64` bound to a C `long` is 8 bytes against 4 on the 3DS (ARM32) and the arguments after it shift
(historical bug, commit ee6f998, only seen on hardware). The check judges by WIDTH on both ABIs (ILP32 = armv6k 3DS,
LP64 = the host that runs the tests), not by type name: `i32` vs `int` passes, `i64`/`u64` vs `long`, `i32` vs `long`
(equal on ARM, different on host) and `usize` vs `unsigned int` fail. Pointee widths are compared too.

Rules
  * every in-repo C symbol (prefixes ts_ tc_ shine_ ob_ g_aac_) declared from Rust must resolve to a prototype or definition
    in the scanned C sources (fail closed: a rename must not silently disable the check);
  * resolved declarations: argument count, return width and every argument width must match on both ABIs;
  * unresolved libc/libctru/opus symbols: 64-bit or pointer-width Rust integers (i64 u64 isize usize) are rejected unless the
    line carries `// ffi-check: allow` (without a prototype nobody can prove the width);
  * signedness-only differences are reported as notes.
Usage: check_ffi.py [--root DIR] [--selftest]      (stdlib only; run as `python3 -I`)
"""
import os, re, sys, glob

# name -> (bytes ILP32, bytes LP64, signed or None)
INT = {}
def _t(names, a, b, s):
    for n in names.split(): INT[n] = (a, b, s)
_t("i8 c_schar int8_t s8 signed_char", 1, 1, True); _t("u8 c_uchar uint8_t unsigned_char", 1, 1, False)
_t("c_char char", 1, 1, None); _t("bool _Bool", 1, 1, False)
_t("i16 c_short short int16_t s16", 2, 2, True); _t("u16 c_ushort unsigned_short uint16_t", 2, 2, False)
_t("i32 c_int int int32_t opus_int32 s32 enum", 4, 4, True); _t("u32 c_uint unsigned unsigned_int uint32_t opus_uint32", 4, 4, False)
_t("c_long long long_int ssize_t isize intptr_t ptrdiff_t", 4, 8, True); _t("c_ulong unsigned_long size_t usize uintptr_t", 4, 8, False)
_t("i64 c_longlong long_long int64_t s64 opus_int64", 8, 8, True); _t("u64 c_ulonglong unsigned_long_long uint64_t opus_uint64", 8, 8, False)
_t("f32 c_float float", 4, 4, True); _t("f64 c_double double", 8, 8, True)
# libctru typedefs commonly seen
_t("Handle Result", 4, 4, None)

IN_REPO = ("ts_", "tc_", "shine_", "ob_", "g_aac_")
SUSPECT = {"i64", "u64", "isize", "usize"}

def strip_c(t):
    t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
    t = re.sub(r"//[^\n]*", " ", t)
    t = re.sub(r"(?m)^[ \t]*#(?:[^\n\\]|\\.|\\\n)*$", " ", t)
    t = re.sub(r"__attribute__\s*\(\(.*?\)\)", " ", t, flags=re.S)
    t = re.sub(r"\b(extern|inline|__inline__|volatile|const|restrict|__restrict|register|MK_\w+|_NORETURN|_EXTERN_INLINE)\b", " ", t)
    t = re.sub(r'"(?:[^"\\]|\\.)*"', '""', t)
    return t

def split_top(s, sep=","):
    out, d, cur = [], 0, ""
    for ch in s:
        if ch in "(<[{": d += 1
        elif ch in ")>]}": d -= 1
        if ch == sep and d == 0: out.append(cur); cur = ""
        else: cur += ch
    if cur.strip() or out: out.append(cur)
    return [x.strip() for x in out]

def cnorm(t, tdefs):
    """C type text (no name) -> ('int', ilp32, lp64, signed) | ('ptr', pointee) | ('void',) | ('unk',)"""
    t = t.strip()
    if "(*" in t or "(" in t: return ("ptr", ("void",))
    if "[" in t: t = t[:t.index("[")] + "*"
    stars = t.count("*"); t = t.replace("*", " ")
    w = t.split()
    w = [x for x in w if x not in ("struct", "union")] if "struct" in w or "union" in w else w
    if "enum" in t.split(): w = ["int"]
    base = "_".join(w)
    base = {"unsigned_char": "unsigned_char", "long_unsigned_int": "unsigned_long", "short_unsigned_int": "unsigned_short"}.get(base, base)
    if base.startswith("signed_") and base != "signed_char": base = base[7:]
    r = ("void",) if base == "void" else None
    if r is None:
        key = base
        if key in INT: a, b, s = INT[key]; r = ("int", a, b, s)
        elif key in tdefs: r = tdefs[key]
        elif key.replace("long_int", "long") in INT: a, b, s = INT[key.replace("long_int", "long")]; r = ("int", a, b, s)
        else: r = ("unk", key)
    for _ in range(stars): r = ("ptr", r)
    return r

def parse_c(path, funcs, tdefs):
    txt = strip_c(open(path, errors="replace").read())
    depth, cur, chunks = 0, "", []
    for ch in txt:
        if ch == "{":
            if depth == 0: chunks.append((cur, "{")); cur = ""
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            if depth == 0: cur = ""
        elif depth == 0:
            if ch == ";": chunks.append((cur, ";")); cur = ""
            else: cur += ch
    for head, end in chunks:
        h = " ".join(head.split())
        if not h: continue
        if h.startswith("typedef "):
            m = re.match(r"typedef\s+(.*?)\s*(\*?)\s*(\w+)$", h)
            if m and "(" not in h:
                base = cnorm(m.group(1) + (" *" if m.group(2) else ""), tdefs)
                if h.startswith("typedef struct") and not m.group(2): base = ("unk", "struct")
                tdefs[m.group(3)] = base
            continue
        if h.startswith("static ") or "=" in h or h.startswith(("struct ", "enum ", "union ")) and end == "{" : continue
        m = re.match(r"^(.*?[\w\*\s])\b(\w+)\s*\((.*)\)\s*$", h)
        if not m or m.group(2) in ("if", "while", "for", "switch", "sizeof"): continue
        ret, name, args = m.group(1), m.group(2), m.group(3).strip()
        ps = [] if args in ("", "void") else split_top(args)
        var = bool(ps) and ps[-1] == "..."
        if var: ps = ps[:-1]
        def ptype(p):
            if "(" in p: return ("ptr", ("void",))
            p2 = re.sub(r"\s*\b\w+(\s*\[[^\]]*\])?\s*$", lambda mm: (" *" if "[" in mm.group(0) else ""), p) if re.search(r"\w+\s*(\[[^\]]*\])?$", p) and len(p.split()) > 1 and not re.fullmatch(r"(unsigned|signed|struct\s+\w+|enum\s+\w+|long|short|int|char)(\s+(long|int|short|char))*", p.strip()) else p
            return cnorm(p2, tdefs)
        funcs.setdefault(name, []).append((tuple(ptype(p) for p in ps), cnorm(ret, tdefs), var, path))

def rnorm(t, alias):
    t = t.strip()
    t = re.sub(r"\b(?:core|std)::(?:ffi|os::raw)::", "", t); t = re.sub(r"\blibc::", "", t)
    t = re.sub(r"\bunsafe\s+", "", t)
    if t in alias: return alias[t]
    m = re.match(r"^\*(?:mut|const)\s+(.*)$", t)
    if m: return ("ptr", rnorm(m.group(1), alias))
    if t.startswith("Option<") and t.endswith(">"): return rnorm(t[7:-1], alias)
    if re.match(r"^extern\s+\"C\"\s+fn", t) or t.startswith("fn(") or t.startswith("fn ("): return ("ptr", ("void",))
    if t.startswith("&"): return ("ptr", ("void",))
    if t == "c_void": return ("void",)
    if t in INT: a, b, s = INT[t]; return ("int", a, b, s)
    return ("unk", t)

def parse_rust(path):
    txt = open(path, errors="replace").read()
    alias = {}
    for m in re.finditer(r"(?m)^\s*(?:pub\s+)?type\s+(\w+)\s*=\s*([^;]+);", txt):
        alias[m.group(1)] = None
    for k in list(alias):
        m = re.search(r"(?m)^\s*(?:pub\s+)?type\s+%s\s*=\s*([^;]+);" % k, txt)
        alias[k] = rnorm(m.group(1), {})
    out = []
    for m in re.finditer(r'(?:unsafe\s+)?extern\s+"C"\s*\{', txt):
        i, d = m.end(), 1
        while i < len(txt) and d:
            d += {"{": 1, "}": -1}.get(txt[i], 0); i += 1
        body = txt[m.end():i - 1]
        base_line = txt[:m.end()].count("\n")
        for f in re.finditer(r"(?:pub(?:\([^)]*\))?\s+)?fn\s+(\w+)\s*\(((?:[^()]|\([^()]*\))*)\)\s*(?:->\s*([^;]+?))?\s*;", body):
            line = base_line + body[:f.start()].count("\n") + 1
            srcline = txt.splitlines()[line - 1] if line - 1 < len(txt.splitlines()) else ""
            ps = split_top(f.group(2)); var = bool(ps) and ps[-1].endswith("...")
            if var: ps = ps[:-1]
            types = [p.split(":", 1)[1].strip() for p in ps if ":" in p]
            out.append(dict(name=f.group(1), path=path, line=line, raw=types + ([f.group(3).strip()] if f.group(3) else []),
                            args=[rnorm(t, alias) for t in types], ret=rnorm(f.group(3), alias) if f.group(3) else ("void",),
                            var=var, allow="ffi-check: allow" in srcline))
    return out

def size(t, abi):  # abi 0 = ILP32, 1 = LP64
    if t[0] == "int": return t[1 + abi]
    if t[0] == "ptr": return (4, 8)[abi]
    return None

def cmp(rt, ct, what, fails, notes, where):
    if rt[0] == "unk" or ct[0] == "unk": return
    if rt[0] == "ptr" and ct[0] == "ptr":
        if rt[1] == ("void",) or ct[1] == ("void",) or rt[1][0] == "unk" or ct[1][0] == "unk": return
        return cmp(rt[1], ct[1], what + " (pointee)", fails, notes, where)
    if rt[0] == "void" and ct[0] == "void": return
    for abi, nm in ((0, "ARM32/3DS"), (1, "LP64/host")):
        a, b = size(rt, abi), size(ct, abi)
        if a is None or b is None or a != b:
            fails.append(f"{where}: {what}: Rust is {rt} but C is {ct}: width differs on {nm} ({a} vs {b} bytes)"); return
    if rt[0] == "int" and rt[3] is not None and ct[3] is not None and rt[3] != ct[3]:
        notes.append(f"{where}: {what}: signedness differs (Rust {'signed' if rt[3] else 'unsigned'}, C {'signed' if ct[3] else 'unsigned'})")

def check(rust_files, c_files, hdr_files=()):
    funcs, tdefs, fails, notes = {}, {}, [], []
    for f in list(hdr_files) + list(c_files):
        try: parse_c(f, funcs, tdefs)
        except Exception as e: notes.append(f"{f}: not parsed ({e})")
    n = 0
    for f in rust_files:
        for d in parse_rust(f):
            n += 1
            where = f"{os.path.relpath(f)}:{d['line']} {d['name']}"
            protos = funcs.get(d["name"])
            if not protos:
                if d["name"].startswith(IN_REPO): fails.append(f"{where}: in-repo C symbol with no prototype in the scanned C sources (renamed? the check must not go blind)")
                elif not d["allow"]:
                    bad = [t for t in d["raw"] if any(re.search(r"\b%s\b" % s, t) for s in SUSPECT)]
                    if bad: fails.append(f"{where}: no C prototype found and the declaration uses {bad}: use core::ffi::c_* or add the header/source to the scan (or `// ffi-check: allow`)")
                    else: notes.append(f"{where}: unresolved (no prototype scanned); only name-level lint applied")
                continue
            p = protos[0]
            if any(q[0] != p[0] or q[1] != p[1] for q in protos[1:]): notes.append(f"{where}: several C declarations differ; first one used")
            if len(p[0]) != len(d["args"]) and not (p[2] or d["var"]): fails.append(f"{where}: {len(d['args'])} args in Rust, {len(p[0])} in C ({os.path.relpath(p[3])})"); continue
            for i, (ra, ca) in enumerate(zip(d["args"], p[0])): cmp(ra, ca, f"argument {i + 1} `{d['raw'][i]}`", fails, notes, where)
            cmp(d["ret"], p[1], "return", fails, notes, where)
    return n, fails, notes

def repo_files(root):
    rs = [f for pat in ("tresigma*/src/**/*.rs",) for f in glob.glob(os.path.join(root, pat), recursive=True)]
    rs = [f for f in rs if "/third_party/" not in f and "/target/" not in f]
    cs = glob.glob(os.path.join(root, "tresigma*/src/*.c")) + glob.glob(os.path.join(root, "tresigma*/third_party/shine/*.[ch]"))
    cs += glob.glob(os.path.join(root, "tresigma*/src/*.h"))
    hs = []
    dk = os.environ.get("DEVKITPRO", "/opt/devkitpro")
    for d in (f"{dk}/libctru/include", f"{dk}/portlibs/3ds/include/opus"):
        hs += glob.glob(d + "/**/*.h", recursive=True)
    hs += glob.glob(f"{dk}/devkitARM/arm-none-eabi/include/malloc.h")
    return sorted(rs), sorted(cs), sorted(hs)

def selftest(root):
    d = os.path.join(root, "scripts/ffi-fixtures")
    bad = check([d + "/bad.rs"], [d + "/bad.h"])
    good = check([d + "/good.rs"], [d + "/bad.h"])
    ok = any("len" in x or "argument 2" in x for x in bad[1]) and any("return" in x for x in bad[1]) and not good[1]
    print(f"check-ffi selftest: bad fixture -> {len(bad[1])} failures (want >=2), good fixture -> {len(good[1])} (want 0): {'OK' if ok else 'BROKEN'}")
    for x in bad[1]: print("  caught:", x)
    return 0 if ok else 1

def main():
    root = os.getcwd()
    if "--root" in sys.argv: root = sys.argv[sys.argv.index("--root") + 1]
    if "--selftest" in sys.argv: return selftest(root)
    rs, cs, hs = repo_files(root)
    # the two TLS backends define the same ts_*/tc_* symbols and only one is linked: check the Rust side against each of them alone
    alt = [c for c in cs if c.endswith("/tls.c") or c.endswith("/tls_wolf.c")]
    passes = [[c for c in cs if c not in alt or c == a] for a in alt] or [cs]
    n, fails, notes = 0, [], []
    for pc in passes:
        n1, f1, no1 = check(rs, pc, hs)
        n, fails, notes = n1, fails + [x for x in f1 if x not in fails], notes + [x for x in no1 if x not in notes]
    for x in notes: print("note:", x)
    for x in fails: print("FAIL:", x)
    print(f"check-ffi: {n} extern \"C\" declarations in {len(rs)} Rust files, {len(cs)} C files + {len(hs)} SDK headers: {'FAIL' if fails else 'OK'}")
    return 1 if fails else 0

if __name__ == "__main__": sys.exit(main())
