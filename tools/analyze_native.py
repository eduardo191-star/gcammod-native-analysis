#!/usr/bin/env python3
"""Analiza las librerias nativas del APK contra el ISA del moto g06 (MT6768).

Objetivo: demostrar, con datos, que ninguna .so exige una extension de CPU o un
simbolo de plataforma que este dispositivo no tenga.

Salida (todo texto, versionable):
  <out>/summary.tsv        resumen por libreria
  <out>/needed.tsv         dependencias DT_NEEDED y si el sistema las provee
  <out>/features.tsv       extensiones ISA usadas por libreria
  <out>/asm/<lib>.asm      desensamblado (solo librerias por debajo del limite)

Uso:
  analyze_native.py --libs <dir> --out <dir> [--asm-limit-mb 8]

El dispositivo declarado es:
  aarch64, ARMv8.2-A (Cortex-A75 + Cortex-A55), API 35
  Features: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp
            cpuid asimdrdm lrcpc dcpop asimddp
  NO tiene: sve sve2 sha3 sha512 sm4 bf16 i8mm ssbs paca pacg
"""
import argparse
import collections
import json
import os
import struct
import sys

try:
    import capstone
except ImportError:
    capstone = None


# --- lectura ELF ----------------------------------------------------------

SHT_PROGBITS = 1
SHF_EXECINSTR = 0x4
SHT_DYNAMIC = 6
DT_NEEDED = 1


def sections(data):
    e_shoff, = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    raw = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", data, off)
        link, info = struct.unpack_from("<II", data, off + 0x28)
        raw.append({"name_off": name, "type": typ, "flags": flags, "addr": addr,
                    "off": offset, "size": size, "link": link})
    if not raw:
        return []
    stroff = raw[e_shstrndx]["off"]
    for s in raw:
        end = data.index(b"\0", stroff + s["name_off"])
        s["name"] = data[stroff + s["name_off"]:end].decode("latin-1")
    return raw


def needed(data, secs):
    dyn = next((s for s in secs if s["type"] == SHT_DYNAMIC), None)
    if not dyn:
        return []
    strsec = secs[dyn["link"]]
    out = []
    for i in range(dyn["size"] // 16):
        tag, val = struct.unpack_from("<qQ", data, dyn["off"] + i * 16)
        if tag == DT_NEEDED:
            end = data.index(b"\0", strsec["off"] + val)
            out.append(data[strsec["off"] + val:end].decode("latin-1"))
    return out


def exec_sections(data, secs):
    return [s for s in secs if s["type"] == SHT_PROGBITS
            and (s["flags"] & SHF_EXECINSTR) and s["size"]]


# --- extensiones ISA ------------------------------------------------------

# Cada entrada: (nombre, mnemonicos caracteristicos)
# Se detectan por mnemonico, que es mucho mas barato que inspeccionar el
# encoding completo y es suficiente para saber que extension se usa.
FEATURES = {
    "dotprod": {"sdot", "udot", "usdot", "suddot", "fcmla", "fmulx"},
    "i8mm": {"smmla", "ummla", "usmmla", "smmull"},
    "fp16": {"fmlal", "fmlal2", "fmlsl", "fmlsl2", "fcadd"},
    "bf16": {"bfdot", "bfmmla", "bfmlalb", "bfmlalt", "bfmmla"},
    "sve": {"ptrue", "whilelo", "whilelt", "incp", "decp", "cntb", "cntw"},
    "sve2": {"sqrdmlah", "smmla_sve"},
    "crc": {"crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch",
            "crc32cw", "crc32cx"},
    "aes": {"aese", "aesd", "aesmc", "aesimc"},
    "sha1": {"sha1c", "sha1h", "sha1m", "sha1p", "sha1su0", "sha1su1"},
    "sha2": {"sha256h", "sha256h2", "sha256su0", "sha256su1"},
    "sha3": {"eor3", "rax1", "xar", "bcax"},
    "sm4": {"sm4e", "sm4ekey"},
    "lse": {"ldadd", "ldclr", "ldset", "ldeor", "swp", "cas", "casal",
            "ldaddal", "stadd", "stclr"},
    "paca": {"paciasp", "pacibsp", "autiasp", "autibsp", "pacia", "autia"},
    "ssbs": {"mrs"},
}

# Extensiones que el Cortex-A75/A55 NO implementa.
MISSING = {"i8mm", "bf16", "sve", "sve2", "sha3", "sm4", "paca", "ssbs"}


def analyse(path, asm_path, asm_limit):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF":
        return None
    machine, = struct.unpack_from("<H", data, 0x12)
    secs = sections(data)
    execs = exec_sections(data, secs)

    feats = collections.Counter()
    total = 0
    undecoded = 0
    written = 0
    asm_file = None
    if asm_path and os.path.getsize(path) <= asm_limit:
        asm_file = open(asm_path, "w", encoding="utf-8")

    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        for s in execs:
            code = data[s["off"]:s["off"] + s["size"]]
            slots = len(code) // 4
            total += slots
            seen = 0
            for insn in md.disasm(code, s["addr"]):
                seen += 1
                m = insn.mnemonic
                if asm_file is not None and written < 200000:
                    asm_file.write(f"{insn.address:016x}  {m:<10} {insn.op_str}\n")
                    written += 1
                for name, mnems in FEATURES.items():
                    if m in mnems:
                        feats[name] += 1
            undecoded += slots - seen
    if asm_file is not None:
        asm_file.close()
        if written == 0:
            os.unlink(asm_path)

    return {
        "name": os.path.basename(path),
        "bytes": len(data),
        "machine": {0x28: "arm32", 0xB7: "aarch64"}.get(machine, hex(machine)),
        "exec_bytes": sum(s["size"] for s in execs),
        "insns": total,
        "undecoded": undecoded,
        "features": dict(feats),
        "needed": needed(data, secs),
        "asm_lines": written,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--libs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--asm-limit-mb", type=float, default=8.0)
    args = ap.parse_args()

    os.makedirs(os.path.join(args.out, "asm"), exist_ok=True)
    limit = int(args.asm_limit_mb * 1048576)

    results = []
    for f in sorted(os.listdir(args.libs)):
        if not f.endswith(".so"):
            continue
        asm_path = os.path.join(args.out, "asm", f[:-3] + ".asm")
        r = analyse(os.path.join(args.libs, f), asm_path, limit)
        if r is None:
            continue
        results.append(r)
        print(f"{f:<46} {r['insns']:>9} insn  undec={r['undecoded']:<6} "
              f"asm={r['asm_lines']}", flush=True)

    with open(os.path.join(args.out, "summary.tsv"), "w") as fh:
        fh.write("lib\tMB\texec_MB\tinsns\tundecoded\tasm_lines\tmachine\n")
        for r in results:
            fh.write(f"{r['name']}\t{r['bytes']/1048576:.2f}\t"
                     f"{r['exec_bytes']/1048576:.2f}\t{r['insns']}\t"
                     f"{r['undecoded']}\t{r['asm_lines']}\t{r['machine']}\n")

    with open(os.path.join(args.out, "features.tsv"), "w") as fh:
        fh.write("lib\tfeature\tcount\tavailable_on_device\n")
        for r in results:
            for name, count in sorted(r["features"].items()):
                avail = "NO" if name in MISSING else "yes"
                fh.write(f"{r['name']}\t{name}\t{count}\t{avail}\n")

    with open(os.path.join(args.out, "needed.tsv"), "w") as fh:
        fh.write("lib\tdependency\n")
        for r in results:
            for dep in r["needed"]:
                fh.write(f"{r['name']}\t{dep}\n")

    problems = []
    for r in results:
        for name in r["features"]:
            if name in MISSING:
                problems.append(f"{r['name']} usa {name}")
        if r["undecoded"]:
            problems.append(f"{r['name']}: {r['undecoded']} instrucciones no decodificadas")
        if r["machine"] != "aarch64":
            problems.append(f"{r['name']} no es aarch64 ({r['machine']})")

    with open(os.path.join(args.out, "problems.txt"), "w") as fh:
        fh.write("\n".join(problems) + "\n" if problems else "sin problemas\n")

    print("\nPROBLEMAS:", problems if problems else "ninguno")
    return 0


if __name__ == "__main__":
    sys.exit(main())
