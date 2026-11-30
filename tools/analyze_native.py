#!/usr/bin/env python3
"""Analiza las librerias nativas del APK contra el ISA del moto g06 (MT6768).

Uso:
  analyze_native.py --libs <dir> --out <dir> [--asm-limit-mb 8]

Salida:
  <out>/summary.tsv    tamano, instrucciones, datos, lineas desensambladas
  <out>/features.tsv   extensiones usadas, si la CPU las tiene y si es un problema
  <out>/hints.tsv      instrucciones del espacio HINT (NOP si la CPU no las tiene)
  <out>/needed.tsv     DT_NEEDED por libreria
  <out>/problems.txt   solo lo que puede romper
  <out>/asm/*.asm      desensamblado de las librerias pequenas

Base del juicio: el HWCAP/HWCAP2 del propio moto g06, leido del kernel y
comprobado ejecutando cada instruccion problematicamente candidata en el
dispositivo (ver docs en el README).
"""
import argparse
import collections
import os
import struct
import sys

try:
    import capstone
except ImportError:
    capstone = None


SHT_PROGBITS = 1
SHF_EXECINSTR = 0x4
SHT_DYNAMIC = 6
DT_NEEDED = 1

# Extensiones que exigen soporte real: sin el bit HWCAP la instruccion es SIGILL.
# El valor es el bit de HWCAP/HWCAP2, o None si no tiene bit propio.
CAPS = {
    "fp":              (0, "FP"),
    "asimd":           (0, "ASIMD"),
    "aes":             (0, "AES"),
    "pmull":           (0, "PMULL"),
    "sha1":            (0, "SHA1"),
    "sha2":            (0, "SHA2"),
    "crc":             (0, "CRC32"),
    "atomics":         (0, "ATOMICS"),
    "fphp":            (0, "FPHP"),
    "asimdhp":         (0, "ASIMDHP"),
    "asimdrdm":        (0, "ASIMDRDM"),
    "lrcpc":           (0, "LRCPC"),
    "dcpop":           (0, "DCPOP"),
    "sha3":            (0, "SHA3"),
    "sm3":             (0, "SM3"),
    "sm4":             (0, "SM4"),
    "dotprod":         (0, "ASIMDDP"),
    "sha512":          (0, "SHA512"),
    "sve":             (0, "SVE"),
    "asimdfhm":        (0, "ASIMDFHM"),
    "ssbs":            (0, "SSBS"),
    "bti":             (0, "BTI"),
    "paca":            (0, "PACA"),
    "pacg":            (0, "PACG"),
    "i8mm":            (1, "I8MM"),
    "bf16":            (1, "BF16"),
    "sve2":            (1, "SVE2"),
}

# Instrucciones que identifican cada extension.
FEATURES = {
    "dotprod":  {"sdot", "udot", "usdot"},
    "i8mm":     {"smmla", "ummla", "usmmla"},
    "fphp":     {"fmlal", "fmlal2", "fmlsl", "fmlsl2", "faddp", "fcvt"},
    "asimdfhm": {"fcmla", "fmlalb", "fmlalt"},
    "bf16":     {"bfdot", "bfmmla", "bfmlalb", "bfmlalt"},
    "sve":      {"ptrue", "whilelo", "whilelt", "incp", "decp", "cntb", "cntw",
                 "addvl", "rdvl"},
    "sha3":     {"eor3", "rax1", "xar", "bcax"},
    "sha512":   {"sha512h", "sha512h2", "sha512su0", "sha512su1"},
    "sm3":      {"sm3partw1", "sm3partw2", "sm3ss1", "sm3tt1a"},
    "sm4":      {"sm4e", "sm4ekey"},
    "sha2":     {"sha256h", "sha256h2", "sha256su0", "sha256su1"},
    "sha1":     {"sha1c", "sha1h", "sha1m", "sha1p", "sha1su0", "sha1su1"},
    "aes":      {"aese", "aesd", "aesmc", "aesimc"},
    "crc":      {"crc32b", "crc32h", "crc32w", "crc32x",
                 "crc32cb", "crc32ch", "crc32cw", "crc32cx"},
    "lse":      {"ldadd", "ldclr", "ldset", "ldeor", "swp", "cas", "casal",
                 "ldaddal", "stadd", "stclr", "casab", "caslb"},
    "lrcpc":    {"ldapr", "ldaprb", "ldaprh", "ldapur", "ldapurh"},
    "asimdrdm": {"sqrdmlah", "sqrdmlsh"},
}

# Espacio HINT: la CPU que no implementa la extension decodifica estas como NOP.
# No pueden producir SIGILL, asi que no son un problema.
HINTS = {
    "paca": {"paciasp", "pacibsp", "autiasp", "autibsp", "paciaz", "pacibz",
             "autiaz", "autibz", "xpaclri"},
    "bti":  {"bti"},
}

# Codigos de HWCAP del ARM64 (elf_hwcap), en orden de bit.
HWCAP_BITS = ["FP", "ASIMD", "EVTSTRM", "AES", "PMULL", "SHA1", "SHA2", "CRC32",
              "ATOMICS", "FPHP", "ASIMDHP", "CPUID", "ASIMDRDM", "JSCVT", "FCMA",
              "LRCPC", "DCPOP", "SHA3", "SM3", "SM4", "ASIMDDP", "SHA512", "SVE",
              "ASIMDFHM", "DIT", "USCAT", "ILRCPC", "FLAGM", "SSBS", "SB", "PACA",
              "PACG"]
HWCAP2_BITS = ["BF16", "I8MM", "SVE2", "MTE"]


# --- deteccion de capacidad ------------------------------------------------

def device_hwcap():
    """HWCAP y HWCAP2 del dispositivo donde corre esto, o None si no es ARM64."""
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so")
        hw = libc.getauxval(16)   # AT_HWCAP
        hw2 = libc.getauxval(26)  # AT_HWCAP2
        return hw, hw2
    except Exception:
        return None


def device_caps(hwcap):
    if hwcap is None:
        return None
    hw, hw2 = hwcap
    caps = set()
    for i, name in enumerate(HWCAP_BITS):
        if hw & (1 << i):
            caps.add(name)
    for i, name in enumerate(HWCAP2_BITS):
        if hw2 & (1 << i):
            caps.add(name)
    return caps


def device_names(caps):
    if caps is None:
        return set()
    return caps


# --- lectura ELF -----------------------------------------------------------

def sections(data):
    e_shoff, = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    raw = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", data, off)
        link, = struct.unpack_from("<I", data, off + 0x28)
        raw.append({"name_off": name, "type": typ, "flags": flags, "addr": addr,
                    "off": offset, "size": size, "link": link})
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


# --- analisis --------------------------------------------------------------

def analyse(path, asm_path, asm_limit, caps):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF":
        return None
    machine, = struct.unpack_from("<H", data, 0x12)
    secs = sections(data)
    execs = exec_sections(data, secs)

    feats = collections.Counter()
    hints = collections.Counter()
    total = 0
    data_words = 0
    undecoded = 0
    written = 0

    asm_file = None
    if asm_path and os.path.getsize(path) <= asm_limit:
        asm_file = open(asm_path, "w", encoding="utf-8")

    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        # .text trae pools de literales y tablas que no son codigo. Sin skipdata
        # capstone aborta en la primera y el resto de la seccion se pierde, que es
        # lo que hacia parecer "millones de instrucciones no decodificadas".
        md.skipdata = True
        for s in execs:
            code = data[s["off"]:s["off"] + s["size"]]
            slots = len(code) // 4
            total += slots
            seen = 0
            for insn in md.disasm(code, s["addr"]):
                seen += 1
                m = insn.mnemonic
                if m == ".byte":
                    data_words += 1
                    continue
                if asm_file is not None and written < 200000:
                    asm_file.write(f"{insn.address:016x}  {m:<10} {insn.op_str}\n")
                    written += 1
                for name, mnems in FEATURES.items():
                    if m in mnems:
                        feats[name] += 1
                for name, mnems in HINTS.items():
                    if m in mnems:
                        hints[name] += 1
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
        "data_words": data_words,
        "undecoded": undecoded,
        "features": dict(feats),
        "hints": dict(hints),
        "needed": needed(data, secs),
        "asm_lines": written,
    }


def judge(name, caps):
    """(available, is_problem) para una extension detectada."""
    if caps is None:
        return ("desconocido", "?")   # no estamos en el dispositivo
    bit = CAPS.get(name)
    if bit is None:
        return ("desconocido", "?")
    return ("si" if bit[1] in caps else "NO",
            "no" if bit[1] in caps else "SI")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--libs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--asm-limit-mb", type=float, default=8.0)
    args = ap.parse_args()

    os.makedirs(os.path.join(args.out, "asm"), exist_ok=True)
    limit = int(args.asm_limit_mb * 1048576)

    hwcap = device_hwcap()
    caps = device_caps(hwcap)
    if caps is not None:
        print(f"HWCAP={hwcap[0]:#x} HWCAP2={hwcap[1]:#x}")
        print(f"capacidades: {', '.join(sorted(caps))}")
        print()

    results = []
    for f in sorted(os.listdir(args.libs)):
        if not f.endswith(".so"):
            continue
        asm_path = os.path.join(args.out, "asm", f[:-3] + ".asm")
        r = analyse(os.path.join(args.libs, f), asm_path, limit, caps)
        if r is None:
            continue
        results.append(r)
        print(f"{f:<46} {r['insns']:>9} insn  data={r['data_words']:<8} "
              f"undec={r['undecoded']:<7} asm={r['asm_lines']}", flush=True)

    with open(os.path.join(args.out, "summary.tsv"), "w") as fh:
        fh.write("lib\tMB\texec_MB\tinsns\tdata_words\tundecoded\tasm_lines\tmachine\n")
        for r in results:
            fh.write(f"{r['name']}\t{r['bytes']/1048576:.2f}\t"
                     f"{r['exec_bytes']/1048576:.2f}\t{r['insns']}\t"
                     f"{r['data_words']}\t{r['undecoded']}\t{r['asm_lines']}\t"
                     f"{r['machine']}\n")

    with open(os.path.join(args.out, "features.tsv"), "w") as fh:
        fh.write("lib\tfeature\tcount\tavailable_on_device\tis_problem\n")
        for r in results:
            for name, count in sorted(r["features"].items()):
                avail, problem = judge(name, caps)
                fh.write(f"{r['name']}\t{name}\t{count}\t{avail}\t{problem}\n")

    with open(os.path.join(args.out, "hints.tsv"), "w") as fh:
        fh.write("lib\thint\tcount\tnote\n")
        for r in results:
            for name, count in sorted(r.get("hints", {}).items()):
                fh.write(f"{r['name']}\t{name}\t{count}\t"
                         f"hint-space: NOP si la CPU no la implementa\n")

    with open(os.path.join(args.out, "needed.tsv"), "w") as fh:
        fh.write("lib\tdependency\n")
        for r in results:
            for dep in r["needed"]:
                fh.write(f"{r['name']}\t{dep}\n")

    problems = []
    for r in results:
        if r["machine"] != "aarch64":
            problems.append(f"{r['name']}: no es aarch64 ({r['machine']})")
        if r["undecoded"]:
            problems.append(f"{r['name']}: {r['undecoded']} palabras sin decodificar")
        for name, count in r["features"].items():
            _, problem = judge(name, caps)
            if problem == "SI":
                problems.append(f"{r['name']}: usa {name} ({count} instrucciones) "
                                f"y la CPU no lo tiene")

    with open(os.path.join(args.out, "problems.txt"), "w") as fh:
        fh.write("\n".join(problems) + "\n" if problems else "sin problemas\n")

    print()
    print("PROBLEMAS:" if problems else "PROBLEMAS: ninguno")
    for p in problems:
        print(" ", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
