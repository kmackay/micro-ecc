#!/usr/bin/env python3
"""Shared toolchain, DFP, QEMU, and simulator auto-detection for micro-ecc test scripts.

All paths are discovered automatically from PATH and standard vendor install directories,
and can be overridden via environment variables:

  CC / UECC_HOST_CC          Host C compiler (for host tests, benchmarks, and building simulators)
  UECC_GCC                   Host gcc compiler
  UECC_CLANG                 Host clang compiler
  UECC_CXX                   Host C++ compiler (g++ / clang++)
  UECC_ARM_BIN               Directory containing arm-none-eabi-gcc & arm-none-eabi-size
  UECC_ARM_LINUX_CC          ARM Linux cross-compiler (for qemu-arm user-mode tests)
  UECC_AVR_BIN               Directory containing avr-gcc, avr-objcopy, avr-size
  UECC_MSP430_BIN            Directory containing msp430-elf-gcc & msp430-elf-size
  UECC_MSP430_INC            MSP430 device headers & linker scripts include directory
  UECC_XC8                   Path to Microchip xc8-cc
  UECC_XC16                  Path to Microchip xc16-gcc
  UECC_XCDSC                 Path to Microchip xc-dsc-gcc
  UECC_XC32                  Path to Microchip xc32-gcc
  UECC_MPLAB_PACKS           Colon-separated search paths for Microchip DFP packs
  UECC_QEMU_SYSTEM_ARM       Path to qemu-system-arm
  UECC_QEMU_ARM              Path to qemu-arm
  UECC_QEMU_MIPSEL           Path to qemu-mipsel
  UECC_RISCV_BIN             Directory containing riscv64-unknown-elf-gcc (or riscv32-unknown-elf-gcc)
  UECC_QEMU_RISCV32          Path to qemu-riscv32
  UECC_QEMU_RISCV64          Path to qemu-riscv64
  UECC_QEMU_X86_64           Path to qemu-x86_64
  UECC_QEMU_AARCH64          Path to qemu-aarch64
  UECC_LLD                   Path to ld.lld (for freestanding AArch64 Clang tests)
  UECC_SIM_BUILD_DIR         Cache directory for auto-compiled simulators & qcount
"""
import glob
import os
import re
import shutil
import subprocess
import tempfile
import threading

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TEST_DIR)
HARNESS_DIR = os.path.join(TEST_DIR, "harness")
SIM_DIR = os.path.join(TEST_DIR, "simulators")

ALL5 = ("secp160r1", "secp192r1", "secp224r1", "secp256r1", "secp256k1")
ALL6 = ALL5 + ("secp384r1",)
ALL8 = ALL6 + ("brainpoolP256r1", "brainpoolP384r1")

_SIM_BUILD_LOCK = threading.Lock()
XC16_LOCK = threading.Lock()
XCDSC_LOCK = threading.Lock()


def _ver_key(path):
    """Sort paths numerically by embedded version numbers so newest comes last."""
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", path)]


def _ver_tuple(ver_str):
    if not ver_str:
        return (0,)
    nums = [int(x) for x in re.findall(r"\d+", ver_str)]
    return tuple(nums) if nums else (0,)


def _is_clang(cc_path):
    if not cc_path:
        return False
    try:
        out = subprocess.check_output([cc_path, "--version"], stderr=subprocess.STDOUT, text=True)
        return "clang" in out.lower()
    except Exception:
        return "clang" in os.path.basename(cc_path).lower()


def _which_or_env(env_var, names, glob_patterns=()):
    v = os.environ.get(env_var)
    if v:
        v = os.path.expanduser(v)
        if os.path.isfile(v) and os.access(v, os.X_OK):
            return v
        return None
    for n in names:
        if not n:
            continue
        p = shutil.which(n)
        if p:
            return p
    matches = []
    for pat in glob_patterns:
        matches.extend(glob.glob(os.path.expanduser(pat)))
    matches = [m for m in matches if os.path.isfile(m) and os.access(m, os.X_OK)]
    if matches:
        matches.sort(key=_ver_key)
        return matches[-1]
    return None


def _dir_for_tool(env_dir, tool_name, glob_patterns=()):
    d = os.environ.get(env_dir)
    if d:
        d = os.path.expanduser(d)
        cand = os.path.join(d, tool_name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return d
        return None
    p = shutil.which(tool_name)
    if p:
        return os.path.dirname(os.path.abspath(p))
    matches = []
    for pat in glob_patterns:
        matches.extend(glob.glob(os.path.expanduser(pat)))
    matches = [m for m in matches if os.path.isfile(m) and os.access(m, os.X_OK)]
    if matches:
        matches.sort(key=_ver_key)
        return os.path.dirname(os.path.abspath(matches[-1]))
    return None


def _find_msp430_inc(msp_bin):
    v = os.environ.get("UECC_MSP430_INC")
    if v:
        v = os.path.expanduser(v)
        return v if os.path.isfile(os.path.join(v, "msp430.h")) else None
    cands = []
    if msp_bin:
        root = os.path.dirname(msp_bin)
        cands.extend([
            os.path.join(root, "include"),
            os.path.join(os.path.dirname(root), "msp430-gcc-support-files", "include"),
        ])
    cands.extend([
        os.path.expanduser("~/ti/msp430-gcc-support-files/include"),
        "/opt/ti/msp430-gcc-support-files/include",
        "/usr/msp430/include",
    ])
    for c in cands:
        if os.path.isfile(os.path.join(c, "msp430.h")):
            return c
    return None


def _pack_roots():
    v = os.environ.get("UECC_MPLAB_PACKS")
    if v:
        return [os.path.expanduser(p) for p in v.split(":") if p], True
    roots = [
        "/opt/microchip/mplabx/packs/Microchip",
        *sorted(glob.glob("/opt/microchip/mplabx/v*/packs/Microchip"), key=_ver_key, reverse=True),
        os.path.expanduser("~/.mchp_packs/Microchip"),
        os.path.expanduser("~/microchip/packs"),
    ]
    return roots, False


def find_pack(name, subdir=None):
    """Locate the newest installed Microchip DFP directory for `name`."""
    roots, explicit = _pack_roots()
    candidates = []
    for idx, root in enumerate(roots):
        base = os.path.join(root, name)
        if not os.path.isdir(base):
            continue
        entries = [os.path.join(base, e) for e in os.listdir(base)
                   if os.path.isdir(os.path.join(base, e))]
        ver_dirs = [e for e in entries if re.match(r"^\d", os.path.basename(e))]
        if ver_dirs:
            ver_dirs.sort(key=lambda e: _ver_tuple(os.path.basename(e)))
            best = ver_dirs[-1]
            vtuple = _ver_tuple(os.path.basename(best))
            cand = os.path.join(best, subdir) if subdir else best
        else:
            vtuple = (0,)
            cand = os.path.join(base, subdir) if subdir else base
        if os.path.isdir(cand):
            if explicit:
                return cand
            candidates.append((vtuple, -idx, cand))
    if not candidates:
        return None
    candidates.sort()
    return candidates[-1][2]


class Toolchains:
    """Detected compilers, DFPs, QEMU binaries, and on-demand simulator builder."""

    def __init__(self):
        self.host_cc = _which_or_env("UECC_HOST_CC", [os.environ.get("CC"), "gcc", "clang", "cc"])
        self.host_cc_is_clang = _is_clang(self.host_cc)
        self.gcc = _which_or_env("UECC_GCC", ["gcc"])
        self.gcc_is_clang = _is_clang(self.gcc)
        self.clang = _which_or_env("UECC_CLANG", ["clang"])
        self.cxx = _which_or_env("UECC_CXX", ["g++", "clang++"])
        self.host_size = shutil.which("size")
        self.host_nm = shutil.which("nm")
        self.lld = _which_or_env("UECC_LLD", ["ld.lld", "lld"])

        self.arm_bin = _dir_for_tool("UECC_ARM_BIN", "arm-none-eabi-gcc")
        self.arm_gcc = os.path.join(self.arm_bin, "arm-none-eabi-gcc") if self.arm_bin else None
        self.arm_size = os.path.join(self.arm_bin, "arm-none-eabi-size") if self.arm_bin else None
        self.arm_nm = os.path.join(self.arm_bin, "arm-none-eabi-nm") if self.arm_bin else None
        self.arm_objdump = os.path.join(self.arm_bin, "arm-none-eabi-objdump") if self.arm_bin else None
        self.arm_linux_cc = _which_or_env(
            "UECC_ARM_LINUX_CC",
            ["arm-linux-gnueabi-gcc", "arm-linux-gnueabihf-gcc", "arm-unknown-linux-gnueabi-gcc"],
        )

        self.avr_bin = _dir_for_tool("UECC_AVR_BIN", "avr-gcc")
        self.avr_gcc = os.path.join(self.avr_bin, "avr-gcc") if self.avr_bin else None
        self.avr_objcopy = os.path.join(self.avr_bin, "avr-objcopy") if self.avr_bin else None
        self.avr_size = os.path.join(self.avr_bin, "avr-size") if self.avr_bin else None
        self.avr_nm = os.path.join(self.avr_bin, "avr-nm") if self.avr_bin else None
        self.avr_objdump = os.path.join(self.avr_bin, "avr-objdump") if self.avr_bin else None
        self.avr_lib = None
        if self.avr_bin:
            cand_lib = os.path.join(os.path.dirname(self.avr_bin), "lib")
            if os.path.isdir(cand_lib):
                self.avr_lib = cand_lib

        self.msp_bin = _dir_for_tool(
            "UECC_MSP430_BIN",
            "msp430-elf-gcc",
            ["~/ti/msp430-gcc*/bin/msp430-elf-gcc", "/opt/ti/msp430-gcc*/bin/msp430-elf-gcc"],
        )
        self.msp_gcc = os.path.join(self.msp_bin, "msp430-elf-gcc") if self.msp_bin else None
        self.msp_size = os.path.join(self.msp_bin, "msp430-elf-size") if self.msp_bin else None
        self.msp_nm = os.path.join(self.msp_bin, "msp430-elf-nm") if self.msp_bin else None
        self.msp_inc = _find_msp430_inc(self.msp_bin)

        self.xc8 = _which_or_env("UECC_XC8", ["xc8-cc"], ["/opt/microchip/xc8/*/bin/xc8-cc"])
        self.xc16 = _which_or_env("UECC_XC16", ["xc16-gcc"], ["/opt/microchip/xc16/*/bin/xc16-gcc"])
        self.xcdsc = _which_or_env("UECC_XCDSC", ["xc-dsc-gcc"], ["/opt/microchip/xc-dsc/*/bin/xc-dsc-gcc"])
        self.xc32 = _which_or_env("UECC_XC32", ["xc32-gcc"], ["/opt/microchip/xc32/*/bin/xc32-gcc"])
        self.xc32_size = os.path.join(os.path.dirname(self.xc32), "xc32-size") if self.xc32 else None
        self.xc32_nm = os.path.join(os.path.dirname(self.xc32), "xc32-nm") if self.xc32 else None

        self.dfp_pic18 = find_pack("PIC18F-Q_DFP", "xc8")
        self.dfp_pic24 = find_pack("PIC24F-GA-GB_DFP", "xc16")
        self.dfp_33ck = find_pack("dsPIC33CK-MP_DFP", "xc16")
        self.dfp_33a = find_pack("dsPIC33AK-MC_DFP", "xc16")
        self.dfp_m32mx = find_pack("PIC32MX_DFP")
        self.dfp_m32mm = find_pack("PIC32MM-GPM-0XX_DFP")

        self.pic24_gld = None
        if self.dfp_pic24:
            cand = os.path.join(self.dfp_pic24, "support/PIC24F/gld/p24FJ1024GB610.gld")
            if os.path.isfile(cand):
                self.pic24_gld = cand
        if not self.pic24_gld and self.xc16:
            cand = os.path.join(os.path.dirname(os.path.dirname(self.xc16)),
                                "support/PIC24F/gld/p24FJ1024GB610.gld")
            if os.path.isfile(cand):
                self.pic24_gld = cand

        self.pic33a_gld = None
        if self.dfp_33a:
            cand = os.path.join(self.dfp_33a, "support/dsPIC33A/gld/p33AK128MC106.gld")
            if os.path.isfile(cand):
                self.pic33a_gld = cand

        self.riscv64_bin = _dir_for_tool("UECC_RISCV_BIN", "riscv64-unknown-elf-gcc")
        self.riscv32_bin = _dir_for_tool("UECC_RISCV_BIN", "riscv32-unknown-elf-gcc")
        if self.riscv64_bin:
            self.riscv_gcc = os.path.join(self.riscv64_bin, "riscv64-unknown-elf-gcc")
            self.riscv_size = os.path.join(self.riscv64_bin, "riscv64-unknown-elf-size")
            self.riscv_nm = os.path.join(self.riscv64_bin, "riscv64-unknown-elf-nm")
            self.riscv_has_64 = True
        elif self.riscv32_bin:
            self.riscv_gcc = os.path.join(self.riscv32_bin, "riscv32-unknown-elf-gcc")
            self.riscv_size = os.path.join(self.riscv32_bin, "riscv32-unknown-elf-size")
            self.riscv_nm = os.path.join(self.riscv32_bin, "riscv32-unknown-elf-nm")
            self.riscv_has_64 = False
        else:
            self.riscv_gcc = None
            self.riscv_size = None
            self.riscv_nm = None
            self.riscv_has_64 = False

        self.qemu_system_arm = _which_or_env("UECC_QEMU_SYSTEM_ARM", ["qemu-system-arm"])
        self.qemu_arm = _which_or_env("UECC_QEMU_ARM", ["qemu-arm"])
        self.qemu_mipsel = _which_or_env("UECC_QEMU_MIPSEL", ["qemu-mipsel"])
        self.qemu_riscv32 = _which_or_env("UECC_QEMU_RISCV32", ["qemu-riscv32"])
        self.qemu_riscv64 = _which_or_env("UECC_QEMU_RISCV64", ["qemu-riscv64"])
        self.qemu_x86_64 = _which_or_env("UECC_QEMU_X86_64", ["qemu-x86_64"])
        self.qemu_aarch64 = _which_or_env("UECC_QEMU_AARCH64", ["qemu-aarch64"])

        default_cache = os.path.join(tempfile.gettempdir(), f"uecc_sim_build_{os.getuid()}")
        self.sim_build_dir = os.path.expanduser(os.environ.get("UECC_SIM_BUILD_DIR", default_cache))

    def pic24_dfp_flags(self):
        return [f"-mdfp={self.dfp_pic24}"] if self.dfp_pic24 else []

    def avr_env(self):
        env = dict(os.environ)
        if self.avr_lib:
            prev = env.get("LD_LIBRARY_PATH", "")
            env["LD_LIBRARY_PATH"] = f"{self.avr_lib}:{prev}" if prev else self.avr_lib
        return env

    def ensure_tool(self, name):
        """Auto-build a simulator binary or harness helper on demand into sim_build_dir."""
        specs = {
            "avr_full_sim": (
                os.path.join(SIM_DIR, "avr", "avr_full_sim.c"),
                [os.path.join(SIM_DIR, "avr", "avr_full_sim.c")],
                ["-O2"],
            ),
            "msp430sim": (
                os.path.join(SIM_DIR, "msp430", "msp430sim.c"),
                [os.path.join(SIM_DIR, "msp430", f) for f in
                 ("msp430sim.c", "msp430sim_core.inc", "msp430x.inc", "msp430x_core.inc")],
                ["-O2"],
            ),
            "pic18sim": (
                os.path.join(SIM_DIR, "pic18", "pic18sim.c"),
                [os.path.join(SIM_DIR, "pic18", f) for f in ("pic18sim.c", "pic18_devices.h")],
                ["-O2"],
            ),
            "pic24sim": (
                os.path.join(SIM_DIR, "pic24", "pic24sim.c"),
                [os.path.join(SIM_DIR, "pic24", f) for f in
                 ("pic24sim.c", "pic24sim_device.inc", "pic24sim_dsp.inc", "pic24_devices.h", "pic24_sfr_por.h")],
                ["-O2", "-fno-strict-aliasing"],
            ),
            "pic33asim": (
                os.path.join(SIM_DIR, "pic33a", "pic33asim.c"),
                [os.path.join(SIM_DIR, "pic33a", f) for f in
                 ("pic33asim.c", "pic33asim_decode.inc", "pic33asim_pats.inc", "p33a_devices.h")],
                ["-O2"],
            ),
            "qcount": (
                os.path.join(HARNESS_DIR, "qcount.c"),
                [os.path.join(HARNESS_DIR, "qcount.c")],
                ["-O2"],
            ),
        }
        if name not in specs:
            raise ValueError(f"Unknown helper tool: {name}")
        if not self.host_cc:
            raise RuntimeError("No host C compiler found to build simulator helpers")
        src, deps, flags = specs[name]
        with _SIM_BUILD_LOCK:
            os.makedirs(self.sim_build_dir, exist_ok=True)
            out = os.path.join(self.sim_build_dir, name)
            newest_src = max(os.path.getmtime(d) for d in deps)
            if not (os.path.isfile(out) and os.path.getmtime(out) >= newest_src):
                tmp_out = f"{out}.tmp.{os.getpid()}"
                subprocess.check_call([self.host_cc, *flags, src, "-o", tmp_out])
                os.replace(tmp_out, out)
            return out

    def check_compile(self, arch):
        """Return (available: bool, reason_if_unavailable: str)."""
        if arch in ("arm_m4", "arm_m3", "arm_m0", "arm32_umaal", "arm32_noumaal"):
            return (True, "") if self.arm_gcc else (False, "arm-none-eabi-gcc not found (set PATH or UECC_ARM_BIN)")
        if arch in ("avr_m2560", "avr_m328p", "avr_attiny84", "avr"):
            return (True, "") if self.avr_gcc else (False, "avr-gcc not found (set PATH or UECC_AVR_BIN)")
        if arch in ("msp430_mpy32", "msp430_mpy32_large", "msp430_mpy16", "msp430_sw"):
            if not self.msp_gcc:
                return False, "msp430-elf-gcc not found (set PATH or UECC_MSP430_BIN)"
            if not self.msp_inc:
                return False, "msp430.h support headers not found (set UECC_MSP430_INC)"
            return True, ""
        if arch == "pic18":
            if not self.xc8:
                return False, "xc8-cc not found (set PATH or UECC_XC8)"
            if not self.dfp_pic18:
                return False, "PIC18F-Q_DFP pack not found (set UECC_MPLAB_PACKS)"
            return True, ""
        if arch == "pic24":
            if not self.xc16:
                return False, "xc16-gcc not found (set PATH or UECC_XC16)"
            if not self.dfp_pic24 and not self.pic24_gld:
                return False, "PIC24F-GA-GB_DFP pack not found (set UECC_MPLAB_PACKS)"
            return True, ""
        if arch == "dspic33ck":
            if not self.xcdsc:
                return False, "xc-dsc-gcc not found (set PATH or UECC_XCDSC)"
            if not self.dfp_33ck:
                return False, "dsPIC33CK-MP_DFP pack not found (set UECC_MPLAB_PACKS)"
            return True, ""
        if arch == "dspic33a":
            if not self.xcdsc:
                return False, "xc-dsc-gcc not found (set PATH or UECC_XCDSC)"
            if not self.dfp_33a or not self.pic33a_gld:
                return False, "dsPIC33AK-MC_DFP pack not found (set UECC_MPLAB_PACKS)"
            return True, ""
        if arch in ("mips_mx", "mips"):
            if not self.xc32:
                return False, "xc32-gcc not found (set PATH or UECC_XC32)"
            if not self.dfp_m32mx:
                return False, "PIC32MX_DFP pack not found (set UECC_MPLAB_PACKS)"
            return True, ""
        if arch == "mips_mm":
            if not self.xc32:
                return False, "xc32-gcc not found (set PATH or UECC_XC32)"
            if not self.dfp_m32mm:
                return False, "PIC32MM-GPM-0XX_DFP pack not found (set UECC_MPLAB_PACKS)"
            return True, ""
        if arch == "x64_gcc":
            return (True, "") if self.gcc else (False, "gcc not found")
        if arch in ("x64", "gen_w1", "gen_w2", "gen_w4"):
            return (True, "") if self.host_cc else (False, "host C compiler not found (set CC or UECC_HOST_CC)")
        if arch == "x64_clang":
            return (True, "") if self.clang else (False, "clang not found")
        if arch == "x64_gxx":
            return (True, "") if self.cxx else (False, "g++/clang++ not found")
        if arch == "arm32_qemu":
            return (True, "") if self.arm_linux_cc else (False, "arm-linux-gnueabi(hf)-gcc not found (set UECC_ARM_LINUX_CC)")
        if arch == "rv32":
            return (True, "") if self.riscv_gcc else (False, "riscv64/riscv32-unknown-elf-gcc not found (set PATH or UECC_RISCV_BIN)")
        if arch == "rv64":
            return (True, "") if (self.riscv_gcc and self.riscv_has_64) else (False, "riscv64-unknown-elf-gcc not found (set PATH or UECC_RISCV_BIN)")
        raise ValueError(f"Unknown arch: {arch}")

    def check_runtime(self, arch, need_timing=False):
        """Return (available: bool, reason_if_unavailable: str) for execution targets."""
        ok, reason = self.check_compile(arch)
        if not ok:
            return False, reason
        if arch in ("arm_m4", "arm_m3", "arm_m0"):
            if not self.qemu_system_arm:
                return False, "qemu-system-arm not found"
            if need_timing and not (self.arm_size and os.path.isfile(self.arm_size)):
                return False, "arm-none-eabi-size not found"
            return True, ""
        if arch == "arm32_qemu":
            return (True, "") if self.qemu_arm else (False, "qemu-arm not found")
        if arch == "avr":
            if not (self.avr_objcopy and os.path.isfile(self.avr_objcopy)):
                return False, "avr-objcopy not found"
            if need_timing and not (self.avr_size and os.path.isfile(self.avr_size)):
                return False, "avr-size not found"
            if not self.host_cc:
                return False, "host C compiler not found (needed to build avr_full_sim)"
            return True, ""
        if arch in ("msp430_mpy32", "msp430_mpy32_large", "msp430_mpy16", "msp430_sw"):
            if need_timing and not (self.msp_size and os.path.isfile(self.msp_size)):
                return False, "msp430-elf-size not found"
            if not self.host_cc:
                return False, "host C compiler not found (needed to build msp430sim)"
            return True, ""
        if arch == "pic24":
            if not self.pic24_gld:
                return False, "p24FJ1024GB610.gld linker script not found"
            if not self.host_cc:
                return False, "host C compiler not found (needed to build pic24sim)"
            return True, ""
        if arch in ("pic18", "dspic33a"):
            if not self.host_cc:
                return False, f"host C compiler not found (needed to build {arch} simulator)"
            return True, ""
        if arch == "mips":
            if not self.qemu_mipsel:
                return False, "qemu-mipsel not found"
            if need_timing:
                if not (self.xc32_size and os.path.isfile(self.xc32_size)):
                    return False, "xc32-size not found"
                if not (self.xc32_nm and os.path.isfile(self.xc32_nm)):
                    return False, "xc32-nm not found"
                if not self.host_cc:
                    return False, "host C compiler not found (needed to build qcount)"
            return True, ""
        if arch in ("rv32", "rv64"):
            qemu = self.qemu_riscv32 if arch == "rv32" else self.qemu_riscv64
            if not qemu:
                return False, f"qemu-riscv{'32' if arch == 'rv32' else '64'} not found"
            if need_timing:
                if not (self.riscv_size and os.path.isfile(self.riscv_size)):
                    return False, "riscv*-size not found"
                if not (self.riscv_nm and os.path.isfile(self.riscv_nm)):
                    return False, "riscv*-nm not found"
                if not self.host_cc:
                    return False, "host C compiler not found (needed to build qcount)"
            return True, ""
        if arch in ("x64_gcc", "x64", "x64_clang", "x64_gxx", "gen_w1", "gen_w2", "gen_w4"):
            if need_timing and not self.host_size:
                return False, "size utility not found"
            return True, ""
        raise ValueError(f"Unknown runtime arch: {arch}")


def cdefs(curves):
    return [f"-DuECC_SUPPORTS_{c}={1 if c in curves else 0}" for c in ALL8]


def parse_gnu_size(size_bin, obj, env=None):
    lines = subprocess.check_output([size_bin, obj], text=True, env=env).splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
            return dict(text=int(parts[0]), data=int(parts[1]), bss=int(parts[2]))
    raise RuntimeError(f"Could not parse size output from {size_bin}:\n" + "\n".join(lines))


def parse_pic_sym(out, sym):
    key = sym.lstrip("_")
    m = re.search(rf"\b_?{key}\s*=\s*(?:0x)?([0-9a-fA-F]+)", out)
    assert m, f"Could not parse {sym} from:\n{out}"
    s = m.group(1)
    return int(s, 16) if "0x" in m.group(0) else int(s)


def select_targets(all_targets, requested, check_fn):
    """Filter targets by availability and optional --arches list.

    If --arches was explicitly given and a requested target is unavailable, raise SystemExit.
    Otherwise return (available_targets, skipped_list).
    """
    if requested:
        unknown = [a for a in requested if a not in all_targets]
        if unknown:
            raise SystemExit(f"Unknown target(s): {', '.join(unknown)}. Valid: {', '.join(all_targets)}")
        chosen = requested
    else:
        chosen = list(all_targets)

    avail = []
    skipped = []
    for a in chosen:
        ok, reason = check_fn(a)
        if ok:
            avail.append(a)
        else:
            skipped.append((a, reason))

    if requested and skipped:
        msg = "\n".join(f"  {a}: {r}" for a, r in skipped)
        raise SystemExit(f"Requested target(s) unavailable:\n{msg}")
    return avail, skipped


def print_target_status(avail, skipped):
    print(f"Available targets ({len(avail)}): {', '.join(avail) if avail else '(none)'}")
    if skipped:
        print(f"Skipped targets   ({len(skipped)}):")
        for a, r in skipped:
            print(f"  - {a:18s}: {r}")
