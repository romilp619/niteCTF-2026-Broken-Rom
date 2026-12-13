# Broken Rom — repairing a ROM by turning its own integrity check against the corruptor

| | |
|---|---|
| **Event** | niteCTF 2026 |
| **Challenge** | Broken Rom |
| **Category** | Reverse Engineering |
| **Final points** | 50 (dynamic scoring, 373 solves) |
| **Author of writeup** | R0W8L — team KernelKittens |
| **Challenge author** | kmadscientist |
| **Flag** | `nite{Bru71n_4w4y}` |

## TL;DR

> We get a custom VM (`vm`), a ROM for it with 1020 corrupted bytes (`brokenrom.nte`), and the tool that broke it (`corrupt`). The corruptor XORs the ROM's bytecode with 17 masks taken from the encrypted flag, then 1003 more masks from a PCG64 stream seeded by those 17. It never touches the ROM's **nibble-parity section**. That section gives us the low nibble of every mask. A 2^41 brute-force through FNV-1a → splitmix64 → PCG64 gives back the 17 masks, which repairs the ROM (SHA-256 verified). The same 17 masks are `f(encflag)`. Brute-forcing the vm's `time()` seed and using the repaired vm as an oracle, byte by byte, gives the flag. Running `corrupt(fixed.nte, encflag)` then reproduces the handout ROM **byte for byte**.

## Challenge description & artifacts

> *Someone broke my rom. Thankfully they left behind the tool they used. Can you fix it?*
> *I might give you something good if you succeed*
>
> - encflag has a length of 17 bytes.
> - flag.sha256 contains the sha256 hash of the flag without any new lines, computed as `printf '%s' "$(cat flag.txt)" | sha256sum`

| File | Size | Type | SHA-256 |
|---|---:|---|---|
| `vm` | 19 192 | ELF64 x86-64, stripped | `cd8b1728…2656c925f` |
| `corrupt` | 10 984 | ELF64 x86-64, stripped | `db539a46…01db31d8a3` |
| `brokenrom.nte` | 1 570 | custom ROM ("nite" magic) | `e8a4aa53…881c8fbc0a8450` |
| `flag.sha256` | 65 | text | `9d4dd314…f8c39e02d05` |
| `CHALLENGE.md` | 353 | text | — |

Note that `encflag` is **not** shipped. We only know it is 17 bytes long.

Both binaries link against `libcrypto.so.4` (symbol version `OPENSSL_4.0.0`), which current distros don't ship yet. A 7-line shim that exports `SHA256@OPENSSL_4.0.0` and forwards to the system `libcrypto.so.3` makes both run unmodified (`solver/sha256_shim.c`).

### Solve roadmap

1. **Recon and ROM format.** Map out the `.nte` container shared by `vm` and `corrupt` (Steps 1–2).
2. **Reverse the corruptor.** 17 direct masks plus a PCG64 stream seeded by them (Steps 3–4).
3. **Find the leak.** The VM's nibble-parity section survives corruption and gives the low nibble of every mask (Steps 5–6).
4. **Brute-force 2^41.** Recover the 17 masks, regenerate the stream and repair the ROM with a SHA-256 check (Steps 7–8).
5. **Attack the encryption.** Recover the `time()` key and use the VM as an oracle to read the flag (Steps 9–11).
6. **Prove it.** Re-corrupt with the author's tool and get the handout back byte for byte (Step 11).

![Figure 0 — Attack path overview](./screenshots/step_00_attack_path_overview.png)
*Figure 0 — Attack path overview. Each stage turns one leak into the next secret, and every arrow was re-executed for this writeup.*

---

## Step 1 — Recon: what do we actually have?

We start by listing the handout, hashing every file and poking both binaries. `corrupt` needs an *original* ROM, an *encflag* file and an output path. It refuses the broken ROM ("not the original rom"), so it validates its input somehow. `vm brokenrom.nte` exits silently with status 1. The VM also rejects the ROM, so we need to know exactly what both programs check.

![Figure 1 — Handout inventory, hashes and first contact with both binaries](./screenshots/step_01_recon.png)
*Figure 1 — Handout inventory, hashes and first contact with both binaries. Both tools reject the broken ROM.*

## Step 2 — The .nte ROM format

The loaders of both binaries (`corrupt` fcn.00401269, `vm` fcn.00402686) parse the file the same way. They read a 4-byte magic, 32 bytes, then two sections whose lengths come from the file size L: `(2L−80)/6 = 510` and `(2L−80)/3 = 1020`, with a 4-byte field between them. The 32 bytes are `SHA256(data)`. The 1020-byte section is the VM bytecode. The 510-byte section is exactly one **nibble** per bytecode byte, which is suspicious and becomes the key to the whole challenge.

![Figure 2 — Hexdump of the ROM header and section boundaries](./screenshots/step_02_rom_layout.png)
*Figure 2 — Hexdump of the ROM header and section boundaries, decoded with `layout.py`. The second "nite" at 0x222 marks the start of the data section.*

| Offset | Size | Field | Touched by `corrupt`? |
|---|---:|---|---|
| `0x000` | 4 | magic `nite` | no |
| `0x004` | 32 | `SHA256(data)` | no (it is *verified* on input) |
| `0x024` | 510 | parity: low nibble of `d[i] ^ d[i-3]`, 2 per byte | **no** |
| `0x222` | 4 | entry / second `nite` | no |
| `0x226` | 1020 | VM bytecode `data[]` | **yes, all 1020 bytes** |

## Step 3 — Reversing `corrupt`: two corruption loops

`corrupt` first checks `SHA256(data) == header` (hence "not the original rom"). It then runs two loops over the data section:

1. **Direct masks (i < 17).** `m = f(encflag[i])`, `data[i] ^= m`, and every `m` is folded into an FNV-1a-64 hash.
2. **Stream masks (17 ≤ i < 1020).** The FNV hash seeds splitmix64. Four outputs form a 128-bit PCG64 state and increment, with multiplier `0x2360ed051fc65da4_4385df649fccf645`. Each XSL-RR output gives `m = f((out >> 32) & 0xff)` and `data[i] ^= m`.

`f` (fcn.004011f6) is `1<<(2x&6) ^ 1<<((x>>2)&7) ^ 1<<(x>>5)`, so every mask has 1 or 3 bits set and only **60** distinct masks exist. The SHA-256 header and the 510-byte parity section are **written back untouched**.

![Figure 3 — Annotated r2 disassembly of corrupt's two loops](./screenshots/step_03_corrupt_disasm.png)
*Figure 3 — Annotated r2 disassembly of corrupt's two loops: FNV-1a over the direct masks, then the PCG64 XSL-RR stream.*

## Step 4 — The whole corruption pipeline in one picture

So every one of the 1020 corrupted bytes is a deterministic function of **17 unknown masks**. If we recover those 17 masks, we repair the whole ROM. And because `m[i] = f(encflag[i])`, those masks are also our only view of the encrypted flag.

![Figure 4 — Data-flow of corrupt](./screenshots/step_04_corruption_pipeline.png)
*Figure 4 — Data-flow of corrupt. Everything in purple depends only on the 17 direct masks. Green and yellow sections survive corruption.*

Here is `corrupt` reconstructed as C-like pseudocode from Figure 3. Every constant comes from the binary:

```c
// corrupt <input_rom> <encflag_file> <output_rom>
if (SHA256(data, 1020) != rom.sha) die("not the original rom");
uint64_t h = 0xcbf29ce484222325;                       // FNV-1a 64 offset basis
for (i = 0; i < 17; i++) {                             // 17 = len(encflag)
    m = f(encflag[i]);   data[i] ^= m;   h = (h ^ m) * 0x100000001b3;
}
s1 = splitmix64(&h); s2 = splitmix64(&h); s3 = splitmix64(&h); s4 = splitmix64(&h);
u128 st = s1:s2, inc = s3:(s4 | 1);
for (i = 17; i < 1020; i++) {
    o = rotr64(hi(st) ^ lo(st), hi(st) >> 58);        // PCG64 XSL-RR output
    st = st * 0x2360ed051fc65da4_4385df649fccf645 + inc;
    data[i] ^= f((o >> 32) & 0xff);
}
write("nite", rom.sha, rom.parity, rom.entry, data);   // header + parity copied verbatim
```

## Step 5 — Reversing the VM's integrity check (the "aha!")

Why does `vm` reject the broken ROM? In fcn.00402849 it:

1. compares `SHA256(data)` with the header, then
2. builds `out[i+3] = d[i+3] ^ d[i]` (a 3-byte delta, with the first 3 bytes copied as-is), then
3. calls fcn.00402786, which packs the **low nibble** of every `out[i]` into 510 bytes, and `memcmp`s that against the parity section.

So the parity section stores `lo4(d[i] ^ d[i−3])` for the **original** data, and `corrupt` never touches it. Undoing the delta gives `lo4(original[i])` for all 1020 bytes. XOR that with the broken byte and we get `lo4(mask[i])` for every position, **including the 1003 PCG64 stream positions**. That is a 4012-bit fingerprint of the unknown seed.

![Figure 5 — vm's integrity check](./screenshots/step_05_vm_integrity.png)
*Figure 5 — vm's integrity check: SHA-256, 3-byte delta, then nibble packing compared against the parity section.*

## Step 6 — Stage 1: leaking the low nibble of every mask

`stage1_parity.py` unpacks the 1020 nibbles, undoes the delta and XORs with the broken data. It writes `DIFF[1020]` (low nibble of each mask) to `diff.h`. For the first 17 positions, only masks in the image of `f` with the right low nibble are possible: 1 to 8 candidates per byte, **2.9 × 10¹² ≈ 2^41** tuples in total. The 1003 stream nibbles are a filter that no wrong seed survives (a random guess passes one position with p ≈ 0.12).

```text
nib[i]       = (parity[i/2] >> 4*(i%2)) & 0xF          # unpack, low nibble first
lo(orig[i])  = nib[i]                    (i <  3)
lo(orig[i])  = nib[i] ^ lo(orig[i-3])    (i >= 3)       # undo the 3-byte delta
DIFF[i]      = lo(broken[i]) ^ lo(orig[i]) = lo(mask[i])
```

Here are the first bytes of the data section worked through by hand. The last column is the full mask, which we only learn after Step 8. Its low nibble always equals `DIFF`.

| i | broken `d[i]` | parity nibble | `lo(orig[i])` | `DIFF[i]` | full mask (Step 8) |
|---:|---|---:|---:|---:|---|
| 0 | `0x3b` | 9 | 9 | 2 | `0x02` |
| 1 | `0x17` | 7 | 7 | 0 | `0x10` |
| 2 | `0x64` | 0 | 0 | 4 | `0x64` |
| 3 | `0x52` | 11 | 11⊕9 = 2 | 0 | `0x70` |
| 4 | `0x86` | 1 | 1⊕7 = 6 | 0 | `0x80` |
| 5 | `0x8c` | 0 | 0⊕0 = 0 | 12 | `0x8c` |
| 17 | `0x22` | 14 | 14⊕0 = 14 | 12 | `0x4c` (PCG64 stream) |

![Figure 6 — Stage 1 output](./screenshots/step_06_parity_leak.png)
*Figure 6 — Stage 1 output: all 1020 mask nibbles recovered, and the size of the remaining search.*

## Step 7 — Stage 2: an early-abort brute-force kernel

For every candidate tuple we fold FNV-1a incrementally while recursing, so each leaf costs one multiply. We then run splitmix64 ×4 and step PCG64, comparing the low nibble of each produced mask with `DIFF[17..]`. Wrong seeds die after about 1.1 steps on average, so the 2^41 sweep is fast. During the CTF we also wrote a HIP port (`gbrute.hip`) for an AMD GPU. The CPU/OpenMP version shown here is what we re-ran for this writeup.

![Figure 7 — The heart of mask_brute.c](./screenshots/step_07_brute_kernel.png)
*Figure 7 — The heart of `mask_brute.c`: recursion with an incremental FNV-1a hash, then the 1003-nibble PCG64 filter with early abort.*

**Why this is fast enough.** A wrong seed survives one filter position with p ≈ 0.12. So the expected number of PCG64 steps per candidate is 1 / (1 − 0.12) ≈ 1.14, and the cost is dominated by the four splitmix64 calls. The first two free positions are collapsed into one OpenMP loop (6 × 8 = 48 independent slices for the full space), so the work spreads evenly over all cores. A false positive would have to match all 1003 nibbles (probability ≈ 2^−3069). One hit therefore means *the* answer, before we even check SHA-256.

| Run (8 cores, shared box) | Tuples | Wall time |
|---|---:|---:|
| `./mask_brute 2,16` (Figure 8) | 6.07 × 10¹⁰ | 123.0 s |
| full space, extrapolated | 2.91 × 10¹² | ≈ 1–1.5 h |

## Step 8 — Stages 2+3: exactly one hit, and a SHA-256-verified ROM

For this writeup we re-ran the brute-force on the slice `m0=2, m1=16` (6.07 × 10¹⁰ tuples, 1/48 of the space). It took 123.0 s on 8 cores, and the full sweep extrapolates to roughly 1–1.5 h. It prints **one** hit. `stage3_rebuild.py` regenerates all 1020 masks from those 17, XORs them out, and the repaired data hashes **exactly** to the header's SHA-256. `corrupt` now accepts `fixed.nte` as "the original rom".

![Figure 8 — Live brute-force hit and ROM repair](./screenshots/step_08_mask_bruteforce.png)
*Figure 8 — Live brute-force hit, then ROM repair: fixed data SHA-256 == header, and corrupt accepts the repaired ROM.*

The 17 recovered direct masks are `f(encflag[i])`. `f` is many-to-one, so they do **not** pin down `encflag`:

| i | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| mask | 2 | 16 | 100 | 112 | 128 | 140 | 49 | 13 | 81 | 84 | 49 | 13 | 194 | 98 | 97 | 1 | 112 |
| preimages | 8 | 14 | 4 | 4 | 8 | 2 | 4 | 4 | 6 | 6 | 4 | 4 | 2 | 2 | 4 | 14 | 4 |

That leaves about 2.4 × 10¹¹ possible `encflag` values and no key, so we have to attack the VM's encryption itself.

## Step 9 — Stage 4: anti-debug, and recovering the time() key

The 17 masks are `f(encflag[i])`, so the next target is how the repaired VM produces `encflag`. Running `vm fixed.nte` with a `flag.txt` writes an `encflag` file, but:

- **Anti-debug.** fcn.0040346a reads `TracerPid:` from `/proc/self/status` and calls `ptrace(PTRACE_TRACEME)` twice. Under `ltrace` the VM exits without writing any `encflag`, so attaching a tracer is a dead end. We hook libc with `LD_PRELOAD` instead, which needs no tracer.
- **Time-keyed.** The ciphertext depends on `time()`. Changing the clock by one second changes everything.

We know `f(enc("nite{"))` must equal the first five recovered masks `[2,16,100,112,128]`. `fsrv.so` is an `LD_PRELOAD` fork-server. Its constructor runs before `main` and forks one child per candidate timestamp, with `time()` hooked. It then checks the five masks. Eight workers sweep a 13-day window, 2026-11-12 → 2026-11-25 UTC (1 123 200 candidates, 536 s) and find **one** timestamp: `1795326274` = 2026-11-22 05:44:34 UTC (11:14:34 IST).

![Figure 9 — ltrace trips the anti-debug, and the fork-server finds the seed](./screenshots/step_09_time_seed.png)
*Figure 9 — Under ltrace the VM bails (no encflag). With time() hooked, one second changes the ciphertext. The fork-server scan finds the single matching timestamp.*

## Step 10 — Stage 5: the VM as a chained-cipher oracle

Experiments with `time()` fixed show that `enc[i]` depends on `flag[0..i]` only. Changing byte *k* changes ciphertext bytes ≥ *k* and leaves earlier bytes alone. So we extend the flag one character at a time and keep every character with `f(enc[i]) == mask[i]`. Because `f` is many-to-one, several branches survive. `flag.sha256` breaks the tie at the end.

![Figure 10 — stage5_flag.py](./screenshots/step_10_solver_logic.png)
*Figure 10 — `stage5_flag.py`: depth-first search driven by the real VM binary, with SHA-256 as the final judge.*

## Step 11 — The flag, and a full-circle proof

The DFS makes 30,075 oracle calls and keeps 240 mask-consistent candidates. Exactly one matches `flag.sha256`: **`nite{Bru71n_4w4y}`**. As a final check we feed the repaired ROM and our `encflag` back into the author's own `corrupt` tool. The output is **byte-for-byte identical** to the shipped `brokenrom.nte`, which confirms every stage of the solve end to end.

![Figure 11 — Live flag recovery and full-circle proof](./screenshots/step_11_flag.png)
*Figure 11 — Live flag recovery, SHA-256 match, and corrupt(fixed.nte, encflag) == brokenrom.nte.*

## Flag

**`nite{Bru71n_4w4y}`** → `printf '%s' 'nite{Bru71n_4w4y}' | sha256sum` = `dac067921f749e7519a2c522922bf8313e8f63d178ccedddda1de9d7bc72f01e` ✔ (matches `flag.sha256`)

## Key takeaways

- **Integrity data is a side channel.** A checksum or parity that the attacker leaves intact is a clean witness of the original data. Here 510 bytes of nibble parity leaked 4 bits of every mask.
- **Seeded PRNG streams are only as strong as their seed.** 1003 "random" masks collapse to 17 unknowns. A long, cheap filter (each step kills ~88% of wrong seeds) makes a 2^41 search practical.
- **Reuse the target's own code as an oracle.** We never re-implemented the VM's cipher. An `LD_PRELOAD` time hook plus a fork-server constructor turned the binary into a fast and correct oracle, and it also side-stepped the `ptrace`/TracerPid anti-debug.
- **Close the loop.** Running the author's `corrupt` on our answer and getting the exact handout ROM back proves the result instead of hoping the flag is right.

---

## Appendix — Full solver source

Everything lives in `solver/`. `./solve.sh` builds the shims, runs all six stages and ends by printing the flag. `./solve.sh --full` sweeps the whole 2^41 space instead of the demo slice.

### solve.sh

*Orchestrates every stage*

```bash
#!/bin/bash
# Broken Rom (niteCTF 2026) - full reproducible solve.  R0W8L / KernelKittens
#   ./solve.sh          -> quick mode: brute only the slice m0=2,m1=16 (~2 min on 8 cores; whole run ~15 min)
#   ./solve.sh --full   -> sweep the whole 2^41 mask space (~1-1.5 h on 8 cores; GPU: gbrute.hip)
set -e; cd "$(dirname "$0")"
gcc -shared -fPIC -O2 -Wl,--version-script=shim.map -Wl,-soname,libcrypto.so.4 -o libcrypto.so.4 sha256_shim.c
gcc -shared -fPIC -O2 -o ftime.so ftime.c; gcc -shared -fPIC -O2 -o fsrv.so fsrv.c
echo "== stage 1: parity leak";  python3 stage1_parity.py brokenrom.nte
gcc -O3 -march=native -fopenmp -o mask_brute mask_brute.c
echo "== stage 2: mask brute-force"
if [ "$1" = "--full" ]; then OUT=$(./mask_brute); else OUT=$(./mask_brute 2,16); fi; echo "$OUT"
MASKS=$(echo "$OUT" | grep '\[HIT\]' | head -1 | sed 's/.*masks: //; s/ /,/g')
echo "== stage 3: repair ROM";   python3 stage3_rebuild.py "$MASKS"
echo "== stage 4: time() scan";  T=$(./stage4_timescan.sh 1794441600 1795564800 | tee /dev/stderr | grep -o '[0-9]\{10\}$' | tail -1)
echo "== stage 5: flag";         python3 stage5_flag.py "$T" "$MASKS"
echo "== stage 6: full circle";  LD_LIBRARY_PATH=. ./corrupt fixed.nte encflag rebuilt.nte && cmp rebuilt.nte brokenrom.nte && echo "IDENTICAL - flag: $(cat flag.txt)"
```

### sha256_shim.c

*libcrypto.so.4 compatibility shim (build: gcc -shared -fPIC -Wl,--version-script=shim.map)*

```c
// vm/corrupt link against "libcrypto.so.4" (OPENSSL_4.0.0) which distros don't ship yet.
// Tiny shim exporting SHA256@OPENSSL_4.0.0 that forwards to the system libcrypto.so.3.
#include <stddef.h>
#include <dlfcn.h>
typedef unsigned char*(*fn)(const unsigned char*,size_t,unsigned char*);
unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md){
  static fn r=0; if(!r){void*h=dlopen("libcrypto.so.3",RTLD_NOW); r=(fn)dlsym(h,"SHA256");} return r(d,n,md);}
```

### common.py

*ROM parser + exact re-implementation of corrupt (f, FNV-1a, splitmix64, PCG64)*

```python
# Shared helpers for the Broken Rom solver (niteCTF 2026) - R0W8L / KernelKittens
import hashlib, struct

def f(x):
    """The corrupt tool's byte->mask map: XOR of three one-hot bits (popcount 1 or 3)."""
    return ((1 << ((2*x) & 6)) ^ (1 << ((x >> 2) & 7)) ^ (1 << (x >> 5))) & 0xFF

def parse_rom(path):
    """nite | sha256(data) | parity[ (2L-80)/6 ] | entry(4) | data[ (2L-80)/3 ]"""
    b = open(path, 'rb').read()
    assert b[:4] == b'nite', 'bad magic'
    L = len(b)
    np_ = (2*L - 80) // 6          # parity section length  (510 for L=1570)
    nd  = (2*L - 80) // 3          # data / bytecode length (1020)
    rom = dict(raw=b, magic=b[:4], sha=b[4:36], parity=b[36:36+np_],
               entry=b[36+np_:40+np_], data=b[40+np_:40+np_+nd], data_off=40+np_)
    return rom

MASK64 = (1 << 64) - 1
def splitmix64(state):
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return state, z ^ (z >> 31)

PCG_MULT = (0x2360ED051FC65DA4 << 64) | 0x4385DF649FCCF645
def pcg64_xslrr(st):
    hi, lo = st >> 64, st & MASK64
    x, r = hi ^ lo, hi >> 58
    return ((x >> r) | (x << ((64 - r) & 63))) & MASK64

def fnv1a(masks):
    h = 0xCBF29CE484222325
    for m in masks:
        h = ((h ^ m) * 0x100000001B3) & MASK64
    return h

def stream_masks(direct, n_total):
    """Re-implements corrupt: 17 direct masks, then n_total-17 masks from the PCG64 stream."""
    s = fnv1a(direct)
    s, s1 = splitmix64(s); s, s2 = splitmix64(s); s, s3 = splitmix64(s); s, s4 = splitmix64(s)
    st, inc = (s1 << 64) | s2, (s3 << 64) | (s4 | 1)
    out = list(direct)
    for _ in range(len(direct), n_total):
        o = pcg64_xslrr(st)                      # output of the *current* state ...
        st = (st * PCG_MULT + inc) & ((1 << 128) - 1)   # ... then advance
        out.append(f((o >> 32) & 0xFF))
    return out
```

### stage1_parity.py

*Stage 1: parity leak -> DIFF[]*

```python
#!/usr/bin/env python3
"""Stage 1 - abuse the ROM's own integrity section to learn the low nibble of every corruption mask.

vm (fcn.00402849 / fcn.00402786) checks:   parity == pack_low_nibbles( delta3(data) )
where delta3(d)[i] = d[i] ^ d[i-3]  (i >= 3)  and pack stores one 4-bit nibble per data byte.
corrupt only touches the data section, never the parity section -> the parity is a clean witness.
"""
import sys
from common import parse_rom, f
rom = parse_rom(sys.argv[1] if len(sys.argv) > 1 else 'brokenrom.nte')
par, data = rom['parity'], rom['data']
nib = [(par[i // 2] >> (4 * (i % 2))) & 0xF for i in range(2 * len(par))]   # low nibble first
orig_lo = []
for i in range(len(data)):            # undo the 3-byte delta on the nibble stream
    orig_lo.append(nib[i] if i < 3 else nib[i] ^ orig_lo[i - 3])
diff = [(data[i] & 0xF) ^ orig_lo[i] for i in range(len(data))]   # low nibble of each XOR mask
bad = sum(1 for i in range(3, len(data)) if ((data[i] ^ data[i-3]) & 0xF) != nib[i])
print(f'[+] parity section  : {len(par)} bytes -> {len(nib)} nibbles (1 per data byte)')
print(f'[+] data section    : {len(data)} bytes, parity-violating positions: {bad}')
print(f'[+] mask low nibbles: {len(diff)} recovered  (first 17: {diff[:17]})')
img = sorted({f(x) for x in range(256)})
nc = [len({m for m in img if m & 0xF == diff[i]}) for i in range(17)]
tot = 1
for c in nc: tot *= c
print(f'[+] |image of f|     : {len(img)} distinct masks')
print(f'[+] candidates/byte : {nc}')
print(f'[+] search space    : {tot:,} (~2^{tot.bit_length()-1}) direct-mask tuples')
from collections import Counter
cnt = Counter(f(x) & 0xF for x in range(256)); pm = sum((v/256)**2 for v in cnt.values())
import math
print(f'[+] filter          : {len(data)-17} PCG64 stream nibbles, P(random match)={pm:.3f}/byte -> FP ~ 2^-{int(-(len(data)-17)*math.log2(pm))}')
with open('diff.h', 'w') as fh:
    fh.write('static const unsigned char DIFF[%d]={%s};\n' % (len(diff), ','.join(map(str, diff))))
print('[+] wrote diff.h')
```

### mask_brute.c

*Stage 2: 2^41 mask brute-force (OpenMP)*

```c
// Stage 2 - brute-force the 17 direct masks (CPU/OpenMP port of our HIP kernel gbrute.hip)
// For each candidate tuple: FNV-1a -> splitmix64 x4 -> PCG64 (XSL-RR) and compare the low
// nibble of every generated mask with DIFF[17..1019]. Wrong guesses die after ~1 step.
// usage: ./mask_brute [m0,m1,...]   (optional fixed prefix = run one outer slice only)
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif
#include "diff.h"
typedef unsigned __int128 u128;
static inline int f(int x){return ((1<<((2*x)&6))^(1<<((x>>2)&7))^(1<<(x>>5)))&0xff;}
static inline uint64_t sm(uint64_t*s){uint64_t z=(*s+=0x9e3779b97f4a7c15ULL);
  z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL; z=(z^(z>>27))*0x94d049bb133111ebULL; return z^(z>>31);}
static int cand[17][8], nc[17], pre[17], npre=0;
static int check(uint64_t h){                       // 1003-nibble PCG64 filter
  uint64_t s=h, s1=sm(&s), s2=sm(&s), s3=sm(&s), s4=sm(&s);
  u128 st=((u128)s1<<64)|s2, inc=((u128)s3<<64)|(s4|1);
  const u128 M=((u128)0x2360ed051fc65da4ULL<<64)|0x4385df649fccf645ULL;
  for(int i=17;i<1020;i++){
    uint64_t H=st>>64, L=(uint64_t)st, x=H^L; unsigned r=H>>58;
    uint64_t o=(x>>r)|(x<<((64-r)&63));
    if((f((o>>32)&0xff)&15)!=DIFF[i]) return 0;
    st=st*M+inc;
  }
  return 1;
}
static long long hits=0;
static void rec(int i,uint64_t h,int*ms){
  if(i==17){ if(check(h)){
      #pragma omp critical
      { printf("[HIT] seed=%016llx masks:",(unsigned long long)h);
        for(int k=0;k<17;k++) printf(" %d",ms[k]); printf("\n"); fflush(stdout); hits++; } }
    return; }
  for(int k=0;k<nc[i];k++){ ms[i]=cand[i][k]; rec(i+1,(h^cand[i][k])*0x100000001b3ULL,ms); }
}
int main(int argc,char**argv){
  for(int i=0;i<17;i++){int seen[256]={0};nc[i]=0;
    for(int x=0;x<256;x++){int m=f(x); if((m&15)==DIFF[i]&&!seen[m]){seen[m]=1;cand[i][nc[i]++]=m;}}}
  if(argc>1){ char*t=strtok(argv[1],","); while(t){pre[npre++]=atoi(t); t=strtok(0,",");} }
  uint64_t h=0xcbf29ce484222325ULL; int ms0[17];
  for(int i=0;i<npre;i++){ ms0[i]=pre[i]; h=(h^pre[i])*0x100000001b3ULL; }
  long double space=1; for(int i=npre;i<17;i++) space*=nc[i];
  printf("[*] fixed prefix: %d masks, enumerating %.0Lf tuples on %d threads\n",npre,space,
#ifdef _OPENMP
    omp_get_max_threads()
#else
    1
#endif
  ); fflush(stdout);
  int a=npre, b=npre+1;                              // parallelise over two positions
  #pragma omp parallel for collapse(2) schedule(dynamic)
  for(int x=0;x<nc[a];x++) for(int y=0;y<nc[b];y++){
    int ms[17]; memcpy(ms,ms0,sizeof ms); ms[a]=cand[a][x]; ms[b]=cand[b][y];
    uint64_t hh=(((h^ms[a])*0x100000001b3ULL)^ms[b])*0x100000001b3ULL;
    rec(b+1,hh,ms);
  }
  printf("[*] done, %lld hit(s)\n",hits); return 0;
}
```

### stage3_rebuild.py

*Stage 3: regenerate masks, repair ROM, verify SHA-256*

```python
#!/usr/bin/env python3
"""Stage 3 - regenerate all 1020 masks from the 17 recovered ones, repair the ROM, verify SHA-256."""
import sys, hashlib
from common import parse_rom, stream_masks
rom = parse_rom('brokenrom.nte')
direct = [int(x) for x in sys.argv[1].split(',')]
masks = stream_masks(direct, len(rom['data']))
fixed = bytes(d ^ m for d, m in zip(rom['data'], masks))
out = rom['raw'][:rom['data_off']] + fixed
open('fixed.nte', 'wb').write(out)
print('[+] header sha256   :', rom['sha'].hex())
print('[+] broken data sha :', hashlib.sha256(rom['data']).hexdigest())
print('[+] fixed  data sha :', hashlib.sha256(fixed).hexdigest())
print('[+] MATCH' if hashlib.sha256(fixed).digest() == rom['sha'] else '[-] mismatch')
print(f'[+] bytes repaired  : {sum(1 for m in masks if m)} / {len(masks)}  -> wrote fixed.nte')
```

### ftime.c

*time() hook*

```c
// LD_PRELOAD: pin time() to $FT so the vm's encryption key is reproducible
#include <time.h>
#include <stdlib.h>
time_t time(time_t*t){ time_t v=strtoll(getenv("FT"),0,0); if(t)*t=v; return v; }
```

### fsrv.c

*Stage 4: LD_PRELOAD fork-server for the time() scan*

```c
// Stage 4 helper - LD_PRELOAD fork-server for the time() scan.
// The constructor runs *before* vm's main(): it forks one child per candidate timestamp,
// each child returns into vm's normal main() with time() hooked, encrypts flag.txt='nite{'
// and writes encflag; the parent checks f(encflag[i]) against the 5 recovered masks.
#define _GNU_SOURCE
#include <time.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
static long long FT;
time_t time(time_t*t){ if(t)*t=FT; return FT; }
static int f(int x){return ((1<<((2*x)&6))^(1<<((x>>2)&7))^(1<<(x>>5)))&0xff;}
static const int M[5]={2,16,100,112,128};           // masks of "nite{"
__attribute__((constructor)) static void srv(void){
  char*lo=getenv("LO"); if(!lo) return;
  long long L=atoll(lo),H=atoll(getenv("HI")),S=atoll(getenv("STEP")),O=atoll(getenv("OFF"));
  for(long long t=L+O;t<H;t+=S){
    pid_t p=fork();
    if(p==0){FT=t; unsetenv("LO"); return;}       // child: run the real vm with time()=t
    int st; waitpid(p,&st,0);
    FILE*fp=fopen("encflag","rb"); unsigned char e[64]; int n=fp?fread(e,1,64,fp):0; if(fp)fclose(fp);
    if(n>=5){int ok=1; for(int i=0;i<5;i++) if(f(e[i])!=M[i]){ok=0;break;}
      if(ok){printf("[HIT] time() = %lld\n",t);fflush(stdout);}}
  }
  _exit(0);
}
```

### stage4_timescan.sh

*Stage 4 driver*

```bash
#!/bin/bash
# Stage 4 - find the timestamp the author's vm run used (8 parallel fork-server workers)
# usage: ./stage4_timescan.sh LO HI
B=$(cd "$(dirname "$0")" && pwd); LO=$1; HI=$2; W=8
echo "[*] scanning time() in [$LO, $HI)  ($((HI-LO)) candidates, $W workers)"
for w in $(seq 0 $((W-1))); do
  d=$(mktemp -d); cp "$B/fixed.nte" "$d/"; printf 'nite{' > "$d/flag.txt"
  (cd "$d" && LO=$LO HI=$HI STEP=$W OFF=$w LD_PRELOAD=$B/fsrv.so LD_LIBRARY_PATH=$B "$B/vm" fixed.nte) &
done; wait; echo "[*] scan complete"
```

### stage5_flag.py

*Stage 5: vm-as-oracle DFS + SHA-256*

```python
#!/usr/bin/env python3
"""Stage 5 - the vm is a chained byte cipher: enc[i] depends on flag[0..i] (+ time key).
Use the real vm as an oracle, extend the flag one byte at a time, keep every byte whose
ciphertext maps to the recovered mask f(enc[i]) == mask[i], then let SHA-256 pick the winner."""
import os, subprocess, hashlib, sys, tempfile, shutil
from common import f
B = os.path.dirname(os.path.abspath(__file__))
T = sys.argv[1]
MASKS = [int(x) for x in sys.argv[2].split(',')]
TARGET = open(os.path.join(B, 'flag.sha256')).read().split()[0]
W = tempfile.mkdtemp(); shutil.copy(os.path.join(B, 'fixed.nte'), W)
ENV = dict(os.environ, LD_PRELOAD=os.path.join(B, 'ftime.so'), LD_LIBRARY_PATH=B, FT=T)
CS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz!@#$%^&*-+?.'
calls = 0
def enc(s):
    global calls; calls += 1
    open(os.path.join(W, 'flag.txt'), 'w').write(s)
    subprocess.run([os.path.join(B, 'vm'), 'fixed.nte'], cwd=W, env=ENV, stdin=subprocess.DEVNULL)
    return open(os.path.join(W, 'encflag'), 'rb').read()
cands = []
def dfs(p):
    if len(p) == len(MASKS) - 1:
        s = p + '}'
        if f(enc(s)[-1]) == MASKS[-1]: cands.append(s)
        return
    for c in CS:
        if f(enc(p + c)[len(p)]) == MASKS[len(p)]: dfs(p + c)
dfs('nite{')
print(f'[+] {calls} oracle calls, {len(cands)} mask-consistent candidates')
for s in cands:
    if hashlib.sha256(s.encode()).hexdigest() == TARGET:
        print('[+] sha256 match  :', TARGET)
        print('[+] FLAG          :', s)
        open(os.path.join(B, 'flag.txt'), 'w').write(s)
        open(os.path.join(B, 'encflag'), 'wb').write(enc(s))
        break
```


