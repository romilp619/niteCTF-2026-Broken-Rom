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

