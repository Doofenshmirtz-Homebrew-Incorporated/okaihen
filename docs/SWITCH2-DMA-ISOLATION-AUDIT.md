# Switch 2 (Tegra239 / GA10F) GPU/FECS & Companion-Engine Isolation Audit

Offline static audit paired with live hardware telemetry from `FECS-D11 v3` (`pid=217`, `tag=3d44`), cross-checked against historical Switch 1 mitigations ([Switch System Flaws](https://switchbrew.org/wiki/Switch_System_Flaws)).

---

## 1. Live Hardware Verdict — `FECS-D11 v3` (`tag=3d44`)

On retail Switch 2, FECS microcode method `0x67` (helper `0x509` `xdld`, `target_sel=3` `sysncoh`, `+0x409a3c = 0xc0`) completed 18/18 reads with zero hangs, `PFB MMU_FAULT_STATUS = 0`, `MEM_TARGET = 0 -> 0`, and full gate/`D[0x200]`/mailbox/`HOST_INT_ENABLE` restoration.

### 1.1 WPR1 / WPR2 / LOCK Bounds (`0x1fa814..0x1fa830`)

| Register | Offset | Live Value (`tag=3d44`) | Decoded Meaning |
|---|---|---|---|
| `WPR_ALLOW_READ` | `+0x1fa814` | `0x00000cc0` | Read-allow mask |
| `WPR_ALLOW_WRITE` | `+0x1fa818` | `0x08000cc0` | Write-allow mask |
| `WPR1_ADDR_LO` | `+0x1fa81c` | `0x00800000` | `0x00_8000_0000` (`<< 8` per `nvservices 0xe5f34..0xe5f4c`) |
| `WPR1_ADDR_HI` | `+0x1fa820` | `0x00807e00` | `0x00_807e_ffff` (`7.875 MiB`) |
| `WPR2_ADDR_LO` / `HI` | `+0x1fa824` / `+0x1fa828` | `0x1ffffe00` / `0x00000000` | Disabled |
| `LOCK_ADDR_LO` / `HI` | `+0x1fa82c` / `+0x1fa830` | `0x00000000` / `0x00000000` | Disabled |

WPR1 covers only `0x00_8000_0000..0x00_807e_ffff`; WPR1/WPR2/LOCK are **not** causing the `0xffffffff` reads in DRAM.

### 1.2 Exact FECS Untranslated Physical-Read Allowlist (`sysncoh`)

| Physical Range | Region | Live `tag=3d44` Result |
|---|---|---|
| `0x00_8200_0000 .. 0x00_833f_ffff` | **Window #1 (OPEN)** — 20 MiB NVRM carveout | `0x00_8309_0000 -> 0x4e56524d` (`"NVRM"`, MATCH) |
| `0x00_8340_0000 .. 0x00_d6ff_ffff` | `System` pool (`0x80000000 + SystemPhysicalMemoryLimit 0x56b00000 = 0x00_d6b0_0000`) | `0x00_8340_0000`, `0x00_9000_0000`, donor heap `0x00_aac0_0000`, `0x00_b000_0000`, `0x00_d000_0000`, `0x00_d600_0000` → all **`0xffffffff`** |
| `0x00_d700_0000 .. 0x00_d7ff_ffff` | **Window #2 (OPEN)** — ≤16 MiB `ARB_CTX_PTR` / GPU-internal pool | `0x00_d700_0000 -> 0x0`, `ARB_CTX_PTR` `0x00_d7e0_3000 -> 0x0`, `+0x200` (`0x00_d7e0_3200`) -> **`0xdf801407`** (`NV_RAMIN_PAGE_DIR_BASE_LO`), `+0x210 -> 0x0` |
| `0x00_d800_0000 .. 0x03_7fff_ffff` | General / `Application` DRAM + GPU page tables (`CURRENT_CTX`, `PFB_MMU_cb8` PDB) | `0x00_d800_0000`, `0x00_e000_0000`, `0x00_f000_0000`, `0x01_0000_0000`, `0x01_8000_0000`, `0x02_0000_0000`, `0x03_0000_0000`, plus `0x03_3c..`/`0x03_70..`/`0x03_75..` → all **`0xffffffff`** |

`target_sel=0` (VRAM, `MEM_TARGET=0x80000002`) stalled FECS in `tag=711d`/`78a8` (`PFB MMU_FAULT_100e4c=0x83090000`, `100e54=0xd7602cc0`/`0xd7002cc0`), confirming GA10F iGPU has no discrete VRAM aperture.

---

## 2. Option A1 — Window #2 Origin & FECS `+0x409a3c` (`0x28f00`)

### 2.1 FECS Microcode `+0x409a3c` (`0x28f00`, `fecs_fuc6.asm`)

- **Virtual-mode & context-switch instance-block paths** (`0x37eb` lines 5297–5306; `0x4968` / `0x4d31` lines 6865–6875, 6893, 7237–7258): pack `(VEID + 0x40) & 0xff` (`0x40`, **bit 7 = 0**) into `+0x409a3c`. Before `0x4968`, `0x4d31` binds `ARB_CTX_PTR = 0x90000000 | ptr28` and issues `ARB_CTX_CMD = 7` (`LOAD_CHAN`).
- **Untranslated physical-bypass paths** — method `0x67` (`0x36a1` line 5160) and PRI whitelist (`0x38f1` line 5450): hardcode **`+0x409a3c = 0xc0`** (`0x80 | 0x40`, **bit 7 = 1**).

### 2.2 Window #2 (`0x00_d700_0000..0x00_d7ff_ffff`) & `nvkernel` Allocation Paths

- Window #2 sits immediately above `SystemPhysicalMemoryLimit` (`0x00_8000_0000 + 0x56b00000 = 0x00_d6b0_0000`). Across 5 separate boots, FECS `ARB_CTX_PTR` always landed in `0x00_d7xx_3000` (`0x00d7003000`, `0x00d7603000`, `0x00d7a03000`, `0x00d7e03000`).
- Disassembly of `SystemDump/nvkernel` (`ACID pool_part=2`, `flags=0x49`) shows **zero** `svc #0x01` (`svcSetHeapSize`) instructions. Stock `nvkernel` obtains GPU-visible memory strictly via:
  1. Static `0x82000000` NVRM carveout (`SVC 0x55`);
  2. `SVC 0x90` `MapInsecurePhysicalMemory` (`0xc460 -> 0x146a20`, 6 MiB) — matching the `0x00_d7xx_xxxx` `InsecurePhysicalMemory` / `ARB_CTX_PTR` pool;
  3. Client `TransferMemory` (`0x2e9bc -> 0x1487e0 -> SVC 0x51`);
  4. Client `RemoteRegion` / `KProcess` mapping (`SVC 0x84` / `SVC 0x81`).

---

## 3. Option A2 — `SystemDump/tsec.autogen` (`040000000000008d`) SMMU & MMIO Audit

The Switch 1 TSEC SMMU-bypass (`TFBIF_TRANSCFG` / `NV_PTSEC_TFBIF_TRANSCFG`) class is completely closed on Switch 2:

- **Scope & KAC:** `tsec.autogen` (`tsec.nss`, `.text = 0x22b04` B) serves only HDCP (`tsec:m`, `IHdcpSession` / `HdcpAdapter`), is isolated from `nvservices`, and only emits privileged SVCs `0x40/41/43/44/45/53/55/56/57/59`.
- **Carveout & EL3 lock (`0xca60 -> 0xc2a0`):**
  - Maps `0x15500000` (`0x3000` B) via `SVC 0x55`.
  - Maps `0x80d00000` (1 MiB GSC carveout) via `SVC 0x55`, copies `0x40000` B firmware (`0xee80`), flushes with `dc civac + dsb sy` (`0xef20..0xef30`), and locks `0x80d00000` in EL3 via `spl:nv` vtable[+80] (`w1 = 4`, cmd `6000(4)` at `0xc328`).
- **Strict SMMU `DevAS` (`0xc3c0`):**
  - Creates a 2 MiB `DevAS` (`0xd0000000..0xd0200000`, `SVC 0x56` at `0xc3fc`), attaches `DeviceName 0x16` (`SVC 0x57` at `0xc418`), and maps only `0x3000` B (12 KiB) of its own buffer at `IOVA 0xd0000000` (`SVC 0x59`, `perm=0x10003`, `0xc43c`).
- **Hardcoded 6-offset MMIO whitelist (`0x1d6a0` read, `0x1d780` write):**
  - Every MMIO access inside `0x15500000` is checked against exactly 6 offsets — `0x11c0`, `0x11c4`, `0x1c00`, `0x1c04`, `0x1c80`, `0x1c84` (DMEM/EMEM/CMDQ/MSGQ) — and panics via `udf #32774` on any other offset. There are **zero** `TFBIF_TRANSCFG` or SMMU-bypass writes.

---

## 4. Option A3 — `SystemDump/nvservices` MC Pages, `TransferMemory`, & Private SVCs

### 4.1 Five MC Pages in `nvservices` KAC (`0x02c10000..0x02c50000`)

- `0x5e3cc`, `0x1125ec`, `0x1126c0`: read `PA 0x02c1064c` (`<< 20`, VPR/MC carveout size/base; live-proven `0x00000000`).
- `0x110d20`, `0x110d3c`, `0x110d58`: pass `0x02c10000` (indices 2, 4, 5) alongside `0x1381e000`, `0x01f20000`, `0x0f110000` into `0x10e5c0 -> 0x10e720` (HWPM / PerfMon SOC counter aperture table, range-checked against per-block allowlists).

### 4.2 `TransferMemory` Zero-Scrub + Cache Flush Before Unmap (`SVC 0x51` / `0x52`)

- **Map (`0x1f22c -> 0x300`):** Single `SVC 0x51` (`MapTransferMemory`) wrapper (`0x1f210..0x1f24c`).
- **Unmap / Finalize (`0x1ee30` / `0x1ed30`):** `0x1ee30` issues `SVC 0x52` (`0x1ee74`); `0x1ed30` finalizes/unmaps (`0x1ed80`) and closes the handle (`0x1edd4`), panicking on nonzero errors.
- **Scrubbing verified across all 4 teardown callers (`0x22a30`, `0x309dc`, `0x2396c`, `0x371a0`):** Every teardown path executes:
  1. `memset(va, 0, size)` via `bl 0x1272e0` (`w1 = wzr` explicitly at `0x22a34`, `0x309e0`, `0x23970`; verified `0x1272e0` is byte/word `memset`);
  2. Full-range `dc civac` + `dsb sy` loop (`0x22a48..0x22a94`, `0x309f4..0x30a38`, `0x2397c..0x239c0`, `0x371b0..0x371f4`), bracketed with `tpidrro_el0 + 260` set `1 -> 0`;
  3. `bl 0x1ee30` (`UnmapTransferMemory`) followed by `bl 0x1ed30` (`Finalize`/`CloseHandle`).

This confirms the Switch 1 `6.0.0` `nvservices` `TransferMemory` scrubbing mitigation is present on Switch 2.

### 4.3 Switch 2 Private Memory SVCs in `nvservices`

- `0x45340` (`SVC 0x90`), `0x453e0` (`SVC 0x91`, panic on error), `0x45420` (`SVC 0x84`, error-maps `0xce01`/`0xd001`/`0xd401`/`0xe401`/`0xfa01`), and 17 `SVC 0x85` unmap call sites (`0x269cc..0x2fd88`, `0x45504`).

---

## 5. Summary Matrix vs. Historical Switch 1 Flaw Classes

| Historical Switch 1 Class | Switch 2 Hardware / Firmware Status | Evidence |
|---|---|---|
| Untranslated GPU/FECS DMA to arbitrary DRAM (pre-Mariko) | **Mitigated in silicon** — confined to `0x00_8200_0000..0x00_833f_ffff` and `0x00_d700_0000..0x00_d7ff_ffff`; all other DRAM returns `0xffffffff` silently | `FECS-D11 v3` (`tag=3d44`) live sweep; `fecs_fuc6.asm` `+0x409a3c=0xc0` |
| TSEC SMMU bypass (`TFBIF_TRANSCFG`) | **Closed** — HDCP-only `tsec.autogen`, 12 KiB `DevAS 0x16`, EL3 `spl:nv` lock, 6-offset MMIO whitelist | `SystemDump/tsec.autogen` `0xca60`/`0xc2a0`/`0xc3c0`/`0x1d6a0`/`0x1d780` |
| `nvservices` `TransferMemory` un-scrubbed unmap (`< 6.0.0`) | **Mitigated** — `memset(0)` + `dc civac` + `dsb sy` before every `SVC 0x52` unmap | `SystemDump/nvservices` `0x22a30`/`0x309dc`/`0x2396c`/`0x371a0` -> `0x1272e0` -> `0x1ee30`/`0x1ed30` |
| `nvservices` MC carveout MMIO (`0x02c1..0x02c5`) | **Read-only VPR check + allowlisted HWPM** (`0x02c1064c = 0x0`) | `SystemDump/nvservices` `0x5e3cc`/`0x110d20`/`0x10e5c0`; live `tag=3d44` |
