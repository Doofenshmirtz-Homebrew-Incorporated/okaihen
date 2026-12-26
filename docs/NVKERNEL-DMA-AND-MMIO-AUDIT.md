# Switch 2 `nvkernel` DMA / EL1 Boundary Walkthrough & MMIO-to-DMA Architecture Audit

> **Status:** Static disassembly proven across `SystemDump` (`nvkernel`, `nvservices`, `Bus`, `pcie`, `host1x`, `gsv1/3/4`, `vi2.autogen`, `audio`, `sdcard`, `gc`, `usb.gen2`, `tsec.autogen`, `hid`, `ptm.prod`) + `ns2research/evidence/modules/`. Live hardware confirmation noted explicitly where verified.
> **Rules:** Zero guesses; every offset, SVC, and KAC entry cited directly from firmware binaries or live logs.

---

## 1. Executive Architectural Answer

1. **Two completely separate DMA translation planes exist on Switch 2 (Tegra239 / GA10F):**
   - **Plane 1 — GPU GMMU (EL0-managed by `nvkernel`, raw 37-bit PAs from EL1 `SVC 0x81`):**
     `nvkernel` (`040000000000004f`) is the **only** sysmodule on Switch 2 authorized for `SVC 0x81` / `SVC 0x82`. Despite its KAC authorizing `SVC 0x56..0x5c`, `nvkernel` contains **zero** ARM SMMU (`DevAS`) traps. Instead, `nvkernel` asks EL1 to pin client or self pages via `SVC 0x81`, receives raw physical extents `(PA_base, VA_base, size)`, writes those **raw 37-bit physical addresses** directly into GA10F's 5-level 49-bit GPU page tables (`5eb20`), hands PDB physical addresses (`KDriverSession 504/507`) and NVRM carveout PAs (`0x82000000..0x83400000`, `KDriverSession 406/407/408`) to `nvservices`, and executes all GPU L2/FB flush, MMU TLB invalidate, and CBC clear operations through its 4 private BAR0 pages (`0x17070000`, `0x17100000`, `0x17140000`, `0x1717e000`).
     **`nvkernel` is therefore the EL0 GMMU hypervisor for GA10F:** GPU DMA engines (PGRAPH, 4× LCE copy engines, Host FIFO) traverse `nvkernel`'s GMMU page tables directly to MC/GSC physical addresses, while `nvservices`'s `DeviceName 0x10` `DevAS` (`0x116e2c`) is the shared `/dev/nvmap` / Host1x SMMU space passed to `host1x` via TIPC cmd 2.
   - **Plane 2 — ARM SMMU (EL1-managed, `SVC 0x56..0x5c`, MMIO `0x12000000` EL1-only):**
     **100% of non-GPU bus-master DMA engines** reachable from EL0 (`Bus` GPCDMA, `pcie` RP/NVMe/WLAN/Eth, `host1x` CDMA/VIC/NVDEC/NVENC, `gsv1/3/4`, `vi2` NVDISPLAY, `audio` APE ADMA+ADSP, `sdcard` SDMMC, `gc`, `usb.gen2` XHCI, `tsec`) bind an EL1 `DeviceAddressSpace` via `SVC 0x57` (`AttachDeviceAddressSpace`) and map DMA buffers into IOVA space via `SVC 0x59` (`MapDeviceAddressSpaceByForce`) or `SVC 0x5a` (`MapDeviceAddressSpaceAligned`). **Zero** non-GPU MMIO modules expose an un-SMMU'd bus-master DMA path.

---

## 2. `nvkernel` (`040000000000004f`) Complete EL1 & DMA Walkthrough

### 2.1 Private SVCs (`0x80`–`0x91`) & Transfer Memory (`0x51`/`0x52`)

All private SVC wrappers live at `nvkernel` `.text` `0x248..0x344` (`SHA-256 33338b00…4c409`):

| SVC | Wrapper | Exact ABI (Observed from Disassembly) | Caller Count | Exact Role in `nvkernel` |
|---|---|---|---|---|
| `0x80` | `0x318` | `svc #0x80(x0=va, x1=size, w2=mask, w3=value) -> w0` | 8 | Sets/clears Switch 2 memory attribute bit `0x20` (pin/DMA-eligible attribute). Verified live on BSS/Heap (`attr 0x0 -> 0x20 -> 0x0`). |
| `0x81` | `0x320` (`0x324`) | `svc #0x81(w1=proc_handle, x2=va, x3=size) -> w0, x1=pa_base, x2=va_base, x3=extent_size` | **6** | **Pins & queries contiguous physical run** in EL1. Accepts **either `0xffff8001` (self) OR a copied client `KProcess` handle**! Actual PA at `req_va` is `pa_base + (req_va - va_base)`. Refcounted/pinned in EL1 until `SVC 0x82`. |
| `0x82` | `0x340` | `svc #0x82(w0=proc_handle, x1=va, x2=size) -> w0` | **17** | **Unpins / releases** EL1 physical extent acquired by `SVC 0x81` for the matching `(proc_handle, va, size)`. Failure during rollback/free is fatal (`0x40034`, `0x40110`). |
| `0x84` | `0x248` | `svc #0x84(w0=client_proc_handle, x1=remote_va, x2=size) -> w0` | **1** (`0x148cd4`) | Maps client-donated memory into `nvkernel`'s **`RemoteRegion`** (`svcGetInfo` ids `29/30`, 4 GiB ASLR window). Error map (`0x148ce8`): `0xce01`→`0x1203`, `0xd001`/`0x10801`→`0x1003`, `0xd401`→`0x3ec03`, `0xe401`→`0x3ea03`, `0xfa01`→`0x40603`. |
| `0x85` | `0x250` | `svc #0x85(w0=client_proc_handle, x1=remote_va, x2=size) -> w0` | **15** (`0xdd860..0xe780c`, `0x148da4`) | Unmaps `RemoteRegion` mapping created by `SVC 0x84`. Nonzero return asserts (`0x148dbc`). |
| `0x90` | `0x308` | `svc #0x90(x0=aslr_va, x1=size) -> w0` | 1 (`0x146d14`) | `MapInsecurePhysicalMemory`: allocates insecure physical RAM into ASLR region (used at startup `c160 -> 0x146a20` for 6 MiB `0x395000` physical pool). |
| `0x91` | `0x310` | `svc #0x91(x0=aslr_va, x1=size) -> w0` | 1 (`0x146db4`) | `UnmapInsecurePhysicalMemory`: releases `SVC 0x90` mapping. |
| `0x51`/`0x52` | `0x2d8`/`0x2e0` | `MapTransferMemory` / `UnmapTransferMemory` | 1 / 2 (`0x148bec`, `0x148650`, `0x148744`) | Used by `KTransferedInsecureMemoryAllocator` / `KTransferedSecureMemoryAllocator` for client-donated TransferMemory pools. |

### 2.2 All Six `SVC 0x81` (`PinAndQueryPhysicalExtent`) Paths in `nvkernel`

Every single physical address that ever enters a GA10F GPU page table (outside the fixed `0x82000000` / `0x60000000` reserved ranges) originates from one of these **six** call sites:

1. **`0xc500` (`c160` startup — 6 MiB insecure pool):**
   `SVC 0x90(va, 6 MiB)` → `SVC 0x80(va, 6 MiB, 0x20, 0x20)` → loop `SVC 0x81(0xffff8001, cur_va, rem)` → retains up to 16 largest contiguous extents in `0x395000` + 1536-bit page bitmap `0x395298`.
2. **`0x3fecc` (`3fe40` concrete page-table backing allocator, `vtable 0x180180`):**
   Caps requests at 64 KiB (`0x10000`), allocates page-aligned CPU heap → `SVC 0x80(va, sz, 0x20, 0x20)` → `SVC 0x81(0xffff8001, va, sz)` → trims suffix if `extent_size < requested` → returns `{cpu_base, len, pa_group0}` to `3e080` (4 KiB page pool) and `61b80` (256 B subpage pool for 64 KiB leaves).
3. **`0xdf41c` (`KRemoteMemoryAllocator`, `0xdf260..0xdf660` — client-donated page-table backing):**
   - Calls `0x148de0(0x185778, &va, stub_0xa80 -> 0x148cc0 -> SVC 0x84, client_proc_handle, size [64K..256K], align 0x40000)` to map client pages into `nvkernel`'s `RemoteRegion` (`InfoType 29/30`).
   - Pins with `SVC 0x80(remote_va, size, 0x20, 0x20)` (`0xdf3e4`).
   - Loops `SVC 0x81(0xffff8001, remote_va + off, rem)` (`0xdf41c`), requiring each returned `extent_size` to be **64 KiB aligned** (`and x9, x8, #0xffff`, storing up to 4 × 64 KiB PA group bases at `[x29, #-32..#-8]`).
   - Rollback/free calls `0xe28d0` (`SVC 0x82`), `SVC 0x80(mask=0x20, val=0)`, and `SVC 0x85`.
4. **`0x53eac` (`53c60` client memory registration — `Worker 101`, `KGsv 101`, `KDriver 101`):**
   - **Key finding:** `nvkernel` does **NOT** map client DMA buffers into `nvkernel`'s own VA space and does **NOT** call `SVC 0x80` on them.
   - Instead, `0x53ea0..0x53eac` loads the **copied client `KProcess` handle** (`ldr w1, [x8]`) and loops `SVC 0x81(client_proc_handle, client_va, rem)`.
   - For each contiguous physical run `(pa_base, va_base, extent_size)`, it computes `pa_start = pa_base + (cur_va - va_base)` (`0x53ec4`/`0x53ee0`), allocates a `0x60`-byte extent node, and inserts `[pa_start, pa_end]` into the global physical-interval RB-tree via `0xf640` (rejecting overlapping registrations with `0x200f3` and rolling back via `SVC 0x82(client_proc_handle, ...)` at `0x53f3c`).
5. **`0x32ea4` (`KGsvSession` cmd 32, `0x32c80`):**
   Loads client `KProcess` handle (`ldr w1, [x27]` at `0x32ea0`), calls `SVC 0x81(client_proc_handle, va, rem)` to pin/query physical extents for GSV surface/context backing, with `SVC 0x82` cleanup at `0x33120`.
6. **`0x471cc` (`KUserWorkerSession` cmd 103, `0x46aa0`):**
   Secondary/sub-range client memory registration path calling `SVC 0x81` on client process extents (with `SVC 0x82` rollback at `0x475fc`/`0x47674`/`0x47a28`).

### 2.3 All Four `nvkernel` BAR0 MMIO Pages — 100% Decoded

Scanning all 19 non-ISH `dsb sy` sites in `nvkernel` recovers **every single hardware register** `nvkernel` touches across its 4 `SVC 0x55` BAR0 pages (`0x187188..0x1871a0`):

| KAC PA (`0x1000` RW) | Global | Hardware Block | Exact Offsets & Operations (Proven from Disassembly) |
|---|---|---|---|
| **`0x017070000`** | `0x187188` | **`NV_UFLUSH`** (`BAR0 + 0x070000`, FB/L2 Sysmem Flush) | `0x10a98..0x10b2c`: Write `w24` → `dsb sy` → poll `(val & 3) == 0` (5 µs `SVC 0x0b` sleep) sequentially on **`+0x000`** (`FB_FLUSH`), **`+0x010`** (`L2_SYSMEM_INVALIDATE`), **`+0x004`** (`L2_FLUSH_DIRTY`). |
| **`0x017100000`** | `0x187190` | **`NV_PFB_PRI_MMU_INVALIDATE`** (`BAR0 + 0x100000`) | `0x113d4..0x11550`: Poll **`+0xc80`** (`(val & 0x00ff0000) != 0`), write **`+0xcb8`** (`(pdb_pa >> 8) | 2` for specific AS), write **`+0xcbc`** (`0x80000001` specific / `0x80000003` global), poll **`+0xc80`** (`(val & 0x8000) != 0`). |
| **`0x017140000`** | `0x187198` | **`NV_PLTCG_LTC0..3_LTSS_CBC_CTRL`** (`BAR0 + 0x140000`) | `0x139a0..0x13a6c`: Polls all 4 LTC partitions **`+0x46c`**, **`+0x66c`**, **`+0x86c`**, **`+0xa6c`** (stride `0x200`) until `(val & mask) == 0`. |
| **`0x01717e000`** | `0x1871a0` | **`NV_PLTCG_LTCS_LTSS_CBC_CTRL`** (`BAR0 + 0x17e000`, Broadcast CBC) | `0x13560..0x135b0`: Writes `start & 0xfffff` to **`+0x270`** (`CBC_CTRL_2` MIN), `(end-1) & 0xfffff` to **`+0x274`** (`CBC_CTRL_3` MAX) → `dsb sy` → RMW sets bit 2 (`0x4`, CLEAR) in **`+0x26c`** (`CBC_CTRL_1`) → `dsb sy` → calls `0x139a0(..., 0x4)` to poll LTC0..3 completion. |

### 2.4 NVRM Carveout (`0x82000000`) & Shared `0x60000000` Aperture

- **`0x082000000..0x083400000` (20 MiB, `nvkernel` KAC `1871b0..187290`):**
  Split into **8 numbered regions (`1..8`)**: `0x82000000+0x40c00` (WPR2 ACR/GPCCS/FECS), `0x82041000+0x1000`, `0x82042000+0x1000` (ctxsw desc), `0x82050000+0x1000000` (16 MiB pool, 256 B units, RB-tree node #449), `0x83050000+0x40000`, `0x83090000+0x1000` (NVRM header), `0x83091000+0x2000`, `0x83093000+0x10000`.
  - `nvservices` does **not** map `0x82000000` in its KAC; it queries region physical bases via **`KDriverSession 406`** (`0x119560`, returns `[x8, #392]` = PA) and reads/writes contents via **`KDriverSession 407`/`408`** (`0x119830`/`0x119b70`, `DC CIVAC` + `dsb sy` + `memcpy`).
- **`0x060000000..0x061bfffff` (28 MiB = 448 × 64 KiB blocks):**
  - `nvkernel` `c160` (`0xd020..0xd080`) populates 448 RB-tree interval records (`0x1872e0`, stride `0x40`) covering `0x60000000..0x61bfffff` (physical range below DRAM base `0x80000000`, alongside the 16 MiB pool `0x82050000..0x8304ffff`).
  - `vi2.autogen` (`0400000000000063`) maps the **exact same 28 MiB** in its KAC (`MapRange PA=0x060000000 sz=0x01c00000 RW`) and initializes its display/memory range descriptor at `0x269c54` (`0x60000000`). This is Tegra239's shared **28 MiB Display / GPU physical memory aperture** (e.g., SysRAM / framebuffer / CBC-adjacent carveout tracked in `nvkernel`'s physical-interval tree so GPU mappings can target display/reserved surfaces without colliding with DRAM extents).
- **GPU DMA End-to-End (`nvservices` ↔ `nvkernel`):**
  - `nvkernel` `KDriverSession 501..507` (`0x11a2c0..0x11b4c0`) manage GPU Address Spaces (`AS` class-2 / class-4 tokens) and return root PDB physical addresses (`0x11aa94` / `0x11ab10`), which `nvservices` writes into GPU channel Instance Blocks (in `0x82000000` via `KDriverSession 408` or GPU-mapped buffers).
  - `nvkernel` `KDriverSession 1001` (`0x11ba80`) triggers GPU flush/TLB/CBC hardware state machines (`0x10a60` / `0x11080` / `0x13560`).
  - `nvkernel` PTEs (`5eb20`) encode `(PA >> 4) & 0x1ffffff00` (37-bit raw PA, `PA >> 37 == 0` checked on publication). `nvservices` never calls `SVC 0x59` in its BAR0 GPU driver (`0x50000..0xf0000`) — its only `SVC 0x57`/`0x59` path (`0x116a00..0x116fd0`) attaches `DeviceName 0x10` for `/dev/nvmap` and donates the `DevAS` handle to `host1x` via TIPC cmd 2.

---

## 3. Complete Switch 2 MMIO-to-DMA Architecture Survey (All 16 KAC-MMIO Sysmodules)

Decoding all **68** `SystemDump/*/exefs/main.npdm` KAC descriptors proves that **exactly 16 sysmodules** map any hardware MMIO or reserved physical RAM. Every MMIO-programmed DMA surface is accounted for below:

| # | Module (TID) | MMIO / RAM KAC Apertures | DMA Engine(s) | Exact MMIO-to-DMA Mechanism & EL1 Isolation |
|---:|---|---|---|---|
| 1 | **`nvkernel`** (`0x4f`) | `0x17070/100/140/17e000` (4 BAR0 pages) + `0x82000000` (20 MiB) | **GA10F GMMU** (owns page tables, flush, TLB inv, CBC) | **Zero SMMU calls.** EL0 GMMU hypervisor: all PTE PAs come from EL1 `SVC 0x81` (`PinAndQueryPhysicalExtent`) or reserved `0x82000000`/`0x60000000`. EL3 GSC blocks CPU/GPU access to TZ/NVDEC/TSEC carveouts. |
| 2 | **`nvservices`** (`0x19`) | `0x17000000` (`144 MiB` BAR0) + `0x13e40000` (Host1x ch) + 22 HWPM/MC pages (`0x1f2..1fa`, `0x2b8..2bb`, `0x2c1..2c5`, `0xf10a..f14d`, `0x1381e`) | **PGRAPH, 4× LCE Copy Engines, Host FIFO, `NV_PGSP` (`0x110000`)** | BAR0 schedules GPU engines via GMMU (PDBs from `nvkernel` `KDrv 504/507`) & GSP (`CMDQ`/`MSGQ` `+0x110c00..+0x110c84`). ACR LS-mode locks Falcon DMEM PLM (`0xbadf5488` live-proven on FECS). `DevAS 0x10` (`4 GiB`, `SVC 0x57/59`) handed to `host1x` TIPC cmd 2. |
| 3 | **`Bus`** (`0x0a`) | **`0x02610000..0x02640000`** (4× GPCDMA ch) + GPIO (`0x0220/221/c2f`) + pinmux + I2C/UART/SPI (`0x0318..32d`, `0x0c24..c37`) + `SVC 0x4e` | **Tegra GPCDMA (4 channels: mem↔mem & MMIO↔mem)** | **Direct MMIO-programmed DMA controller** (`0x13044`, `0x17954..0x17c10`): `+0x00 CSR`, `+0x04 STATUS` (bit 31 BUSY), `+0x08 CSRE`, `+0x0c SRC_PTR`, `+0x10 DST_PTR`, `+0x14 HIGH_ADDR`, `+0x18 MC_SEQ`, `+0x1c MMIO_SEQ`, `+0x20 WCOUNT`, `+0x28 WORD_XFER`. **Strictly behind EL1 SMMU `DeviceName 0x02`** (`0x15694`/`0x156b0`, 4 GiB `DevAS`, `SVC 0x59` at `0x158e8`). |
| 4 | **`pcie`** (`0x1d`) | RP 0/1/2 `0x1410/1412/14140000` (`0x11000` ea), ECAM/BAR `0x30/32/34000000` (`+0/40k/80k`), **`0x56600000` (8 MiB)**, `0x03e1..3e8000` | **PCIe RP iATU/eDMA + Endpoint Bus-Master DMA (WLAN `0x0d`, Eth `0x0e`, NVMe microSD Express `0x0f`)** | Attaches `DeviceName 0x0c..0x0f` (`ctrl \| 0xc`, `0x1f7f8`) to **320 MiB `DevAS` (`0x54000000..0x68000000`, `0x1f8b8`)**. Identity-maps 6 MiB of KAC `0x56600000` into IOVA `0x56600000` in 64 KiB `SVC 0x59` chunks (`0x24034..0x2405c`); dynamic client DMA (`cmd 11/12`) allocates from `0x58000000+0x10000000` (256 MiB) via `SVC 0x59`. |
| 5 | **`host1x`** (`0x65`) | `0x13e00000` (Host1x), `0x15340000` (VIC), `0x15480000` (NVDEC), `0x154c0000` (NVENC), `0x80c00000` (1 MiB NVDEC GSC) | **Host1x CDMA pushbuffers, VIC (`0x23`), NVENC (`0x2b`), NVDEC** | Owns 16 MiB `DevAS` (`SVC 0x56/57/5a`) for VIC/NVENC fw & pushbuffers; receives `nvservices` 4 GiB `DevAS` via TIPC cmd 2. Locks `0x80c00000` in EL3 via `spl:nv` cmd 6000(1). |
| 6 | **`gsv1`** (`0x81`) | `0x13e50000` (`0xb000`, Host1x channels) | **Media/Codec Host1x GSV engines (`DeviceName 0x1c+8k`)** | Attaches `0x1c/24/2c/34` to 4 GiB `DevAS` (`SVC 0x56..0x5c`). **Unique private SVCs:** sole sysmodule with **`SVC 0x87` (`0xc9584`) / `SVC 0x88` (`0x43058`/`0xc9604`)** — 2-arg `(x0=VA, x1=size)` wrappers with `0xce01/0xd001/0xd401` mapping for 0x87 and panic-on-error for 0x88; allocator `0xc92c0` maps VA ranges from gsv1's pool object `0xc57988` (secure/protected counterpart of `SVC 0x90/91`), release `0x42f20` waits for `MemoryInfo.device_refcount==0` before SVC 0x88; see [GSV1-SVC87-88-AUDIT.md](GSV1-SVC87-88-AUDIT.md). Plus `SVC 0x80/84/85/90/91`. |
| 7 | **`gsv3` / `gsv4`** (`0x83`/`0x84`) | `0x13e70000` / `0x13e80000` (`0xb000` ea) | **GSV engines (`0x1e+8k`, `0x1f+8k`)** | 4 GiB `DevAS` (`SVC 0x56..0x5c`), Host1x channel pushbuffers strictly IOVA-translated via SMMU. |
| 8 | **`vi2.autogen`** (`0x63`) | `0x13800000` (`0xf0000` NVDISPLAY), `0x13e90000` (Host1x), `0x155c0000`, **`0x60000000` (`0x1c00000` = 28 MiB)**, `0x03990000`, 4 aux pages | **NVDISPLAY DMA pushbuffers/notifiers/scanout (`0x09/0x0a`, `0x20+8k`, `0x21+8k`)** | Attaches display engines via `SVC 0x56..0x5c` (`tegra-smmu` + `SVC 0x90/91`). Shares `0x60000000..0x61bfffff` aperture tracked in `nvkernel` `0x1872e0`. |
| 9 | **`audio`** (`0x14`) | **`0x0a000000` (`0xd40000` = 13.25 MiB APE)** — includes ADMA (`0x0a930000`), ADSP (`0x0a9f0000`), AHUB/AMISC/SRAM | **APE ADMA (`DeviceName 0x01`, 24+ channels) + ADSP (`DeviceName 0x06`, Cortex/DSP core)** | 2× `SVC 0x56/57/58`, 3× `SVC 0x59`, 5× `SVC 0x5c`. Both ADMA channels and the ADSP coprocessor are strictly behind EL1 SMMU `DevAS` (`0x01` & `0x06`). |
| 10 | **`sdcard`** (`0x89`) | `0x03400000` (SDMMC), `0x00104000`, `0x0c360000` | **SDMMC ADMA2 (`DeviceName 0x12`)** (+ NVMe client over `pcie` IPC for microSD Express) | Uses `SVC 0x56/57/5a` (`Aligned` DevAS) for SDMMC DMA; NVMe microSD Express DMA goes through `pcie` `DeviceName 0x0f`. |
| 11 | **`gc`** (`0x62`) | `0x03460000` (GameCard ctrl), `0x02436000` | **GameCard DMA (`DeviceName 0x13`)** | Uses `SVC 0x56/57/5a/5c` (SMMU-isolated). |
| 12 | **`usb.gen2`** (`0x06`) | `0x03610000` (`0x40000` XHCI), `0x03600000` (FPCI), `0x03650000`, `0x0352..0x03558000` (XUSB pad), `0x02d02000`, `0x03810000` RO | **XHCI Host/Device DMA (`DeviceName 0x19/0x1a`)** (`nn::usb::platform::DmaSpace`) | Uses `SVC 0x56/57/58/59/5c` (`0x80000000+0x70000000` SMMU `DevAS`). |
| 13 | **`tsec.autogen`** (`0x8d`) | `0x15500000` (`0x3000` TSEC Falcon), `0x80d00000` (1 MiB TSEC GSC) | **TSEC Falcon DMA (`DeviceName 0x16`)** | `DevAS` at `0xd0000000` (`SVC 0x56/57/59`). Locks `0x80d00000` in EL3 via `spl:nv` cmd 6000(4) (CPU read = fatal `2162-0004` SError). |
| 14–16 | **`hid`** (`0x13`), **`ptm.prod`** (`0x10`) | `hid`: `0x03230000` (UART/I2C); `ptm`: `0x0d280000` RO (`soctherm`), `0x039c0000` | **None** | Zero `SVC 0x56..0x5c` traps in binaries; no bus-master DMA engines mapped. |

### 3.1 Key Takeaway for "MMIO → DMA Access"

- **No EL0 MMIO aperture bypasses EL1/hardware DMA translation.**
  - Every non-GPU MMIO-controlled DMA engine (**GPCDMA** in `Bus`, **PCIe** in `pcie`, **Host1x/VIC/NVDEC/NVENC/GSV/NVDISPLAY** in `host1x`/`gsv*`/`vi2`, **ADMA/ADSP** in `audio`, **SDMMC/GC/XHCI/TSEC**) has its bus transactions forced through the **EL1-only ARM SMMU (`0x12000000`)**. Writing an arbitrary physical address into GPCDMA `SRC_PTR`/`DST_PTR` or a PCIe/Host1x descriptor produces an SMMU translation fault unless that IOVA was explicitly mapped into that device's `DevAS` by EL1 via `SVC 0x59`/`0x5a`.
  - The **only** EL0 process that ever handles raw physical DRAM addresses for DMA is **`nvkernel`** (`SVC 0x81`/`0x82`), which converts EL1-pinned client/self VAs into **GA10F GMMU PTEs** — and even GPU DMA cannot touch EL3-locked MC/GSC carveouts (`0x080000000..0x080e00000`) or ACR-locked Falcon DMEM (`0xbadf5488`).
  - **Highest-value targets for further EL1/DMA research:**
    1. **EL1 `SVC 0x81`/`0x82` & `SVC 0x80`/`0x84`/`0x85` edge cases** under `nvkernel-probe` (pinning requirements, unpinned `SVC 0x81` behavior, multi-extent fragmentation, `x2` VA-base rounding, `TransferMemory`/`IO`/carveout rejection codes).
    2. **EL1 `SVC 0x87`/`0x88` (`gsv1` only)** — Switch 2's private secure physical memory map/unmap pair.
    3. **Live read-only inspection** of `nvkernel`'s 4 BAR0 pages (`0x17070000` `NV_UFLUSH`, `0x17100000` `PFB_MMU`, `0x17140000` `PLTCG`, `0x1717e000` `LTCS_CBC`) and `Bus`'s 4 GPCDMA channels (`0x02610000..0x02640000` `+0x00..+0x28`).

---

## 4. Live Hardware Validation (`nvkernel-probe` `pid=261` & `bus-probe` `pid=262`, 2026-12-23)

Both strictly read-only Phase 4 donor probes completed on retail Switch 2 hardware with **zero crashes, zero SErrors, and zero hardware/NAND writes**.

### 4.1 `nvkernel-probe` (`pid=261`) — EL1 `SVC 0x80`/`0x81`/`0x82` & 4× BAR0 Proof

- **EL1 `SVC 0x80` (`attr 0x20`) is a strict prerequisite for `SVC 0x81`:**
  - `bss_unpinned` (`type=4 CodeMutable`, `attr=0x0`) → `SVC 0x81 = 0x0000d401` (`InvalidCurrentMemory`).
  - `heap_unpin+4k` (`type=5 Heap`, `attr=0x0`) → `SVC 0x81 = 0x0000d401` (`InvalidCurrentMemory`).
  - `rsvd_82000000` (`type=2`, `attr=0x0`) → `SVC 0x81 = 0x0000d401`.
  - `io_17100000` (`type=1`, `attr=0x0`) → `SVC 0x81 = 0x0000d401`.
  - `tmem_unpin` (`TransferMemory` backing `type=4`, `attr=0x1` locked) → `SVC 0x81 = 0x0000d401` and `SVC 0x80(0x20) = 0x0000d401`.
  - `bss_invalid_h` (`INVALID_HANDLE`) → `SVC 0x81 = 0x0000e401` (`InvalidHandle`).
  - **Architectural conclusion:** `attr 0x20` is EL1's explicit `PhysicalAddressQueryable` / GPU-pin-eligible memory attribute. That explains why `nvkernel 53c60` calls `SVC 0x81(client_KProcess_handle, ...)` without calling `SVC 0x80` itself — the client sysmodule (`nvservices`, `gsv1`, `gsv3`, `MiiEdit`, `chat`, etc., which carry `SVC 0x80` in their own KAC) sets `attr 0x20` on its own pages first, and EL1 refuses `SVC 0x81` on any un-attributed, locked `TransferMemory`, IO, or reserved page.
- **Mid-extent `SVC 0x81` `x2` (`VA_base`) contract (`[heap_64k_walk]`):**
  - After `svcSetHeapSize(2M)` (`0x723dc00000`) and `SVC 0x80(0x723dc00000, 0x10000, 0x20, 0x20) = 0x0`, querying at mid-allocation **`0x723dc01000` (`+0x1000`, `size=0xf000`)** returned 1 contiguous run: `rc=0x0`, **`PA=0x00bd801000`**, **`V=0x00723dc01000`**, **`len=0xf000`** (`svc82_fails=0`, `svc80(clr)=0x0`). EL1 starts `V` at the exact requested page and offsets `PA` accordingly within the 2 MiB-aligned physical heap block (`0x00bd800000`).
- **Live read-only snapshot of all 4 `nvkernel` BAR0 pages (zero SError, confirms static decode):**
  - `NV_UFLUSH   (0x17070000)`: `+0x000=0x00000000`, `+0x004=0x00000000`, `+0x010=0x00000000` (all flush bits idle).
  - `NV_PFB_MMU  (0x17100000)`: `+0xc80=0x02018001`, `+0xcb8=0x01ea4012` (PDB PA `0x1ea401000`), `+0xcbc=0x00000001`.
  - `NV_PLTCG    (0x17140000)`: `+0x46c/+0x66c/+0x86c/+0xa6c = 00000000 00000000 00000000 00000000` (all 4 LTC slices idle).
  - `NV_LTCS_CBC (0x1717e000)`: `+0x26c=0x00000000` (`CBC_CTRL_1` idle), **`+0x270=0x0000c001`** (`CBC_CTRL_2` MIN line `0xc001`), **`+0x274=0x0000ffff`** (`CBC_CTRL_3` MAX line `0xffff`) — directly confirming the `0x1717e26c/270/274` broadcast CBC register decode on retail silicon.

### 4.2 `bus-probe` (`pid=262`) — Live GPCDMA Channel Snapshot & `SVC 0x4e`/`0x56`

- **All 4 Tegra GPCDMA channels (`PA 0x02610000..0x02640000`) read cleanly at PL0 (idle, identical reset/default state):**
  - `ch0..ch3`: `CSR=0x08008400`, `STA=0x00000000 (busy=0)`, `CSRE=0x00080000`, `SRC=0x00000000`, `DST=0x00000000`, `HI=0x00000000`, `MC_SEQ=0x03800000`, `MMIO_SEQ=0x2381007f`, `WCNT=0x00000000`, `XFER=0x00000000`.
- **Isolated `Bus` `DevAS` (`SVC 0x56`):** `svcCreateDeviceAddressSpace(0, 4 GiB) = 0x00000000`, `svcAttachDeviceAddressSpace(0xffffffff) = 0x0000f201` (live `DeviceName 0x02` untouched).
- **`SVC 0x4e` (`ReadWriteRegister`, `mask=0`):** PMC (`0x0c360000..+0x2c0`, `0x0c370014`) and MC (`0x02c00050`, `0x02c10050`) all returned `0x00004201` (`KernelError_NotImplemented`; probably a stubbed SVC, not an address-whitelist denial — see `ACTMON-CAR-TRACKER.md` §4.2).

---

## 5. Lifetime tests (built 2026-12-26)

Console results so far:
- `KIP-WATCH` started (tag `8f00`): pids 1-5 and 7-9 `0xfa01`, pid 6 `0x40a01`.
- `GPU-UNMAP`, first build: inconclusive. The positive control read 1/32 words, before any unmap. Cause: SASS-POC's hand-written fallback shader has invalid scheduling fields (`nvdisasm`: undefined value `0x1f`). The 32/32 console proof used `cubin.bin`, not that shader. Both GPU tests now embed that proven kernel.
- `GPU-UNMAP`, fixed build (launcher `615684a8a17666d7`): **`BLOCKED`**. Three controls read 32/32 words with different patterns. While mapped, `0x80` clear was refused (`0xd401`) and unregister was refused (`0x304f3`). After unmap completed, the GPU read faulted (`done=0 fault=1`, 8.9 ms) and returned none of the page. Cleanup reported no error. Covers one 64 KiB uncached mapping read after the completion event; not reads racing the unmap, GPU writes, or other mapping types.
- `GPU-FREE` (same launcher build staged): **`BLOCKED`**. Three controls 32/32. Unmap, unregister and `0x80` clear all returned 0, so nvkernel had dropped its pin by then. The GPU read then faulted (`done=0 fault=1`, 8.9 ms) with no page data. Same limits as above.
- `SVC-SECURE` (pid 218, tag `55f0`): **no anomaly, but the release test did not run.** `0x88` on a normal page, on an unmapped range and with a wrapping size, and `0x87` over a normal page, all returned `0xd401` (InvalidMemoryState). `0x87` on free ASLR space returned `0x10801` for 0x4000, 0x10000 and 0x200000, so there was no real mapping to release wrongly.
  - `0x10801` is kernel result 132, `LimitReached` in Atmosphere (`svc_results.hpp:69`); libnx names it `OutOfResource`. That points to a resource limit rather than a bad address or size. Which limit is not known.
  - Static check (2026-12-26, `re/gsv1_text.bin`): stock gsv1 calls `0x87` only on demand, from one IPC path (`0x35950` → `0xc92c0`), for a page-aligned client size of 2 GiB or less. It picks the VA itself (`0x19160`, alignment 4 KiB/64 KiB/2 MiB by size) and calls `0x87(va, size)` through wrapper `0xc9570`. The wrapper retries up to 64 times on `0xd401` (address in use) and aborts on any other error, including `0x10801`, so stock gsv1 never expects a limit here. gsv1's policy has no `0x30`/`0x31`, so the donor cannot read its resource limit directly.
  - Next build (donor sha `fdcb6d75be984463`) logs the quota through `svcGetInfo` 6/7 (physical memory total/used) and 20/21 (system resource) before `0x87`, after the first refusal and while mapped. It also tries `0x1000`, gsv1's smallest size. Plenty of free quota with `0x10801` even at `0x1000` would point to a separate secure pool (probably held by the running gsv1), not this process's memory limit.
  - Result (pid 220, tag `5b81`): **no anomaly; the release test still could not run.** Quota before `0x87`: 0x53000 of 0xb429000 used (about 179 MiB free), system resource 0/0. `0x87` returned `0x10801` for `0x1000`, `0x4000`, `0x10000` and `0x200000`, and the quota did not change. A process memory limit is ruled out: the limit is a separate secure pool that this process cannot get any of. That fits the running gsv1 holding it, or a pool granted to the real gsv1 only. Without a successful `0x87`, the mismatched-release checks cannot run, and from this identity the test is closed.
- `SVC-PIN` (pid 217, tag `5db4`): **no anomaly, console survived.** Refused: double release, releasing a never-pinned or neighbouring page, too large, zero, unaligned or wrapping sizes, bad handles, `0x80` clear while pinned, and shrinking the heap with a page pinned. `0x85` with nothing mapped and `0x84`/`0x85` on heap addresses were refused too.
  - Pins are counted per page: two pins need two releases, and part of a range can be released on its own. A range with an unpinned hole is refused.
  - The donor exited with PA `0xaa0a0000` pinned; the console still ran 3 s later. What the kernel did with that page is unknown.
  - Not tested: a release through another process's handle, and mismatched release of a successful `0x84` mapping. The launcher's 12-byte space-2 lookup got `0xf601`. SM has no lookup by space (already shown with `am-helper`), so that part was removed.
- `GPU-RACE` (launcher `15df6ba1f571760f`): **`BLOCKED`, one round only.** 24 workers were reading (898 reads, live control passed). The unmap completed after 166 us, 778 us into the job. No worker reported another read after that, none saw the new data, and the job faulted. Round 2 did not start: `gsvGpuCreateSlotEvent` gave `0x200f3` because the launcher reused an event slot (fixed: a new slot for each session).
  - Second run (launcher `b524c598bb5129e3`): **`BLOCKED` in 5 of 5 rounds**. The unmap completed after 84-99 us, 695-1713 us into the job; 712-849 reads before it. No worker reported a read afterwards or saw the new data. A new GPU session after a fault works.
  - Back-to-back unmaps sharing one invalidation: not worth a console test, by static reading of ordinary mappings (nvkernel sha256 `33338b00...`). Removal clears the PTEs (`0x14c10`), executes `dmb ish` (`0x14c20`) and only then samples the epoch (`0x7f5d0`). An odd sample means an invalidation is already running; per `nvkernel-epoch.md` the completion gate and state 4 then require the next one. Class3 mappings were not checked.
- `FUSE-DUMP`, first build (pid 217, tag `53e5`): the vi2 donor started, mapped the page and read `+0x1f0`, `+0x350`, `+0x6b0` and `+0x000..0x01c`. **The run ended in the row `+0x020..0x03c`; the user reported a crash.** The next build reads only the four offsets that stock modules use and the words outside Linux's `tegra234_fuse_keepouts` (289 words, base `0x100`), one at a time, and skips the 16-byte group of any word that crashed earlier (`fuse-skip.txt`). Tegra239 may differ from Tegra234.
  - Second build (pid 217, tag `5b80`): 45 reads worked, `+0x068` to `+0x284`; the log ends at `+0x288`. That word is allowed on Tegra234. The next run skips `+0x280..0x28c`. Third build (tag `5506`): CpuSpeedo0 `0x5c8`, SocSpeedo0 `+0x134` = `0x5d4`, SocIddq `+0x140` = `0x3b3`, CpuIddq `+0x478` = `0x28e`. The last three are blocked by Linux on Tegra234 but read fine here, so its list does not match Tegra239. The log ends at `+0x288` again: the launcher logged `none`, so it had not detected the earlier crash (the next run logged the file as missing). It now keeps its own copy, `fuse-last.txt`, and logs the last line it found. Fourth build (tag `5ccb`): new reads `+0x298..0x40c`, then the log ends at `+0x4d8`. Apb2JtagDisable `+0x298` = 1, OdmInfo `+0x29c` = 0, TpcDisable `+0x30c` = 0, `+0x3f0..0x3fc` all ones (unnamed). OdmId `+0x408/0x40c` is set and not copied here. Fifth build (tag `5224`, log in `kai-local/audit/fuse-last.txt`): the skip list `4d8` reached the donor. It reads `+0x64c..0x678` and `+0x520..0x540` first. PublicKeyHash second half `+0x65c..0x678` is set, so all 512 bits are known. `+0x520..0x53c` (SysFwRatchet0-3, CcplexUcode and Mb1 field ratchets) are all 0, IntegrityCheckEnable `+0x540` = 1, Usb2NvJtagDisable `+0x590` = 1. The log ends at `+0x5a4`; the sixth build leaves out `+0x4d8/0x4dc` and `+0x5a4..0x5ac`, and reads `+0x920..0x9a4` (PkcPubkeyHash1/2, RevokePkH0/1) and `+0xbd4` (PscBlFieldRatchet) first. Sixth build (tag `5152`, log in `kai-local/audit/fuse-dump.txt`): PkcPubkeyHash1 `+0x920..0x95c` and PkcPubkeyHash2 `+0x960..0x99c` are both set and differ from PublicKeyHash. **RevokePkH0 `+0x9a0` = 1**, RevokePkH1 `+0x9a4` = 0: by name, PublicKeyHash is revoked and PkcPubkeyHash1 is the current key (inference, not tested). **PscBlFieldRatchet `+0xbd4` = `0x7f`** (7 bits set), although Linux blocks it on Tegra234. ZeroizeDis `+0x9a8` = 1, unnamed `+0x9b8` = 1. The log ends at `+0x9bc`. Reads that ended a run so far: `+0x020` row, `0x288`, `0x4d8`, `0x5a4`, `0x9bc`. Not read yet: `+0x5b0..0x5b8`, `+0x5f0/0x5f4`, `+0x8e8..0xbc8`. The fourth build leaves out `+0x288/0x28c` and prints the list it received. T23x names: https://switchbrew.org/wiki/Switch_2:_Fuses (from the Tegra234 fskp). There `+0x288` is OptGpcDisable, `+0x164..0x180` is the first half of the 512-bit PublicKeyHash (second half `+0x65c..0x678`), and SecureBootKey, Kdk0, OemK1/K2 and the FSKP keys have no MMIO address listed. Values are not copied here: `+0x200..0x218` hold the chip's unique ID.
  - Limit: a fault stops the whole job, so a late read whose result was never written back would be missed.

| Entry | Question | Expected if the firmware is sound |
|---|---|---|
| `KIP-WATCH`, `KIP-WATCH-GET` | Does a crashed boot process stay attachable? Start the watcher **before** any crash test: kaiHEN's launch path still goes through PM and Loader. Reports use erpt (NAND). | all resident pids `0xfa01` at start |
| `GPU-UNMAP` | Can the GPU read our page after unmap? Also: can a page be unregistered, or lose attr `0x20`, while mapped? | both refused, then `BLOCKED` by a GPU fault |
| `GPU-FREE` | Same, after unregister and clearing attr `0x20` | `BLOCKED` |
| `GPU-RACE` | Unmap while a GPU job is reading the page: can a read still return data written after the completion event? Up to 5 rounds. `nvkernel-unmap.md` leaves pending GPU access and real invalidation timing open. | `BLOCKED` by a GPU fault in each round |
| `FUSE-DUMP` | Read-only dump of the allowed words of fuse page `0x03810000` as `vi2.autogen`, whose policy maps it and may use `srepo:u`. Stock vi2 (`0x33bd70`, `0x270ee8`) and usb.gen2 (`0x9e0c4`) read this page. Replaces `USB-FUSE`: usb.gen2 has no free service name to report through, and no SVC `0x4e`. | all allowed words in `fuse-dump.txt` |
| `SVC-SECURE` | Mismatched `0x87`/`0x88` as gsv1 | every bad release refused |
| `SVC-PIN` | Mismatched `0x81`/`0x82`, `0x84`/`0x85` as nvkernel, own process only; ends by exiting with a page pinned | every bad release refused, console survives |

- `svc-lifetime.nso` waits for each step to be saved to SD before running it. After a crash, the last log line is the call that caused it.
- Static research says nvkernel refuses to unregister a mapped page (`0x304f3`, `nvkernel-translation.md`, Worker102).
- NPDM kernel policy (`npdm-matrix.json`): nvkernel has no `0x91`; gsv1 has neither `0x90` nor `0x91`.
