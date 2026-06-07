# AES Prodata Bus Ticket Machine — Reverse-Engineering Reference

Notes and artifacts from AI-assisted reverse-engineering of an AES Prodata bus ticket machine. See [EEVBlog forum thread](https://www.eevblog.com/forum/microcontrollers/extracting-firmware-from-a-hd63b03rp/) for the background info, and `claude_conversation.txt` for the raw conversation export.

# AI-generated docs/summary.

Reverse-engineered from two ROM dumps (`ROM.hex` = 128 K main EPROM, `ROM2.hex`
= 16 K boot/FPGA-loader). CPU is a **Hitachi HD63B03RP** (CMOS 6803-compatible);
support chips: **HD63B21** PIA (I/O multiplexer), **HD63B40** PTM (timer),
**XC2064** FPGA (magstripe/print/motor datapath), **HY62256** 32 K battery-backed
SRAM, **DS75176** RS-485 transceiver.

The unit is a **logic-less peripheral**: it reads/writes/prints under command from
an RS-485 bus master; all fare/validation logic lives on the host. Its entire
"personality" (layout, IDs, tables) lives in the battery-backed SRAM.

Legend: **confirmed** = read directly from the disassembly / verified against a
captured frame; *inferred* = strong hypothesis, flagged where it matters.
Addresses are CPU addresses unless noted "file".

Tooling that accompanies this doc: `prodata_slave.py`, `prodata_master.py`,
`test_emulators.py` (see §18).

---

## 1. ROM memory map & banking

The HD6303 has a 64 K address space; ROM/RAM/IO are banked into it. The 128 K ROM
is only ~⅓ programmed.

| File pages (16 K) | Contents |
|---|---|
| page 0 `$00000-$03FFF` | main: reset, vectors, comms stack, ISRs |
| page 1 `$04000-$07FFF` | `$4000-$5FFF` **blank**; `$6000-$704A` used (bankA code/strings) |
| page 2 `$08000-$0BFFF` | main runtime code + strings (entry) |
| pages 3-7 `$0C000-$1FFFF` | **blank (0xFF)** |

**Runtime CPU map** (main ROM active):

| CPU range | Source | Note |
|---|---|---|
| `$0000-$001F` | 6303 on-chip regs | ports/timer/SCI |
| `$0020-$007F` | external I/O (FPGA/PIA) | see §3 |
| `$0080-$00FF` | 6303 on-chip RAM | hot vars, CRC, stacks |
| `$0100-$5FFF` | SRAM (direct + paged) | see §2 |
| `$6000-$9FFF` | ROM file `$8000-$BFFF` | runtime code; **CPU = file − 0x2000**; entry `$6022` |
| `$A000-$BFFF` | ROM file `$6000-$7FFF` | more code |
| `$C000-$FFFF` | ROM file `$0000-$3FFF` | reset/vectors; entry `$C022` |

Vector table (file `$3FF0` → `$FFF0`): SCI=`$D35B`, TOF=`$D843`, OCF=`$F29C`,
ICF=`$F1FD`, **IRQ1=`$E8E2`**, **SWI=`$D30B`**, **NMI=`$D89C`**, **RESET=`$C475`**.

**Bank registers** (read-modify-write latches with RAM shadows):
- `$0030` (shadow `$82`), set via `C2A2`. bits 0-4 = ROM/SRAM bank; **bit 6** =
  map FPGA/buffer into window; **bit 7** = magstripe bit-bang enable.
- `$0028` (shadow `$81`), set via `C2AB`.
- Set-bank routines: `C207` (uses count `$0C65`), `C1D3` (uses count `$0C64`).
- Window trampolines: `FEF6`→`C283` (set `$0030` bit6), `FEF3`→`C28A` (clear it).

`ROM2.hex` is a **standalone boot ROM** (reset `$FD87`); see §12.

---

## 2. Battery-backed SRAM (HY62256, 32 K)

Lives in the low/data space, partly direct and partly paged. **Battery-backed → it
holds all downloaded config + persistent counters.** Shorting the backup battery
**wipes it** — which is why a unit boots fine from ROM but sits in a degraded state.

| Range | Use |
|---|---|
| `$0100-$0FFF` | boot scratch / low vars (boot tests `$09D4-$0BD3`, calls it "IC 16"; boot stack `$0BD3`) |
| `$1000-$1FFF` | main working RAM, FIFOs, state, **relocated magstripe code `$1DAC`** |
| `$2000-$3FFF` | downloaded config buffers (print bitmap `$2002`, layout `$2A86`, G params `$30C8`, H text `$3110`) |
| `$4000-$5FFF`+ | more data, reached via paged window |

**Auto-sizing at boot:** `C375`/`C382` walk bank numbers, write the complement to
`$5FFF`, read it back and compare a table (`C353`: `LDAA $5FFF / COM $5FFF / EORA
$5FFF`) — a presence/aliasing probe. Bank counts → `$0C64` / `$0C65`.

The config "consumers" that have no fixed-address reads (e.g. the `G` scalars) read
through the **paged window via set-bank**, which is why they don't show as simple
absolute references.

---

## 3. I/O registers (FPGA / PIA latches & ports)

External I/O occupies the `$20-$7F` gap (above on-chip regs, below on-chip RAM),
decoded by the FPGA / HD63B21.

| Addr | Dir | Function |
|---|---|---|
| `$00-$07` | — | 6303 ports; reset sets `DDR1=$AB`, `DDR2=$12`, etc. |
| `$08-$0F` | — | 6303 / HD63B40 timer |
| `$10-$13` | — | 6303 SCI (RS-485): `$10` rate/mode, `$11` TRCSR, `$12` RDR, `$13` TDR |
| `$0020` | R/W | **sensor inputs (low 3 bits) + control-out** (shadow `$83`, set via `C2B4`). bits 4/5/7 of the *output* are the **DIP/sensor mux scan-select**; low 3 bits of *input* = selected group |
| `$0028` | W | control latch (shadow `$81`, set via `C2AB`) |
| `$0030` | W | **system control** (shadow `$82`): bits0-4 bank, bit6 window-map, bit7 magstripe mode |
| `$0041,$0044,$004A-4C,$0048,$0049` | R/W | **FPGA/PTM capture & timer** — motor tacho + magstripe flux timing; serviced by IRQ `E8E2`, `CEA4`, `C622` |
| `$0060` (+`$0068-6F`) | W | **stepper coil drive + head/solenoid control lines** |
| `$6000` (windowed) | W | FPGA **control strobe** during magstripe bit-bang (`$40`/`$C0`/`$00`) |
| `$9F00` (windowed) | R/W | FPGA **data port** — shared serializer for thermal head *and* magstripe head |

Per-bit `$0020` control helpers: `C245`/`C24C` set/clear bit4, `C253`/`C25A` bit5,
`C261`/`C268` bit7. *(Which exact bit drives the gate solenoid vs motor-enable vs
head-strobe is unconfirmed — needs a scope; see §19.)*

---

## 4. DIP switches (16, two banks of 8)

**Not a parallel port** — multiplexed onto `$0020`: output bits 4/5/7 form a scan
select, input bits 0-2 are the selected group (read primitive `D7F1`/`D774`, with a
settle delay `E2BD`). Likely the HD63B21 PIA does the muxing.

Only ~4 lines are actually consumed:
- **Bus address** — a 3-bit field `N` (0-7). Device answers at `0xC0|N` (control
  channel) and `0x80|N` (data channel); slave-match masks the incoming address with
  `0xBF` so both collapse to `N`. (`D360`: `addr = 0xC0 + [M0399]+1`.) Matches the
  forum's observed `C1`/`C3`/`C7` and `0x83` (= same unit N=3, data channel). An
  8-entry channel table lives at `$0397`.
- **Master/slave mode** — flag `$00A6` tested at `D288` (forum: switch 7, top bank).

The remaining ~12 switches are scan-capable but **never referenced** in this
firmware (consistent with the forum finding most had no effect) — reserved/unused.

---

## 5. RS-485 link protocol

**Roles:** the *master* polls; the *slave* is polled. (See §17 — role is wire
arbitration only.) Address `N` and mode come from DIP (§4).

**Poll:** `04 A A 05` (`EOT addr addr ENQ`). `A`'s bit 6 selects the channel:
- **report** (`0xC0|N`): slave sends a data packet, master ACKs `10 31`.
- **command** (`0x80|N`): slave sends `10 30` ready, master sends a frame, slave
  ACKs `10 3x` (LSB toggles).

**Frame:** `10 02 <DLE-stuffed payload> 10 03 crcL crcH`
- `STX=02 ETX=03 DLE=10 ENQ=05 EOT=04 NAK=15`.
- DLE stuffing: each `0x10` in the payload is sent as `0x10 0x10`.
- **CRC = CRC-16/ARC** (poly `0x8005` reflected = `0xA001`, init `0x0000`; nibble
  table @ `$EA19`, update routine `E862`) computed over **payload + `0x03`**
  (un-stuffed, *excludes* the leading `02`), transmitted **low byte first**.
  Verified against a real frame: payload+`03` → `0x5A8D` → bytes `8D 5A`.

**Handshake / retries:** on the report channel, no-ACK → `05` (ENQ) up to 5 times,
then `04`. On the command channel, slave replies `15` (NAK) if not ready.

**Key routines:** `D310` TxByte (writes TDR, `SWI` yields), `D340` RxByte
(timeout via `$00AE` seeded from `$00A8`, `SWI` yields, checks TRCSR `$C0`),
`D417` build poll, `E7EB` receive-frame, `E862` CRC, `D511` master↔slave exchange.

**Master poll loop (`D360`)** — round-robin `C1..max` (max = `0xC0+N`), presence
table `$0812` (bit7 present / bit6 handled), short Rx timeout (4 ticks in master
mode), bounded retries (3× discovery, up to 33× persistent). Never blocks (runs as
the comms coroutine, §14). Master timeout/mode setup at `D288`/`D292`/`D29D`.

---

## 6. Command set (A–Q + specials)

`payload[0]` = opcode. Pre-dispatch at `6E3A`:
- `0x4D` = ping/no-op; `0xE3` = show "CMD MODE" + bank-switch toward boot ROM.
- everything else is queued (`6715` into FIFO `$171D`) and interpreted by `6ADA`,
  which requires opcode `0x41-0x51` ('A'-'Q') and jumps through the table at
  **`$6B35`**, index `(opcode-0x41)*2`.

| Op | Hex | Handler | Function |
|---|---|---|---|
| A | 41 | 6B57 | bulk load → print bitmap buf `$2002` (2560 B), `payload[1]`=segment# (0 resets) |
| B | 42 | 6BA1 | bulk load → param buf `$2A04` (128 B) |
| C | 43 | 6BEB | bulk load → ticket-layout buf `$2A86` (1602 B) |
| D | 44 | 6C35 | bulk load → big paged buffer (~16 K, via `AB29`/`ABA6`/`AB79`) |
| E | 45 | 6C89 | set string `$119A`, parse (`7375`), display (`792D`) |
| F | 46 | 6CB1 | **arm transaction** — set event flag `$1035`, load 4 param words (`$1209/$141C/$1418/$141A`), set state (`AA8B`); gate opens, waits for card |
| G | 47 | 6CF2 | set params + lookup table (≤72 B → `$30C8`); see §7 |
| H | 48 | 6D42 | load text/print block (≤300 B → `$11CA`/`$3110`) |
| I | 49 | 6D8E | set display / operating mode (`AA8B`), copy message → `$105D` |
| J | 4A | 6DF8 | nop / unimplemented |
| K | 4B | 6DC3→8138 | post transport-motor job (internal code `0x4B`) |
| L | 4C | 6DC8→8177 | post transport-motor job (internal code `0x4C`) |
| M | 4D | 6DF8 | nop (also the `0x4D` ping at `6E3A`) |
| N | 4E | 6DCD | set flag `$11AA` |
| O | 4F | 6DF8 | nop / unimplemented |
| P | 50 | 6DD4→8371 | **self-test** (sub-code 5/6/8); see §11 |
| Q | 51 | 6DE6→8A80 | **magstripe encode + verify**; see §9 |

---

## 7. Config buffer formats

All downloaded into SRAM and battery-persisted. *Structure confirmed; the actual
field values lived in the wiped SRAM and aren't in the dump.*

**G (`$30C8`, ≤72 B)** — handler `6CF2` unpacks a header then a table:
| Offset | Size | → | Role |
|---|---|---|---|
| 0-1 | word | `$11FC` | scalar param |
| 2-5 | 4 B | `$11FF-$1202` | 4-byte value (`$11FE`=4 is its length tag) |
| 6 | byte | `$1203` | scalar |
| 7 | byte | (`$30CF`) | **table entry count** |
| 8…71 | N B | `$30D0…` | **lookup table**, searched for key `$1208` (`A52C`) |

**C (`$2A86`)** — ticket layout: `[word L = record-array length][L bytes of 4-byte
records][data pool]`. Each record = `{field-id:2, data-offset:2}`. Composer `A38D`
scans by field-id, computes `data_ptr = $2A88 + L + record[2:3]`, copies the
length-prefixed field content into `$11BD` (len → `$11C5`); not-found → status 5.

**H (`$3110`/`$11CA`)** — variable field text, pulled char-by-char by `A42E`
(`$3113` length, `$3114` data).

**A / B / D** — print bitmap / small param block / big paged work-or-data buffer.

Render pipeline: **C (where) + H (text) + A (bitmap) → composer → print lines.**

---

## 8. Card transport (stepper motor)

- Coil phase patterns written to **`$0060`** (+`$0068-6F`); 3 aux control lines kept
  in shadow `$A4` and preserved each step (`AIM #$F8,$A4 / ORAA $A4 / STAA $A4 /
  STAA $0060`). Phase sequence via nibble-remap `CF04`, advanced by `CF5A`. De-energize
  = write `$00`. Driver entry points `$CExx-$D0xx`.
- **Closed-loop position:** IRQ `E8E2` + `F5B8` step until current position `$8A`
  reaches target `$EF`. **Non-continuous** — runs in bursts to the next target.
- **Sensors:** read at `$0020`; state machine `FB3A` maps sensor-bit patterns (table
  `$FB32`) to card-position states (0 empty, 1 at-entry, 3 transit, 4 at-head,
  5/6 exit) in `$FA`, firing event `E93E` on change.
- **Gate solenoid** = one of the `$0020`/`$0028` control bits, asserted only while a
  transport job is active (why the slot stays locked until armed). Jobs posted by
  `K`/`L` and the idle auto-handler (`8177`).

---

## 9. Magstripe reader / writer

The datapath is in the FPGA mapped into the `$6000-$9FFF` window (which overlaps
ROM), so the driver (`8AA7`) is **copied to RAM `$1DAC` and executed there**.

1. `8B09` sets `$0030` bit 7 → enter bit-bang mode.
2. Per byte (interrupts off): ctrl `$40`→`$6000`, data byte→`$9F00`, strobe
   `$C0`→`$6000`, read `$9F00` back, ctrl `$00`, **compare** (write-and-verify, up to
   25 = `$19` retries). Loop over `$1EB5` bytes (`$1EB1` src ptr, `$1EB3` dest port).
3. `8B17` clears bit 7 → restore ROM bank.

Reading uses the FPGA flux-capture regs (`$0041`/`$0044`) under IRQ as the card
moves; bit decoder `F94C`. Invoked by command `Q` (`8A80`, params → `$1EB1/3/5`).

---

## 10. Thermal printer

Buffers: `A`→bitmap `$2002`, `C`→layout `$2A86`, `H`→text `$3110`. The composer
(`A38D`/`A39E`) merges layout records with text into print lines, and dot data is
shifted to the head via the **same `$9F00` FPGA serializer** (head vs magstripe
selected by `AF97`/`AE89`) while the transport stepper advances paper.
Primitives: `ADE8` open datapath (with `$9F00`), `AF97`/`AE89` load head shift
register, `AFCA` strobe, `A850` finish/feed.

---

## 11. Self-test suite

Invoked over the bus via **`P` (0x50)** + a sub-code (`8371`):

| Sub | Routine | Test |
|---|---|---|
| 5 | 83DD | **PRINTING TEST** — prints 20 rows of an all-elements `L`/`H` dot pattern + `SERIAL : n` (via `$9F00`) |
| 6 | 8458/84AF | **ENCODING TEST** — write a known pattern to the stripe and read it back/verify |
| 8 | 83A7 | **CLEAN** — head-cleaning-card cycle + counter |

Counters (SRAM): `$1D8C`/`$1D8E` print tests/errors, `$1D90`/`$1D92` encode
tests/errors. Report routine `84D9-855C` prints `TOTAL TESTS` / `TOTAL ERRORS`
(format engine `FF74`). Card-read test (`8886-88C9`): `FF95`→`EE69` reads a card to
`$1CD8`; unreadable → `BAD CARD`. Message/format table near `$88CA`.

---

## 12. Boot ROM (ROM2) / FPGA loader

16 K standalone ROM, banner `BOOT V2.0/0 01.07.91`, reset `$FD87`. Sequence:
1. Test external RAM (`$09D4-$0BD3`; failure → serial `ERRORS IN EXTERNAL RAM MEMORY
   - IC 16`).
2. Find the Xilinx config header at `$C040` (else `NO XILINX CONFIGURATION DATA
   HEADER FOUND IN BOOTPROM AT ADDRESS 0xC040`) and stream the bitstream (file
   `+$40`) into the XC2064, watching PROG/DONE (failures → serial `XILINX - IC 21 -
   PROBLEM : …` — the messages seen when a socket contact was flaky).
3. Bank-switch and jump into the main ROM (`$6022`).

Has a `command_mode/c2001` path. **No comms code** — irrelevant to protocol work.

---

## 13. LCD display paths & the startup "S1.0Z" line

Three ways the screen is written:
1. **`OutTextAt` (`$794A`)** — pop-up/overlay strings via the `%`-formatter `FF74`.
   Catalog: `CMD MODE` (`$6F33`), `BAD CARD` (`$8A44`), `PRINTING` (`$88D4`),
   `ENCODING` (`$8926`), a `…LF/SELF TEST` string (`$A307`), and dynamic formatted
   buffers `$1C95`/`$1C6D` (self-test counters, `E`/`P` output).
2. **Field/widget renderer (`6025`→`ABE9`)** — the main operational screen, built
   from a screen table at `$32A0`, fed by `E`/`I` commands and the operating state.
3. **Boot ROM** power-up status.

**The stuck "S1.0Z181" / "SBZ001":** there is **no such string in either ROM** —
it is built at runtime as the idle/status line shown while waiting for the bus.
Structurally it is the **3rd version field** (the identity packet concatenates
`BOOT ver` + `app ver` + this field — captured as `…03/03/98S1.0Z          `). The
trailing number is **dynamic and SRAM-resident** — it changed `181`→`183` across
your reboots, consistent with a **reset/power-cycle counter** (matches the watchdog
resets you triggered). Because the SRAM was wiped, this field is now corrupted,
which is why your readings vary. It is **not an error code**, and the exact original
value isn't recoverable (it lived only in the erased SRAM).

---

## 14. Firmware architecture

- **Cooperative coroutines via SWI / stack-swap.** The "SCI" vector `D35B` is a
  context switch: `STS $A9 / LDS $AB / RTI` — it flips between the main task and the
  comms task, each with its own stack. TX/RX "block" by executing `SWI` to yield,
  with a timeout countdown in `$00AE`.
- **ISRs:** IRQ1 `E8E2` = timer/transport (clock `$CB += $FE`, motor stepping,
  capture regs, calls `CEA4`/`F5B8`); SWI `D30B` = serial primitive driver.
- **Boot:** `C475` reset → `C022` → `6022` → `AAB9` main loop.
- **Main loop (`AAB9`):** poll inputs (`6E71`: comms + keypad + sensors, abstracted
  as "input source #4" = the bus, via `FEE4`/`E707`/`E784`); when event flag `$1035`
  is set, run the state handlers (dispatch table at `A98B` via `A968`) and refresh the
  LCD (`6025`). Operating state via `AA8B`/`$1038` and the screen table `$32A0`.

---

## 15. Key routine catalog

| Addr | Name / function |
|---|---|
| C475 | RESET |
| C022 / 6022 | bank entry points (→ `AAB9`) |
| AAB9 | main loop |
| 6E71 | input poll (comms+keypad+sensors) |
| 6E3A | command pre-dispatch (4D/E3/queue) |
| 6ADA | command interpreter (jump table `$6B35`) |
| 6715 / 64F2 | FIFO put / get (`$171D`) |
| 794A | OutTextAt(pos, msg) |
| FF74 | `%`-format print |
| 6025 / ABE9 | LCD field renderer / flush |
| AA8B | set operating state (`$1038`) |
| A968 | main-loop event dispatch (table `A98B`) |
| D310 / D340 | TxByte / RxByte (SWI-yield, timeout) |
| D417 | build `04 A A 05` poll |
| D360 / D511 | master poll loop / master exchange |
| E7EB | receive framed packet |
| E862 | CRC-16/ARC update (table `$EA19`) |
| FECC | memcpy (→ `EB28`) |
| FEF6 / FEF3 | window bank in / out (`$0030` bit6) |
| C207 / C1D3 | set bank ($0030/$0028) |
| CF04 / CF5A | stepper phase remap / advance |
| F5B8 | motor position control |
| FB3A | sensor → card-position state |
| EE69 | full card read (used by self-test) |
| 8A80 / 8AA7 | magstripe encode (sets up / RAM bit-bang) |
| 8B09 / 8B17 | magstripe mode enter / exit ($0030 bit7) |
| ADE8/AF97/AE89/AFCA/A850 | print/encode datapath primitives |
| 8138 / 8177 | post transport jobs (K / L) |
| 8371 | self-test dispatch (P) |

`$FExx`/`$FFxx` is a trampoline table of `JMP`s into the C000 bank (far-call ABI for
banked code) — e.g. `FECC→EB28`, `FEF3→C28A`, `FEF6→C283`, `FF95→EE69`,
`FFCE→D8D9`. Document the full table when expanding this section.

---

## 16. RAM variable map

**On-chip (`$80-$FF`):**
| Addr | Use |
|---|---|
| $82 / $83 | shadows of `$0030` / `$0020` latches |
| $A0-$A4 | stepper state (phase, dir, aux lines) |
| $A6 | master/slave flag |
| $A7 / $A8 | comms timeout params |
| $A9-$AB / $AB | coroutine stack pointers |
| $AE | live Rx-timeout countdown |
| $B0 | device bus address (`0xC0+N`) |
| $C7-$C8 | CRC-16 accumulator |
| $CB | clock tick |
| $D0 | banked-access counter (watchdog pat) |
| $EF / $8A | motor target / current position |
| $F3 / $FA | card-read retry / sensor-position state |

**SRAM (`$1000+`):**
| Addr | Use |
|---|---|
| $1035 | main-loop event flag |
| $1036/$1037/$1038 | operating state |
| $105D | display message |
| $119A / $11AA | E-string / N-flag |
| $11BD / $11C5 | composed field text / length |
| $11CA / $3110 | H text buffer |
| $11FC-$1203 / $1421 | G scalar params |
| $1208 | G lookup-table search key |
| $1209/$141C/$1418/$141A | F transaction params |
| $171D / $1A24,$1A26,$1A2A | message FIFO / ring pointers |
| $1B30 | received command buffer |
| $1C31 | D-buffer paged pointer |
| $1C95 / $1C6D | dynamic LCD text buffers |
| $1CD8 | card-read buffer |
| $1D8C-$1D92 | self-test counters |
| $1DAC | relocated magstripe bit-bang code |
| $1EB0-$1EB7 | magstripe op state |
| $2002 / $2A04 / $2A86 / $30C8 / $3110 | A/B/C/G/H config buffers |
| $32A0 | screen-widget table |
| $0390-$039B / $0397 | comms/address config struct / 8-channel table |
| $0812 | per-address slave presence table |
| $0904 | master-collected rx buffer |
| $0C64 / $0C65 | auto-detected SRAM bank counts |

---

## 17. Master/slave roles & production lifecycle

The serial role (DIP flag `$00A6`) is **wire-arbitration only** — command/data
semantics are identical either way, because the bus is just "input source #4"
behind `FEE4`/`E784`/`E7D2`.
- **Slave:** waits to be polled, executes `A`–`Q` commands, reports card/status.
  *To drive the unit, set it to slave and act as master (poll + send commands).*
- **Master:** round-robin polls `C1..max`, collects/dispatches packets to/from
  subordinate units. "Master" ≠ "brain" — data can flow either way (channel bit 6),
  so a master unit can take commands from a slave it polls. *To interact with a
  master unit you must impersonate a slave and answer its polls.*

**Production lifecycle (master → unit):**
1. power-up → boot/FPGA → idle (`S1.0Z…`).
2. master polls `04 N N 05`; unit replies identity packet → `CLOSED`.
3. configure while CLOSED: `G` params, `A`/`C`/`D` images/layout/tables, `B`.
4. open service: `F` (arms → gate opens, waits for card) + `I`/`E` display.
5. *(autonomous)* card inserted → entry sensor → stepper feeds card past head →
   magstripe decoded → event → card-data report queued.
6. master polls report channel → gets card data.
7. master validates (host-side) → `Q` encode new value → `H`/`A` print → `E`/`I`
   display "OK".
8. unit ejects/returns card (`A850`); loop. On shutdown: `I` "CLOSED".

---

## 18. Emulators (tooling)

- **`prodata_slave.py`** — emulates the unit as a slave (develop a master against
  it). Faithful CRC/framing/addressing/handshake; non-blocking `idle`/`await_cmd`
  state machine; decodes `A`–`Q`; `--pty` (virtual port) or `--port` (real); console
  `card <hex> | status | buffers | addr <n> | quit`.
- **`prodata_master.py`** — emulates the bus controller: `configure()` (G/C/H) →
  `open_service()` (F/I) → `service_loop()` (poll report; on card: Q→H→E→F) →
  `close_service()` (I CLOSED) on exit. Reuses the slave's CRC/framing; no pyserial
  dependency required (termios fallback).
- **`test_emulators.py`** — single-threaded deterministic integration test; passes:
  `configure → open → card(encode/print/ok) → close, all ACKed`.

**Faithful:** framing, CRC-16/ARC, DLE-stuffing, addressing/channels, handshake,
opcodes. **Illustrative placeholders:** card-report payload tags and the G/C scalar
*contents* (no real host capture exists). Raw terminal mode is required on a pty
(binary control bytes `03`/`04` are terminal specials).

---

## 19. Open questions / unverified items & next steps

Confirmed vs. needs hardware/capture:

1. **Gate solenoid bit** — which exact `$0020`/`$0028`/`$0060` bit drives the gate vs
   motor-enable vs head-strobe. → scope/LA on the latch outputs.
2. **In-service command** — confirm which state-handler (F vs I) asserts the gate +
   arms the sensor. → trace the `AA8B` state table.
3. **Card-report packet layout** — the byte format the unit sends to the host on a
   card read. → needs a real bus capture (none available).
4. **G semantics** — meaning of each scalar, and the purpose of the G lookup table
   (key `$1208`). → trace consumers / capture.
5. **C record attributes** — any bytes beyond `{field-id, data-offset}` and how print
   position/font are encoded.
6. **Identity-packet builder / "S1.0Z" number** — which SRAM address feeds the 3rd
   version field (reset counter vs config-version vs sequence). → trace the builder.
7. **Full DIP map** — per-switch function for the ~12 inert lines (likely truly unused).
8. **Magstripe bit format** — decode `F94C` (F2F/Aiken cell timing, track layout).
9. **Config requirement** — confirm the unit reaches in-service without SRAM config
   (forum evidence: bus comms work without it).

Probe points for a logic analyzer: `$0060`/`$0068` (motor phases), `$0020`
(sensors/gate), `$6000`/`$9F00` strobes (head/magstripe during `P 05`/`P 06`).
