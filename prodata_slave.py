#!/usr/bin/env python3
"""
prodata_slave.py — faithful emulator of an AES Prodata ticketing-machine
acting as an RS-485 *slave*, for developing/debugging a *master* against it.

All protocol details are taken from the HD6303 firmware disassembly:
  * link framing : 10 02 <payload> 10 03 crcL crcH  (DLE-stuffed)
  * CRC          : CRC-16/ARC (poly 0xA001 reflected, init 0x0000),
                   computed over <payload> + 0x03, sent low byte first
                   (verified against a real captured frame -> 8D 5A)
  * addressing   : poll = 04 A A 05 ; slave matches (A & 0xBF) == (0x80|N)
                   bit6 of A selects the channel:
                     bit6=1 (0xC0|N) "report"  : slave SENDS a data packet
                     bit6=0 (0x80|N) "command" : master SENDS a command packet
  * command set  : single-letter opcodes 'A'..'Q' (0x41..0x51) + 0x4D ping
                   + 0xE3 "CMD MODE"  (dispatch table at ROM $6B35)

Transports:
  --port /dev/ttyUSB0       talk to real hardware (needs pyserial)
  --pty                     create a local virtual serial port (no hardware);
                            point your master-under-test at the printed path
Interactive console commands (type while running):
  card <hex>   queue a magstripe-read report to send on the next report poll
  status       show state         buffers      show downloaded config buffers
  addr <n>     change slave addr   quit
"""
import argparse, os, sys, threading, time, select

# ---------------------------------------------------------------- CRC-16/ARC
_CRC_TABLE = [0x0000,0xCC01,0xD801,0x1400,0xF001,0x3C00,0x2800,0xE401,
              0xA001,0x6C00,0x7800,0xB401,0x5000,0x9C01,0x8801,0x4400]
def crc16(data, crc=0x0000):
    for b in data:
        crc = ((crc >> 4) ^ _CRC_TABLE[(crc ^ b) & 0x0F]) & 0xFFFF
        crc = ((crc >> 4) ^ _CRC_TABLE[(crc ^ (b >> 4)) & 0x0F]) & 0xFFFF
    return crc

# control bytes
EOT, ENQ, ETX, STX, DLE, NAK = 0x04, 0x05, 0x03, 0x02, 0x10, 0x15

def build_frame(payload):
    """10 02 + stuff(payload) + 10 03 + crcL crcH  (crc over payload+03)."""
    body = bytearray()
    for b in payload:
        body.append(b)
        if b == DLE:           # DLE-stuff
            body.append(DLE)
    c = crc16(bytes(payload) + bytes([ETX]))
    return bytes([DLE, STX]) + bytes(body) + bytes([DLE, ETX, c & 0xFF, (c >> 8) & 0xFF])

# ------------------------------------------------------------- opcode names
OPCODES = {
    0x41:"A load print-bitmap buf ($2002,2560B)",
    0x42:"B load param buf ($2A04,128B)",
    0x43:"C load ticket-layout records ($2A86)",
    0x44:"D load big paged buffer (~16K)",
    0x45:"E set string + display",
    0x46:"F ARM transaction (4 param words)",
    0x47:"G set params + lookup table (<=72B)",
    0x48:"H load text/print block",
    0x49:"I set display/operating mode",
    0x4A:"J (nop/unimpl)",
    0x4B:"K transport-motor job",
    0x4C:"L transport-motor job",
    0x4D:"M ping/nop",
    0x4E:"N set flag",
    0x4F:"O (nop/unimpl)",
    0x50:"P self-test (5=print 6=encode 8=clean)",
    0x51:"Q magstripe encode+verify",
    0xE3:"CMD MODE (jump to boot ROM)",
}

def hx(b): return " ".join("%02X" % x for x in b)

# ------------------------------------------------------------- the emulator
class ProdataSlave:
    def __init__(self, write_fn, addr=3, log=print):
        self.write = write_fn
        self.N = addr & 0x07
        self.log = log
        self.match = 0x80 | self.N          # value after &0xBF
        self.buf = bytearray()              # raw rx accumulator
        self.toggle = 0                     # 10 30 / 10 31 alternation
        self.report_q = []                  # pending report payloads (bytes)
        self.armed = False                  # set by 'F'
        self.config = {}                    # opcode-letter -> last payload
        self.closed = False                 # has done first handshake
        self.state = "idle"                 # "idle" | "await_cmd"
        self.cmd_deadline = 0.0
        # identity packet (mimics a real CLOSED status response)
        ver = b"V2200     V7.0   03/03/98"
        self.identity = bytes([0x4C,0x00,0x00,0x01]) + ver

    # ---- public: feed raw bytes from the wire -------------------------
    def feed(self, data):
        self.buf += data
        self._process()

    def tick(self):
        """Call periodically so command timeouts fire even with no rx."""
        if self.state == "await_cmd" and time.time() > self.cmd_deadline:
            self._emit([NAK], "command timeout (NAK)")
            self.state = "idle"

    def queue_card(self, stripe_bytes):
        """Queue a 'card read' report the master will pick up on a report poll."""
        # payload[0]=0x52 'R' is a plausible report tag; master defines meaning.
        self.report_q.append(bytes([0x52, len(stripe_bytes)]) + bytes(stripe_bytes))
        self.log("  [card queued: %s]" % hx(stripe_bytes))

    # ---- internals ----------------------------------------------------
    def _emit(self, data, why=""):
        self.write(bytes(data))
        self.log("TX-> %-26s %s" % (hx(data), why))

    def _process(self):
        """Non-blocking state machine over the rx buffer."""
        progressed = True
        while progressed:
            progressed = False
            if self.state == "await_cmd":
                if time.time() > self.cmd_deadline:
                    self._emit([NAK], "command timeout (NAK)")
                    self.state = "idle"; progressed = True; continue
                f = self._try_parse_frame()
                if f is None:
                    break                                # need more bytes
                if f is False:
                    self._emit([NAK], "bad command CRC (NAK)")
                else:
                    self._emit([DLE, 0x30 | self.toggle], "ACK command")
                    self.toggle ^= 1
                    self._dispatch(f)
                self.state = "idle"; progressed = True
            else:  # idle: hunt for a poll '04 A A 05'
                b = self.buf
                hit = None
                for i in range(len(b) - 3):
                    if b[i] == EOT and b[i+1] == b[i+2] and b[i+3] == ENQ:
                        hit = i; break
                if hit is None:
                    if len(b) > 1024: del b[:-8]
                    break
                addr = b[hit+1]
                del b[:hit+4]
                self._on_poll(addr)
                progressed = True

    def _addr_for_us(self, addr):
        return (addr & 0xBF) == self.match

    def _on_poll(self, addr):
        if not self._addr_for_us(addr):
            return                                   # not our address: stay quiet
        channel = "report" if (addr & 0x40) else "command"
        self.log("RX<- poll 04 %02X %02X 05  (addr N=%d, %s channel)"
                 % (addr, addr, self.N, channel))
        self.closed = True
        if addr & 0x40:
            self._handle_report_poll()
        else:
            self._handle_command_poll()

    # report channel (addr.6=1): slave sends data up to master
    def _handle_report_poll(self):
        if self.report_q:
            payload = self.report_q.pop(0)
            self._emit(build_frame(payload), "report packet (%d B payload)" % len(payload))
            # real device then waits for 10 31 ACK / retries ENQ; the master
            # under test should ACK. We don't block; next bytes are parsed normally.
        elif not self.config:
            # first contact: hand over the identity/status packet, like a real unit
            self._emit(build_frame(self.identity), "identity/status packet")
        else:
            self._emit([EOT], "nothing to report (EOT)")

    # command channel (addr.6=0): master sends a command packet to slave.
    # Non-blocking: tell master 'go ahead', then wait (in await_cmd) for its frame.
    def _handle_command_poll(self):
        self._emit([DLE, 0x30 | self.toggle], "ready-for-command")
        self.toggle ^= 1
        self.state = "await_cmd"
        self.cmd_deadline = time.time() + 1.0

    def _try_parse_frame(self):
        b = self.buf
        try:
            s = b.index(STX)
            if s == 0 or b[s-1] != DLE:
                del b[:s+1]; return None
        except ValueError:
            return None
        payload = bytearray(); i = s + 1
        while i < len(b):
            if b[i] == DLE:
                if i+1 >= len(b): return None        # need more
                nx = b[i+1]
                if nx == DLE: payload.append(DLE); i += 2; continue
                if nx == ETX:
                    if i+3 >= len(b): return None     # need crc bytes
                    crcL, crcH = b[i+2], b[i+3]
                    rx_crc = crcL | (crcH << 8)
                    calc = crc16(bytes(payload) + bytes([ETX]))
                    del b[:i+4]
                    if rx_crc != calc:
                        self.log("  !! CRC FAIL rx=%04X calc=%04X" % (rx_crc, calc))
                        return False
                    return bytes(payload)
                # other DLE+x (e.g. 30/31) inside: treat as framing noise
                del b[:s+2]; return None
            payload.append(b[i]); i += 1
        return None

    def _dispatch(self, payload):
        if not payload:
            return
        op = payload[0]
        name = OPCODES.get(op, "?? unknown 0x%02X" % op)
        self.log("  CMD '%s'  payload=%s" % (name, hx(payload)))
        letter = chr(op) if 0x41 <= op <= 0x51 else None
        if letter:
            self.config[letter] = payload
        if op == 0x46:        # F = arm
            self.armed = True
            self.log("  [device ARMED — gate would open, waiting for card]")
        elif op == 0x50:      # P = self-test
            sub = payload[1] if len(payload) > 1 else None
            self.log("  [self-test sub=%s -> queuing result report]" % sub)
            self.report_q.append(bytes([0x50, sub or 0, 0x00, 0x00]))  # tests=0,errors=0
        elif op == 0x51:      # Q = encode -> verify OK
            self.report_q.append(bytes([0x51, 0x00]))   # status OK
        elif op == 0xE3:
            self.log("  [would display 'CMD MODE' and bank-switch to boot ROM]")

# ------------------------------------------------------------- transports
def run(slave, read_fn):
    """Pump bytes from read_fn into the slave; runs in a thread."""
    while True:
        data = read_fn()          # returns b'' on a short timeout
        if data:
            slave.feed(data)
        else:
            slave.tick()

def console(slave):
    print("console ready. commands: card <hex> | status | buffers | addr <n> | quit")
    for line in sys.stdin:
        parts = line.split()
        if not parts: continue
        c = parts[0].lower()
        if c == "quit": os._exit(0)
        elif c == "card":
            try: slave.queue_card(bytes.fromhex("".join(parts[1:])))
            except ValueError: print("  bad hex")
        elif c == "status":
            print("  N=%d match=%02X armed=%s closed=%s pending_reports=%d"
                  % (slave.N, slave.match, slave.armed, slave.closed, len(slave.report_q)))
        elif c == "buffers":
            for k, v in slave.config.items(): print("  %s: %s" % (k, hx(v)))
            if not slave.config: print("  (none downloaded yet)")
        elif c == "addr":
            slave.N = int(parts[1]) & 7; slave.match = 0x80 | slave.N
            print("  addr N=%d (responds to %02X/%02X)" % (slave.N, 0xC0|slave.N, 0x80|slave.N))
        else: print("  ?")

def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--port", help="serial device, e.g. /dev/ttyUSB0")
    g.add_argument("--pty", action="store_true", help="create a local virtual serial port")
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--addr", type=int, default=3, help="slave address N (0-7)")
    args = ap.parse_args()
    try: sys.stdout.reconfigure(line_buffering=True)   # prompt live logging
    except Exception: pass

    if args.pty:
        import tty
        m, s = os.openpty()
        tty.setraw(m); tty.setraw(s)          # raw: pass binary control bytes untouched
        print("virtual serial port:  %s   (point your master here, %d 8N1)"
              % (os.ttyname(s), args.baud))
        def read_fn():
            r, _, _ = select.select([m], [], [], 0.05)
            return os.read(m, 256) if r else b""
        write_fn = lambda d: os.write(m, d)
    else:
        import serial
        ser = serial.Serial(args.port, args.baud, timeout=0.05)
        read_fn  = lambda: ser.read(256)
        write_fn = ser.write

    slave = ProdataSlave(write_fn, addr=args.addr)
    print("Prodata SLAVE emulator — addr N=%d (answers polls 04 %02X/%02X .. 05)"
          % (slave.N, 0xC0|slave.N, 0x80|slave.N))
    threading.Thread(target=run, args=(slave, read_fn), daemon=True).start()
    console(slave)

if __name__ == "__main__":
    main()
