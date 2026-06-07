#!/usr/bin/env python3
"""
prodata_master.py — emulates the RS-485 *bus master* (controller) that drives
an AES Prodata ticketing machine. Mirror of prodata_slave.py.

Lifecycle it performs:
  1. configure   : download params/layout/text  (G, C, H)
  2. open service : arm the unit                 (F)  -> gate opens, waits for card
  3. service loop : poll the report channel; when a card is read, do
                    encode (Q) -> print (H) -> say "OK" (E) -> re-arm (F)
  4. on exit      : close the unit               (I "CLOSED")

Wire protocol (from firmware, shared with prodata_slave.py):
  * command channel  04 (0x80|N) (0x80|N) 05 : slave -> 10 30 ready,
                     master -> 10 02<cmd>10 03 crc, slave -> 10 3x ACK
  * report  channel  04 (0xC0|N) (0xC0|N) 05 : slave -> 10 02<data>10 03 crc,
                     master -> 10 31 ACK   (or slave -> 04 = nothing)

Usage:
  python3 prodata_master.py --port /dev/ttyUSB0 --addr 3
  (against the emulated slave: run prodata_slave.py --pty, then point --port
   at the /dev/pts/N it prints)
"""
import argparse, sys, time, signal

from prodata_slave import crc16, build_frame, hx, DLE, STX, ETX, ENQ, EOT, NAK

# ----------------------------------------------------------- frame parser
def parse_frame(buf):
    """Return (payload, consumed_upto_index) for the first complete 10 02..10 03
    crc frame in buf, verifying CRC; or (None, idx) if none/partial/bad."""
    try:
        s = buf.index(bytes([DLE, STX]))
    except ValueError:
        return None, max(0, len(buf) - 1)
    payload = bytearray(); i = s + 2
    while i < len(buf):
        if buf[i] == DLE:
            if i + 1 >= len(buf): return None, s
            nx = buf[i+1]
            if nx == DLE: payload.append(DLE); i += 2; continue
            if nx == ETX:
                if i + 3 >= len(buf): return None, s
                rx = buf[i+2] | (buf[i+3] << 8)
                ok = rx == crc16(bytes(payload) + bytes([ETX]))
                return (bytes(payload) if ok else None), i + 4
            return None, i + 2
        payload.append(buf[i]); i += 1
    return None, s

# ----------------------------------------------------------- the master
class ProdataMaster:
    def __init__(self, write_fn, read_fn, addr=3, log=print):
        self.write = write_fn; self.read = read_fn
        self.N = addr & 7
        self.cmd_addr = 0x80 | self.N
        self.rpt_addr = 0xC0 | self.N
        self.log = log
        self.acktoggle = 1

    # -- low level -----------------------------------------------------
    def _tx(self, data, why=""):
        self.write(bytes(data))
        self.log("TX-> %-22s %s" % (hx(bytes(data)), why))

    def _recv(self, timeout):
        end = time.time() + timeout; buf = b""
        while time.time() < end:
            d = self.read()
            if d: buf += d
            elif buf: break
            else: time.sleep(0.005)
        if buf: self.log("RX<- %s" % hx(buf))
        return buf

    def _poll(self, addr, why):
        self._tx([EOT, addr, addr, ENQ], "poll %s" % why)

    # -- send a command on the command channel (with retries) ----------
    def send_command(self, payload, name="", tries=3):
        for attempt in range(tries):
            self._poll(self.cmd_addr, "(command ch) for %s" % (name or "cmd"))
            r = self._recv(0.4)
            if DLE in r and (0x30 in r or 0x31 in r):          # slave ready
                self._tx(build_frame(payload), "%s %s" % (name, hx(payload)))
                a = self._recv(0.4)
                if DLE in a and (0x30 in a or 0x31 in a):      # ACK
                    self.log("   -> %s ACKed" % (name or "cmd")); return True
                self.log("   -> no ACK, retrying");
            elif NAK in r:
                self.log("   -> NAK (slave busy), retrying")
            time.sleep(0.1)
        self.log("   !! %s FAILED after %d tries" % (name, tries)); return False

    # -- poll the report channel for slave-originated data -------------
    def poll_report(self):
        self._poll(self.rpt_addr, "(report ch)")
        buf = self._recv(0.3)
        if not buf: return None
        if buf[0] == EOT and DLE not in buf:                   # nothing to report
            return None
        payload, _ = parse_frame(buf)
        if payload is not None:
            self._tx([DLE, 0x31], "ACK report")
            return payload
        self.log("   (no/!bad report frame)")
        return None

    # -- high-level lifecycle -----------------------------------------
    def configure(self):
        self.log("\n=== CONFIGURE ===")
        # G: params + tiny lookup table  (header: word, 4-byte, byte, count, table)
        self.send_command(bytes([0x47, 0x00,0x01, 0x20,0x06,0x91,0x07,
                                 0x05, 0x01, 0x04, 0xC0,0xC1,0xC2,0xC3]), "G params")
        # C: one 4-byte layout record {id=0001, data-offset=0000} + data pool "OK"
        self.send_command(bytes([0x43, 0x00,0x04, 0x00,0x01,0x00,0x00,
                                 0x02,0x4F,0x4B]), "C layout")
        # H: text content for fields
        self.send_command(bytes([0x48]) + b"PRODATA DEMO", "H text")

    def open_service(self):
        self.log("\n=== OPEN FOR SERVICE ===")
        # F: arm (4 param words) -> gate opens, unit waits for a card
        self.send_command(bytes([0x46, 0,0, 0,1, 0,2, 0,3]), "F arm/open")
        # I: show a 'ready' prompt
        self.send_command(bytes([0x49, 0x07]) + b"TOUCH ON", "I display")

    def handle_card(self, stripe):
        self.log("\n--- CARD READ: %s ---" % hx(stripe))
        # validate (host-side logic would go here). Demo: 'deduct' by dec byte0.
        new = bytearray(stripe)
        if new: new[0] = (new[0] - 1) & 0xFF
        self.send_command(bytes([0x51]) + bytes(new), "Q encode new value")
        self.send_command(bytes([0x48]) + b"FARE $2.00  THANKYOU", "H print ticket")
        self.send_command(bytes([0x45, 0x07]) + b"  OK  ", "E say OK")
        self.send_command(bytes([0x46, 0,0, 0,1, 0,2, 0,3]), "F re-arm")

    def close_service(self):
        self.log("\n=== CLOSE ===")
        self.send_command(bytes([0x49, 0x07]) + b" CLOSED ", "I CLOSED")

    def service_loop(self):
        self.log("\n=== SERVICE LOOP (Ctrl-C to close & exit) ===")
        while True:
            rpt = self.poll_report()
            if rpt is not None:
                # report tag 0x52 'R' = card read (as emitted by prodata_slave)
                if rpt and rpt[0] == 0x52 and len(rpt) >= 2:
                    self.handle_card(rpt[2:2+rpt[1]])
                else:
                    self.log("   report: %s" % hx(rpt))
            time.sleep(0.2)

def open_port(path, baud):
    """Open a serial device or pty in raw mode. Uses pyserial if present,
    else falls back to os.open + termios (no extra dependency)."""
    try:
        import serial
        ser = serial.Serial(path, baud, timeout=0.05)
        return ser.write, (lambda: ser.read(256))
    except ImportError:
        import os, termios, tty, select as _sel
        fd = os.open(path, os.O_RDWR | os.O_NOCTTY)
        tty.setraw(fd)
        try:
            a = termios.tcgetattr(fd)
            b = getattr(termios, "B%d" % baud, termios.B9600)
            a[4] = a[5] = b                       # ispeed/ospeed
            termios.tcsetattr(fd, termios.TCSANOW, a)
        except Exception:
            pass
        def rd():
            r, _, _ = _sel.select([fd], [], [], 0.05)
            return os.read(fd, 256) if r else b""
        return (lambda d: os.write(fd, d)), rd

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True, help="serial device (e.g. /dev/ttyUSB0 or the slave's /dev/pts/N)")
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--addr", type=int, default=3)
    args = ap.parse_args()
    try: sys.stdout.reconfigure(line_buffering=True)
    except Exception: pass

    write_fn, read_fn = open_port(args.port, args.baud)
    m = ProdataMaster(write_fn, read_fn, addr=args.addr)
    print("Prodata MASTER emulator -> addr N=%d (cmd %02X / report %02X)"
          % (m.N, m.cmd_addr, m.rpt_addr))
    try:
        m.configure()
        m.open_service()
        m.service_loop()
    except KeyboardInterrupt:
        pass
    finally:
        m.close_service()
        print("\nclosed. bye.")

if __name__ == "__main__":
    main()
