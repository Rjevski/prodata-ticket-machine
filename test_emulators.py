#!/usr/bin/env python3
"""
Self-contained integration test: runs prodata_master.py against prodata_slave.py
over a raw pty, injects a card, and checks the full lifecycle completes.

Single-threaded & deterministic: the master's read pumps the slave, so there are
no timing races. Run:  python3 test_emulators.py
"""
import os, select, tty
import prodata_slave as ps
import prodata_master as pm

def main():
    m_fd, s_fd = os.openpty()
    tty.setraw(m_fd); tty.setraw(s_fd)            # raw: binary control bytes pass through
    rd = lambda fd: (os.read(fd, 512) if select.select([fd], [], [], 0)[0] else b"")

    slave = ps.ProdataSlave(lambda d: os.write(m_fd, d), addr=3,
                            log=lambda x: print("        [S]", x))

    def master_read():           # pump: let slave consume master's bytes & reply
        sd = rd(m_fd)
        slave.feed(sd) if sd else slave.tick()
        return rd(s_fd)

    master = pm.ProdataMaster(lambda d: os.write(s_fd, d), master_read, addr=3,
                              log=lambda x: print("[M]", x))

    master.configure()
    master.open_service()
    print("\n>>> passenger inserts card <<<")
    slave.queue_card(bytes.fromhex("0A112233"))
    ok = False
    for _ in range(20):
        rpt = master.poll_report()
        if rpt and rpt[0] == 0x52:
            master.handle_card(rpt[2:2+rpt[1]]); ok = True; break
    master.close_service()

    assert ok, "master never received the card report"
    assert slave.armed, "device was not armed by F"
    for c in "GCHFIQE":
        assert c in slave.config, "command %s never reached the slave" % c
    print("\nPASS: configure -> open -> card(encode/print/ok) -> close, all ACKed")

if __name__ == "__main__":
    main()
