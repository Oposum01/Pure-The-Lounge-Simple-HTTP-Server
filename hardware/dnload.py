#!/usr/bin/env python3
"""Robuster DFU-Downloader (DFU 1.1) per pyusb fuer das PURE-Radio (149a:0158).
Schreibt ein Image block-sequentiell. Aufruf: dnload.py <image>
Zuverlaessiger als dfu-util bei diesem Geraet (dfu-util bricht oft vor dem Schreiben ab)."""
import sys, time, usb.core, usb.util

DNLOAD, GETSTATUS, CLRSTATUS, GETSTATE, ABORT = 1,3,4,5,6
IN, OUT = 0xA1, 0x21
BS = 528

img = open(sys.argv[1],'rb').read()
assert len(img) % BS == 0, f"Groesse {len(img)} nicht Vielfaches von {BS}"
nblocks = len(img)//BS

d = usb.core.find(idVendor=0x149a, idProduct=0x0158)
assert d, "Geraet nicht gefunden (im DFU-Modus?)"
usb.util.claim_interface(d, 0)

def getstatus():
    s = bytes(d.ctrl_transfer(IN, GETSTATUS, 0, 0, 6, timeout=5000))
    poll = s[1] | (s[2]<<8) | (s[3]<<16)
    return s[0], s[4], poll

def clean():
    for _ in range(4):
        for req_args in ((OUT,ABORT,0,0,b''), (IN,2,0,0,BS), (OUT,ABORT,0,0,b'')):
            try: d.ctrl_transfer(*req_args, timeout=5000)
            except usb.core.USBError: pass
        st,sta,_ = getstatus()
        if st==0 and sta==2: return True
    return False

print("Status aufraeumen ...", flush=True); clean()
st,sta,_ = getstatus(); print(f"vor Download: bStatus={st} bState={sta}", flush=True)

print(f"Schreibe {len(img)} Bytes in {nblocks} Bloecken ...", flush=True)
t0=time.time()
for i in range(nblocks):
    d.ctrl_transfer(OUT, DNLOAD, i & 0xFFFF, 0, img[i*BS:(i+1)*BS], timeout=10000)
    while True:
        st,sta,poll = getstatus()
        if st != 0:
            print(f"\nFEHLER bei Block {i}: bStatus={st} bState={sta}", flush=True)
            usb.util.release_interface(d,0); sys.exit(2)
        if sta == 4: time.sleep(poll/1000.0); continue
        break
    if (i+1)%1000==0 or i+1==nblocks:
        print(f"  {(i+1)*BS/1048576:.2f} MiB ({100*(i+1)//nblocks}%)", flush=True)

print("Abschluss (manifest) ...", flush=True)
d.ctrl_transfer(OUT, DNLOAD, nblocks & 0xFFFF, 0, b'', timeout=10000)
for _ in range(60):
    st,sta,poll = getstatus()
    if sta==2: break
    if st!=0: print(f"Manifest-Fehler: bStatus={st} bState={sta}", flush=True); break
    time.sleep(max(poll,100)/1000.0)
print(f"Endstatus: bStatus={st} bState={sta}", flush=True)
usb.util.release_interface(d,0)
print(f"FERTIG: {len(img)} Bytes in {time.time()-t0:.0f}s", flush=True)
