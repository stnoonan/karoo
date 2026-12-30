# Wrapper for mtkclient. Usage: karoo_mtk.py [--brom] [--hours N] [--image NAME] <mode>
#   flashboot --image patched_boot_5g_v4.img writes the named whitelisted image (--image is required).
# config|backup|boot|test are read-only. flashboot|restoreboot WRITE the boot partition.
import os, sys, time, subprocess, datetime, traceback
ROOT=os.path.dirname(os.path.abspath(__file__))
MTK=os.path.join(ROOT,'mtkclient'); LOG=os.path.join(ROOT,'logs','mtk-wait.log'); BK=os.path.join(ROOT,'backup')
args=sys.argv[1:]
brom='--brom' in args
hours=float(args[args.index('--hours')+1]) if '--hours' in args else 3.0
image=args[args.index('--image')+1] if '--image' in args else None
mode=[a for a in args if a in('config','backup','boot','test','flashboot','restoreboot')][0]
FLASH=mode in('flashboot','restoreboot')
if FLASH: LOG=os.path.join(ROOT,'logs','mtk-flash.log')
log=open(LOG if mode!='test' else os.path.join(ROOT,'logs','test.log'),'a',encoding='utf-8',errors='replace',buffering=1)
class F:
    def __init__(s): s.last=0; s.buf=''
    def write(s,t):
        if not t: return 0
        if t.strip('.\n')=='' : return len(t)
        if t in ('Preloader','Port'): s.buf=t; return len(t)
        if s.buf:
            pre,s.buf=s.buf,''
            if 'Handshake failed, retrying' in t or 'Hint' in t: return len(t)
            log.write(pre)
        if 'Handshake failed, retrying' in t: return len(t)
        if t.lstrip().startswith('Port') and 'Hint' in t or t.lstrip().startswith('Hint:'): return len(t)
        if 'Power off the phone before connecting' in t: return len(t)
        if '\r' in t and ('%' in t):
            if time.time()-s.last<15: return len(t)
            s.last=time.time(); t=t.replace('\r','')+'\n'
        log.write(t); return len(t)
    def flush(s): log.flush()
    def isatty(s): return False
    encoding='utf-8'
sys.stdout=sys.stderr=F()
def say(m): log.write(f"\n[{datetime.datetime.now():%H:%M:%S}] KAROO: {m}\n")
os.chdir(MTK); sys.path.insert(0,MTK)
from mtkclient.config.usb_ids import default_ids
default_ids.clear(); default_ids[0x0E8D]={ (0x0003 if brom else 0x2000): -1, 0x2001:-1 }
import mtk as cli
from mtkclient.Library.DA.mtk_da_handler import DaHandler
from mtkclient.Library.mtk_class import Mtk
from mtkclient.Library.Connection.usblib import UsbClass
from mtkclient.Library.Port import Port
import usb.core
_c=UsbClass.connect; _h=Port.run_handshake; _seen={}
def say1(m,gap=2):
    if time.time()-_seen.get(m,0)>gap: _seen[m]=time.time(); say(m)
def _conn(self,*a,**k):
    self.configuration=None
    try: ok=_c(self,*a,**k)
    except Exception as e:
        say1(f'USB open error: {e!r}'); return False
    if ok: say(f'USB opened {self.vid:04x}:{self.pid:04x} interface {self.interface}')
    elif getattr(self,'device',None) is not None:
        say1(f'USB device {self.vid:04x}:{self.pid:04x} seen but could not be opened yet')
    return ok
def _hs(self,*a,**k):
    try: ok=_h(self,*a,**k)
    except Exception as e: say(f'handshake error: {e!r}'); ok=False
    say('handshake OK' if ok else 'handshake FAILED')
    return ok
UsbClass.connect=_conn; Port.run_handshake=_hs
def refuse(*a,**k): say('STOP: device reports protection; refusing to crash or exploit. Nothing written.'); os._exit(3)
Mtk.bypass_security=refuse; Mtk.crasher=refuse
# ---- flashboot / restoreboot: write only the boot partition, verify, reset ----
import hashlib
FL=os.path.join(ROOT,'flash')
H_ORIG='990f4ff10504f60f259b02198aecacb64280f5be180ad86611615af254a8aa4e'
# v1 images (patched_boot.img, patched_boot_5g.img) boot-loop and are deliberately not listed
IMAGES={
        # v2: fixed packaging
        'control_boot_v2.img':'9544d32845772acd340a1560e5432f0ff2a51d6419f4abcd7c8842f2bd964e7d',
        'patched_boot_v2.img':'d2d9056e8c2e07f495fe958edb9c786390b0b6a85036e80154a9afc663ce2775',
        'patched_boot_5g_v2.img':'1f08263215a2322fd2d605a6a44689f9577a1a8a8d50cfe068a807b3e2f34386',
        # v3: + assoc ID255 NULL-handler fix
        'patched_boot_v3.img':'78b2236ee2e74e27989b101cdeab69b63c4f25be1e9da0b2c4698f65db5f11b9',
        'patched_boot_5g_v3.img':'5c4e43f841dbdffe058abfc18568704b2eb2a10f4b44140c270d68eaeda5d14f',
        # v4: + P2P GO/AP limited to 5 GHz ch 36-48
        'patched_boot_5g_v4.img':'c4c06f9370469cd92c45b942e0aafd8e2cc63ced7d232c879cebb7750945526a',
        # v5: + dynamic STA-channel follower for P2P GO on DFS channels
        'patched_boot_5g_v5.img':'dbf1785c14785bed87fa6ed3b147731a83f2e121671bcc8bf3aad7a1d64e438e'}
BOOT_ADDR=60416*512; BOOT_LEN=16*1024*1024
def sha(fn):
    try:
        with open(fn,'rb') as f: return hashlib.sha256(f.read()).hexdigest()
    except OSError: return None
def flash_target():
    o=os.path.join(FL,'boot.img'); p=os.path.join(FL,'patched_boot.img')
    if sha(o)!=H_ORIG: say('ABORT: flash/boot.img missing or wrong hash. Nothing written.'); os._exit(5)
    if mode=='restoreboot': return o,H_ORIG
    if image is not None:
        name=os.path.basename(image)
        if name not in IMAGES: say(f'ABORT: unknown --image {image}; allowed: {", ".join(IMAGES)}. Nothing written.'); os._exit(5)
        p=os.path.join(FL,name)
        if sha(p)!=IMAGES[name]: say(f'ABORT: flash/{name} missing or wrong hash. Nothing written.'); os._exit(5)
        return p,IMAGES[name]
    say('ABORT: flashboot needs --image NAME (the old default patched_boot.img boot-loops). Use e.g. patched_boot_5g_v4.img. Nothing written.'); os._exit(5)
def do_flash(m):
    src,want=flash_target()
    da=m.daloader
    def rd(name):
        fn=os.path.join(out,name)
        da.readflash(addr=BOOT_ADDR,length=BOOT_LEN,filename=fn,parttype='user')
        return sha(fn)
    def reset():
        da.shutdown(bootmode=0); say('reset sent')
    res=da.detect_partition('boot','user')
    if not res[0] or res[1].sector*m.config.pagesize!=BOOT_ADDR or res[1].sectors*m.config.pagesize!=BOOT_LEN:
        say('ABORT: boot partition is not where expected. Nothing written.'); reset(); os._exit(6)
    cur=rd('before.img')
    if cur is None: say('ABORT: could not read current boot. Nothing written.'); reset(); os._exit(6)
    say(f'current boot sha256 {cur}')
    if cur==want: say('boot already has the target image. Nothing written.'); reset(); os._exit(0)
    if mode=='flashboot' and cur!=H_ORIG and cur not in IMAGES.values():
        say('ABORT: current boot is not the original or a known image. Nothing written.'); reset(); os._exit(6)
    say(f'WRITING boot from {src}')
    ok=da.writeflash(addr=BOOT_ADDR,length=BOOT_LEN,filename=src,parttype='user')
    got=rd('readback.img')
    if not ok or got!=want:
        say(f'FAILED: write={ok} readback sha256 {got}. Device left in DA mode, not reset. Run restoreboot.')
        os._exit(7)
    say(f'VERIFIED: readback sha256 {got}')
    reset(); say(f'DONE. {mode} complete'); os._exit(0)
orig=DaHandler.configure_da
def cfg(self,m):
    if FLASH and (m is None or not m.config.target_config): refuse()
    if m is not None and m.config.target_config:
        tc=m.config.target_config; say(f"CAUGHT device. brom={m.config.is_brom} SBC={tc['sbc']} SLA={tc['sla']} DAA={tc['daa']}")
        if tc['sbc'] or tc['sla'] or tc['daa']: refuse()
    r=orig(self,m)
    if r is not None and FLASH:
        say('DA loaded')
        try: do_flash(r)
        except BaseException: say('FAILED during flash sequence: '+traceback.format_exc()); os._exit(8)
    if r is not None: say('DA loaded, reading now')
    return r
DaHandler.configure_da=cfg
def driver():
    return os.path.exists(os.path.join(ROOT,'winusb.ok'))
def run(a):
    sys.argv=['mtk.py','--stock']+a
    try: return cli.main()
    except SystemExit as e: return e.code
    except Exception: say('ERROR '+traceback.format_exc()); return 1
if mode!='test':
    import ctypes
    _k=ctypes.WinDLL('kernel32',use_last_error=True); _k.CreateMutexW.restype=ctypes.c_void_p
    _mx=_k.CreateMutexW(None,False,'Local\\karoo_mtk_waiter')
    if ctypes.get_last_error()==183: say('another waiter is already running; exiting'); sys.exit(4)
if mode=='test':
    _u=UsbClass(portconfig=default_ids,devclass=10); _t=time.time()
    for _ in range(10): _u.connect()
    say(f'test: WinUSB backend, {len(list(usb.core.find(find_all=True,backend=_u.backend)))} devices, poll {(time.time()-_t)*100:.0f} ms')
    import threading; threading.Timer(8,lambda:(say('test ok, still waiting'),os._exit(0))).start(); run(['printgpt']); say('exited early'); sys.exit(1)
if FLASH: flash_target()
open(os.path.join(ROOT,'waiter.pid'),'w').write(str(os.getpid()))
end=time.time()+hours*3600
say(f'waiter started pid={os.getpid()} mode={mode} brom={brom}, gives up in {hours}h')
if not driver():
    say('WAITING FOR WINUSB DRIVER: accept the UAC prompt (or run install-winusb.cmd)')
    while not driver():
        if time.time()>end: say('gave up waiting for driver'); sys.exit(2)
        time.sleep(3)
    say('WinUSB driver installed')
out=os.path.join(FL if FLASH else BK,(mode+'-' if FLASH else '')+datetime.datetime.now().strftime('%Y%m%d-%H%M%S')); os.makedirs(out)
o=out.replace('\\','/')
if mode=='config': cmds=None
elif FLASH: cmds='printgpt'  # do_flash() runs inside configure_da and exits
elif mode=='boot': cmds=f'printgpt;r boot {o}/boot.img;reset'
else: cmds=f'printgpt;r boot {o}/boot.img;rl {o}/parts --skip userdata;r preloader {o}/preloader_boot1.bin --parttype boot1;r preloader {o}/preloader_boot2.bin --parttype boot2;r userdata {o}/userdata.bin;reset'
try:
    _u=UsbClass(portconfig=default_ids,devclass=10)
    _d=list(usb.core.find(find_all=True,backend=_u.backend))
    say(f'WinUSB/libusb backend active, {len(_d)} USB devices visible; MediaTek now: '+(' '.join(f'{x.idVendor:04x}:{x.idProduct:04x}' for x in _d if x.idVendor==0xe8d) or 'none'))
    del _d
except Exception as e: say(f'startup enumeration error: {e!r}')
say(f'WAITING FOR DEVICE. output dir {out}')
while time.time()<end:
    rc=run(['gettargetconfig'] if cmds is None else ['multi',cmds])
    if FLASH and rc==1: say('FAILED before flashing. Nothing written.'); os._exit(1)
    if cmds is None or os.listdir(out) or rc==1:
        break
    time.sleep(1)
b=os.path.join(out,'boot.img')
if os.path.exists(b) and os.path.getsize(b)==16*1024*1024 and open(b,'rb').read(8)==b'ANDROID!': say(f'DONE. boot.img OK: {b}')
else: say('FINISHED without a valid boot.img' if cmds else 'FINISHED config check')
