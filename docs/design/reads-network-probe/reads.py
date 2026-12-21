# probe: inotify marks on credential files while a command runs; rootless, no wrapper
import ctypes,os,struct,subprocess,sys,time
libc=ctypes.CDLL(None,use_errno=True); fd=libc.inotify_init1(os.O_CLOEXEC|os.O_NONBLOCK); files=sys.argv[1].split(','); wd={}
t=time.time()
for f in files: w=libc.inotify_add_watch(fd,f.encode(),0x1|0x20|0x10); wd[w]=f
setup=time.time()-t; r=subprocess.run(sys.argv[2],shell=True,capture_output=True)
try: d=os.read(fd,65536)
except BlockingIOError: d=b''
i=0; seen={}
while i<len(d):
    w,m,c,l=struct.unpack_from('iIII',d,i); i+=16+l; seen.setdefault(wd[w],set()).update(n for b,n in((1,'read'),(0x20,'open'),(0x10,'close'))if m&b)
print(sys.argv[2][:58].ljust(58),{os.path.basename(k):sorted(v) for k,v in seen.items()},'marks %.2f ms'%(setup*1000))
