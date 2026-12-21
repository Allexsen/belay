import time,os
t=time.time()
for i in range(100000): os.close(os.open('/etc/hostname',0))
print('100k opens %.2f s'%(time.time()-t))
