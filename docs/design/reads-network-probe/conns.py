import socket,threading,time
s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(512)
def acc():
    while 1:
        c,_=s.accept(); c.close()
threading.Thread(target=acc,daemon=True).start(); t=time.time()
for i in range(5000):
    c=socket.create_connection(s.getsockname()); c.close()
print('5k connections %.2f s'%(time.time()-t))
