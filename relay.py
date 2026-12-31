import asyncio as a,hmac,os
from pathlib import Path
key=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'relay.key').read_bytes()
assert len(key)==32
board=None

async def device(r,w):
 global board
 trigger=None
 try:
  nonce=os.urandom(32)
  w.write(nonce)
  token=await a.wait_for(r.readexactly(32),15)
  if not hmac.compare_digest(token,hmac.digest(key,nonce,'sha256')):return
  if board:board[1].close()
  trigger=a.get_running_loop().create_future()
  board=(r,w,trigger)
  print('board ready',flush=True)
  while True:
   res,_=await a.wait([trigger],timeout=38)
   if res:break
   w.write(b'P');await w.drain()
   if await a.wait_for(r.readexactly(1),10)!=b'K':return
  cr,cw,hello,ready=trigger.result()
  w.write(b'P');await w.drain()
  if await a.wait_for(r.readexactly(1),4)!=b'K' or ready.done() or cr.at_eof():return
  ready.set_result(True)
  try:
   w.write(b'S'+hello);await w.drain()
   async def pipe(src,dst):
    while True:
     b=await a.wait_for(src.read(8192),370)
     if not b:break
     dst.write(b);await dst.drain()
   tasks=[a.create_task(pipe(cr,w)),a.create_task(pipe(r,cw))]
   _,pending=await a.wait(tasks,return_when=a.FIRST_COMPLETED)
   for t in pending:t.cancel()
   await a.gather(*tasks,return_exceptions=True)
  finally:cw.close()
 except (OSError,TimeoutError,a.IncompleteReadError):pass
 finally:
  if trigger and trigger.done() and not trigger.cancelled():
   ready=trigger.result()[3]
   if not ready.done():ready.set_result(False)
  if board and board[1] is w:board=None
  w.close()
async def client(r,w):
 try:
  line=await a.wait_for(r.readuntil(b'\n'),5)
  if not line.startswith(b'SSH-2.0-') or len(line)>255:return
  deadline=a.get_running_loop().time()+50
  while a.get_running_loop().time()<deadline and not r.at_eof():
   if board and not board[2].done() and not board[1].is_closing() and not board[0].at_eof():
    ready=a.get_running_loop().create_future()
    board[2].set_result((r,w,line,ready))
    try:
     if await a.wait_for(ready,16):w=None;return
    except TimeoutError:pass
   await a.sleep(.25)
 except (OSError,TimeoutError,a.IncompleteReadError,a.LimitOverrunError):pass
 finally:
  if w:w.close()
async def main():
 d=await a.start_server(device,'0.0.0.0',443,limit=8192)
 c=await a.start_server(client,'127.0.0.1',19638,limit=8192)
 async with c,d:await a.gather(c.serve_forever(),d.serve_forever())
a.run(main())
