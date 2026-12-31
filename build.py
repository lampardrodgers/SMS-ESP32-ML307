import os
os.umask(0o077)
from pathlib import Path
import shlex,subprocess,concurrent.futures,sys
sdk='esp32-2.0.17/tools/sdk/esp32c3'
flags={a.split('.')[1]+a.split('=')[0].split('.')[-2]:a.split('=',1)[1].replace('{compiler.sdk.path}',sdk) for a in open('esp32-2.0.17/platform.txt') if a.startswith('compiler.') and '.esp32c3=' in a}
gcc='v4/riscv32-esp-elf/bin/riscv32-esp-elf-gcc'
cc=[gcc,'-march=rv32imc','-mabi=ilp32','-Os','-ffunction-sections','-fdata-sections','-fno-jump-tables','-fno-tree-switch-conversion','-std=gnu11','-w','-I.','-Iwolfssh','-Iwolfssl','-DWOLFSSL_USER_SETTINGS','-DWOLFSSH_USER_IO','-DWOLFSSH_NO_FILESYSTEM','-DWOLFSSH_NO_CLIENT','-I'+sdk+'/dio_qspi/include']+shlex.split(flags['cpreprocessorflags'].replace('-DHAVE_CONFIG_H','').replace('"v4.4.7-dirty"','\\"v4.4.7\\"').replace('"mbedtls/esp_config.h"','\\"mbedtls/esp_config.h\\"'))
Path('obj').mkdir(exist_ok=True)
def compile(f):
 o='obj/'+f.replace('/','_')+'.o'
 if subprocess.call(cc+['-c',f,'-o',o]):return None
 return o
files=['wolfssl/wolfcrypt/src/'+n+'.c' for n in 'aes sha sha256 sha512 hmac hash kdf random ecc curve25519 ed25519 fe_low_mem ge_low_mem sp_int sp_c32 wc_port wc_encrypt logging memory signature error asn coding cryptocb wolfmath'.split()]+['wolfssh/src/'+n+'.c' for n in 'ssh internal log io port ossh'.split()]+['main.c']
with concurrent.futures.ThreadPoolExecutor(6) as pool:objs=list(pool.map(compile,files))
if None in objs:sys.exit(1)
ld=flags['cflags'].replace('-march=rv32imc','-march=rv32imc').replace('-u _Z5setupv -u _Z4loopv','').replace('-Wl,--wrap=esp_log_write -Wl,--wrap=esp_log_writev -Wl,--wrap=log_printf','')
subprocess.check_call([gcc,'-mabi=ilp32','-L'+sdk+'/ld','-L'+sdk+'/dio_qspi','-L'+sdk+'/lib']+shlex.split(ld)+['-o','board.elf','-Wl,--start-group']+objs+flags['clibs'].split()+['-Wl,--end-group'])
subprocess.check_call(['esptool','--chip','esp32c3','elf2image','--flash-size','4MB','--flash-mode','dio','--flash-freq','80m','-o','board.bin','board.elf'])
