#include "esp_flash.h"
#include "esp_rom_crc.h"
static U le32(unsigned char*b){U n;memcpy(&n,b,4);return n;}
typedef struct {U off;uint16_t len;unsigned char ns,chunk;char key[16];} Chunk;
typedef struct {U id;unsigned char ns,start,n;char key[16];} Entry;
static int byid(const void*a,const void*b){
 U i=((const Entry*)a)->id,j=((const Entry*)b)->id;return i>j?-1:i<j;
}
static void clean(char*s){for(;*s;s++)if((unsigned char)*s<32||*s==127)*s=' ';}
static void history(int filter,int summary){
 unsigned char*page=malloc(4096),*x=malloc(2168);
 Chunk*chunks=calloc(850,sizeof(Chunk));Entry*entries=calloc(460,sizeof(Entry));
 if(!page||!x||!chunks||!entries){put("insufficient memory\r\n");goto cleanup;}
 int nc=0,ne=0,n1=0,n2=0;
 for(U addr=0x310000;addr<0x400000;addr+=4096){
  if(esp_flash_read(NULL,page,addr,4096)!=ESP_OK){put("flash read error\r\n");goto cleanup;}
  if(le32(page)!=0xfffffffeU&&le32(page)!=0xfffffffcU)continue;
  for(int j=0;j<126;){
   unsigned char*z=page+64+j*32;
   if(((page[32+j/4]>>(2*(j%4)))&3)!=2){j++;continue;}
   int span=z[2];j+=span?span:1;
   if(j>126||!span||z[8]!='m'||!isdigit(z[9])||!memchr(z+8,0,16))continue;
   if(z[1]==66&&nc<850){
    U size=z[24]+256*z[25];
    if(size>(span-1)*32||esp_rom_crc32_le(0xffffffff,z+32,size)!=le32(z+28))continue;
    Chunk*c=&chunks[nc++];c->off=addr+(z-page)+32;c->len=size;c->ns=z[0];c->chunk=z[3];memcpy(c->key,z+8,16);
   }else if(z[1]==72&&ne<460&&le32(z+24)==2168){
    Entry*e=&entries[ne++];e->ns=z[0];e->n=z[28];e->start=z[29];memcpy(e->key,z+8,16);e->id=strtoul(e->key+1,NULL,10);
   }
  }
 }
 qsort(entries,ne,sizeof(Entry),byid);
 for(int k=0;k<ne;k++){
  Entry*e=&entries[k];int at=0;
  for(int j=0;j<e->n;j++){
   int idx=nc-1;for(;idx>=0;idx--){Chunk*c=&chunks[idx];if(c->ns==e->ns&&c->chunk==e->start+j&&!strcmp(e->key,c->key))break;}
   if(idx<0||at+chunks[idx].len>2168){at=0;break;}
   if(esp_flash_read(NULL,x+at,chunks[idx].off,chunks[idx].len)!=ESP_OK){at=0;break;}
   at+=chunks[idx].len;
  }
  if(at!=2168||x[0]!=1||x[16]>1)continue;
  if(x[16])n2++;else n1++;
  if(summary==1||(filter&&x[16]+1!=filter))continue;
  if(summary==2)put("[archive] ");
  x[73]=x[113]=x[2162]=0;clean((char*)x+26);clean((char*)x+74);clean((char*)x+114);
  if(put("SIM%d #%u  %s  %s  ",x[16]+1,le32(x+4),(char*)x+74,(char*)x+26)<0)break;
  if(wolfSSH_stream_send(connection,x+114,strlen((char*)x+114))<0)break;
  put("\r\n");if(summary==2)goto cleanup;
 }
 put("Factory archive: SIM1 %d / SIM2 %d (read-only)\r\n",n1,n2);
cleanup: free(page);free(x);free(chunks);free(entries);
}
