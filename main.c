#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "esp_random.h"
#include "bootloader_random.h"
#include "esp_system.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <ctype.h>
#include "wolfssh/ssh.h"
#include "wolfssh/error.h"
#include "wolfssl/wolfcrypt/hmac.h"
#include "keys.h"
typedef unsigned int U;
#define ms(t) vTaskDelay(pdMS_TO_TICKS(t)+1)
#define now() (esp_timer_get_time()/1000)
#define REG32(a) (*(volatile U*)(a))
static void trace(const char*f,...){
 char s[62];va_list a;va_start(a,f);vsnprintf(s,sizeof s,f,a);va_end(a);
 if(REG32(0x60043004)&2){for(char*p=s;*p;p++)REG32(0x60043000)=*p;REG32(0x60043000)=10;REG32(0x60043004)=1;}
}
int board_rand(unsigned char*b,unsigned n){esp_fill_random(b,n);return 0;}
typedef struct {int port;char b[21800];int n;} Mod;
static Mod one={.port=1},two={.port=0};
static SemaphoreHandle_t lock;
static volatile bool safe;
static int rx(Mod*m,int timeout){
 int a=uart_read_bytes(m->port,m->b+m->n,sizeof(m->b)-1-m->n,pdMS_TO_TICKS(timeout));
 if(a>0)m->n+=a;
 m->b[m->n]=0;return a;
}
static int wait4at(Mod*m,const char*target,int timeout){
 int64_t until=now()+timeout;m->n=0;m->b[0]=0;
 while(now()<until&&m->n<sizeof(m->b)-1){
  if(rx(m,30)<=0)continue;
  if(strstr(m->b,target))return 1;
  if(strstr(m->b,"ERROR\r\n")||strstr(m->b,"+CMS ERROR:")||strstr(m->b,"+CME ERROR:"))break;
 }
 return 0;
}
static void tx(Mod*m,const char*s){uart_write_bytes(m->port,s,strlen(s));}
static int cmd(Mod*m,const char*s,const char*target,int t){
 uart_flush_input(m->port);tx(m,s);tx(m,"\r");return wait4at(m,target,t);
}
static int at(Mod*m,const char*s){return cmd(m,s,"\r\nOK\r\n",2400);}
static int has(Mod*m,const char*s,const char*match){return at(m,s)&&strstr(m->b,match);}
static int guard(void){
 return has(&two,"AT+MUECONFIG=\"autoconn\"","\"autoconn\",0")&&has(&two,"AT+MDIALUPCFG=\"auto\"","\"auto\",0");
}
static int modem(Mod*m){
 if(!at(m,"AT")&&!at(m,"AT"))return 0;
 if(!has(m,"AT+CGMM","ML307A"))return 0;
 if(m==&two&&!guard())return 0;
 if(has(m,"AT+CFUN?","CFUN: 0"))cmd(m,"AT+CFUN=1","OK",12000);
 return 1;
}
static int protect(void){
 Mod*m=&two;
 if(!at(m,"AT+CGACT?"))return 0;
 if(strstr(m->b,"+CGACT: 1,1\r\n")){
  if(!strstr(m->b,"+CGACT: 8,1\r\n")||!guard()||!has(m,"AT+CIMI","\r\n234"))return 0;
  if(!has(m,"AT+CGDCONT?","1,\"IP\",\"GIFFGAFF.COM.")||!strstr(m->b,"8,\"IPV4V6\",\"IMS\""))return 0;
  if(!cmd(m,"AT+CGACT=0,1","\r\nOK\r\n",12000))return 0;
  trace("SIM2 CID1 stopped");ms(200);
 }
 if(!has(m,"AT+CGACT?","+CGACT: 8,1\r\n"))return 0;
 char*p=m->b;while((p=strstr(p,"+CGACT: "))){if(strncmp(p+8,"8,1",3))return 0;p+=8;}
 return has(m,"AT+CGCONTRDP","\"IMS\"")&&!strstr(m->b,"GIFFGAFF");
}
static void watch2(void*unused){
 int i=0,initialized=0;
 for(;;){
  xSemaphoreTake(lock,portMAX_DELAY);
  if(!initialized)initialized=modem(&two);
  safe=initialized&&protect();
  if(!safe&&i%6==5)initialized=0; if((i++%30)==0)trace("SIM2 safe=%d init=%d",safe,initialized);
  xSemaphoreGive(lock);ms(1700);
 }
}
static int allowed(void){
 return has(&one,"AT+CEREG?","CEREG: 0,1")&&has(&one,"AT+COPS?","\"46011\"")&&has(&one,"AT+CIMI","\r\n460")&&has(&one,"AT+CGDCONT?","\"ctnet");
}
static unsigned char cache[1040];static int pos,end,active;
static int writenet(WOLFSSH*ssh,void*data,word32 n,void*ctx){
 unsigned char*p=data;int total=n;
 while(n){
  int k=n>800?800:n;char s[48];snprintf(s,sizeof(s),"AT+MIPSEND=0,%d",k);
  if(!cmd(&one,s,">",3500))return -5;
  uart_write_bytes(1,p,k);
  if(!wait4at(&one,"OK",3000)&&!strstr(one.b,"+MIPSEND: 0,"))return -5;
  n-=k;p+=k;
 }
 return total;
}
static int fetch(void){
 Mod*m=&one;
 uart_flush_input(1);tx(m,"AT+MIPRD=0,1024\r");m->n=0;
 int64_t until=now()+1600;int off=0,count=0;
 while(now()<until){
  if(rx(m,30)<=0)continue;
  if(!off){
   if(strstr(m->b,"\r\nOK\r\n")&&!strstr(m->b,"+MIPRD: 0,"))return 0;
   char*p=strstr(m->b,"+MIPRD: 0,");
   if(!p){if(strstr(m->b,"ERROR")||strstr(m->b,"\"closed\""))return -1;continue;}
   p+=10;while(isdigit(*p))p++;
   if(*p==13)return 0;if(*p++!=44)continue;
   char*q;long k=strtol(p,&q,10);
   if(q==p||!*q)continue;
   if(k==0)return 0;
   if(k<0||k>1024||*q!=',')return -1;
   off=q+1-m->b;count=k;
  }
  if(m->n>=off+count+6){memcpy(cache,m->b+off,count);pos=0;end=count;return count;}
 }
 if(!off){trace("rx pending n=%d",m->n);return 0;}return -1;
}
static void tick(void);
static int readnet(WOLFSSH*ssh,void*data,word32 n,void*ctx){
 int64_t until=now()+(active?300000:60000);
 while(pos>=end){
  if(now()>until)return -5;
  int f=fetch();if(f<0)return -5;if(!f){tick();ms(110);}
 }
 int k=n>end-pos?end-pos:n;
 memcpy(data,cache+pos,k);pos+=k;return k;
}
static int authenticate(byte type,WS_UserAuthData*d,void*ctx){
 return type==WOLFSSH_USERAUTH_PUBLICKEY&&d->usernameSz==5&&!memcmp(d->username,"admin",5)&&d->sf.publicKey.publicKeySz==sizeof authorized&&!memcmp(d->sf.publicKey.publicKey,authorized,sizeof authorized)?WOLFSSH_USERAUTH_SUCCESS:WOLFSSH_USERAUTH_FAILURE;
}
static int types(WOLFSSH*ssh,void*ctx){return WOLFSSH_USERAUTH_PUBLICKEY;}
static WOLFSSH*connection;
static int put(const char*f,...){
 char b[1024];va_list v;va_start(v,f);vsnprintf(b,sizeof b,f,v);va_end(v);
 return wolfSSH_stream_send(connection,(byte*)b,strlen(b));
}
#include "menu.h"
static void session(WOLFSSH_CTX*ctx){
 connection=wolfSSH_new(ctx);if(!connection)return;
 wolfSSH_SetIOReadCtx(connection,&one);wolfSSH_SetIOWriteCtx(connection,&one);
 active=0;int rc=wolfSSH_accept(connection);
 trace("ssh rc=%d error=%d heap=%d",rc,wolfSSH_get_error(connection),esp_get_free_heap_size());
 if(rc==WS_SUCCESS){
  active=1;
  if(wolfSSH_GetSessionType(connection)==WOLFSSH_SESSION_EXEC){
   const char*s=wolfSSH_GetSessionCommand(connection);char line[500];
   if(s&&strlen(s)<sizeof line){strcpy(line,s);dispatch(line,0);}
  }else menu();
  wolfSSH_stream_exit(connection,0);
 }
 wolfSSH_free(connection);connection=NULL;active=0;
}
static void channel(WOLFSSH_CTX*ctx){
 pos=end=0;
 if(!cmd(&one,"AT+MIPOPEN=0,\"TCP\",\"" RELAY_IP "\",443,12,2","+MIPOPEN: 0,0",15000)){trace("open failed");return;}
 trace("tcp open");
 unsigned char nonce[32],mac[32];int n=0;
 while(n<32){int k=readnet(NULL,nonce+n,32-n,NULL);if(k<1){trace("challenge read fail");return;}n+=k;}
 Hmac h;
 if(wc_HmacInit(&h,NULL,INVALID_DEVID))return;
 int ret=wc_HmacSetKey(&h,WC_SHA256,psk,sizeof psk)||wc_HmacUpdate(&h,nonce,32)||wc_HmacFinal(&h,mac);
 wc_HmacFree(&h);if(ret||writenet(NULL,mac,32,NULL)<0)return;
 trace("link ready");
 for(;;){
  char b;
  if(readnet(NULL,&b,1,NULL)!=1)return;
  if(b=='P'){if(writenet(NULL,"K",1,NULL)<0)return;}
  else if(b=='S'){session(ctx);return;}else return;
 }
}
static void task(void*unused){
 bootloader_random_enable();
 wolfSSH_Init();WOLFSSH_CTX*ctx=wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER,NULL);
 if(!ctx){trace("no ctx");esp_restart();}
 wolfSSH_CTX_SetWindowPacketSize(ctx,16384,8192);
 wolfSSH_SetIORecv(ctx,readnet);wolfSSH_SetIOSend(ctx,writenet);wolfSSH_SetUserAuth(ctx,authenticate);wolfSSH_SetUserAuthTypes(ctx,types);
 int r=wolfSSH_CTX_UsePrivateKey_buffer(ctx,hostkey,sizeof hostkey,WOLFSSH_FORMAT_ASN1);
 trace("SSH init %d heap=%d",r,esp_get_free_heap_size());
 gpio_set_direction(10,GPIO_MODE_OUTPUT);gpio_set_direction(5,GPIO_MODE_OUTPUT);
 gpio_set_level(10,0);gpio_set_level(5,0);ms(3200);gpio_set_level(10,1);ms(1400);gpio_set_level(5,1);ms(6200);
 for(int p=0;p<2;p++){
  uart_config_t c={.baud_rate=115200,.data_bits=UART_DATA_8_BITS,.parity=UART_PARITY_DISABLE,.stop_bits=UART_STOP_BITS_1,.flow_ctrl=UART_HW_FLOWCTRL_DISABLE,.source_clk=UART_SCLK_APB};
  ESP_ERROR_CHECK(uart_param_config(p,&c));ESP_ERROR_CHECK(uart_set_pin(p,p?6:3,p?7:4,-1,-1));ESP_ERROR_CHECK(uart_driver_install(p,8192,0,0,NULL,0));
 }
 lock=xSemaphoreCreateMutex();xTaskCreate(watch2,"sim2",6144,NULL,4,NULL);
 for(int i=0;!modem(&one);i++){trace("SIM1 init retry");if(i>6)esp_restart();ms(2000);}
 loadcfg();U fails=0;
 for(;;){
  if(allowed()){
   tick();channel(ctx);
   cmd(&one,"AT+MIPCLOSE=0","MIPCLOSE:",3000);ms(750);fails=0;
  }else{trace("SIM1 waiting");ms(3000);if(++fails>=30){modem(&one);fails=0;}}
 }
}
void app_main(void){esp_log_level_set("*",ESP_LOG_NONE);xTaskCreate(task,"board",40960,NULL,5,NULL);}
