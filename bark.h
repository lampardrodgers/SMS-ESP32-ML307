#include "socket.h"
#include "roots.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "cJSON.h"
static long long nettime;
static long long certtime(mbedtls_x509_time*t){return epoch(t->year,t->mon,t->day,t->hour,t->min,t->sec,0);}
static int checkdate(void*x,mbedtls_x509_crt*c,int depth,uint32_t*f){
 if(nettime<certtime(&c->valid_from)||nettime>certtime(&c->valid_to))*f|=MBEDTLS_X509_BADCERT_EXPIRED;
 if(*f)trace("debug cert depth=%d flags=%x",depth,*f);
 return 0;
}
static int rng(void*x,unsigned char*d,size_t n){esp_fill_random(d,n);return 0;}
static int bwrite(void*x,const unsigned char*d,size_t n){return bwritenet(NULL,(void*)d,n,NULL);}
static int bread(void*x,unsigned char*d,size_t n){
 int64_t limit=now()+9500;
 while(bpos>=bend){int r=bfetch();if(r<0||now()>limit)return MBEDTLS_ERR_SSL_TIMEOUT;if(!r)ms(85);}
 if(n>bend-bpos)n=bend-bpos;
 memcpy(d,bcache+bpos,n);bpos+=n;return n;
}
static int https(const char*key,int sim,const char*msg){
 if(!allowed()||!at(&one,"AT+CCLK?"))return -1;
 char*p=strstr(one.b,"+CCLK:");int y,m,d,h,n,s,z;
 if(!p||sscanf(p,"+CCLK: \"%d/%d/%d,%d:%d:%d%d",&y,&m,&d,&h,&n,&s,&z)!=7||y<26)return -2;
 nettime=epoch(2000+y,m,d,h,n,s,z);
 cmd(&one,"AT+MIPCLOSE=1","OK",900);
 if(!cmd(&one,"AT+MIPOPEN=1,\"TCP\",\"api.day.app\",443,12,2","+MIPOPEN: 1,0",15000))return -3;
 bpos=bend=0;
 mbedtls_ssl_context ssl;mbedtls_ssl_config cf;mbedtls_x509_crt ca;
 mbedtls_ssl_init(&ssl);mbedtls_ssl_config_init(&cf);mbedtls_x509_crt_init(&ca);
 int r=-4;char buf[3300],*payload=NULL;
 if(mbedtls_x509_crt_parse(&ca,(const unsigned char*)roots,sizeof roots)<0||mbedtls_ssl_config_defaults(&cf,MBEDTLS_SSL_IS_CLIENT,MBEDTLS_SSL_TRANSPORT_STREAM,MBEDTLS_SSL_PRESET_DEFAULT))goto done;
 mbedtls_ssl_conf_ca_chain(&cf,&ca,NULL);mbedtls_ssl_conf_authmode(&cf,MBEDTLS_SSL_VERIFY_REQUIRED);
 mbedtls_ssl_conf_verify(&cf,checkdate,NULL);mbedtls_ssl_conf_rng(&cf,rng,NULL);
 mbedtls_ssl_conf_min_version(&cf,3,3);
 if(mbedtls_ssl_setup(&ssl,&cf)||mbedtls_ssl_set_hostname(&ssl,"api.day.app"))goto done;
 mbedtls_ssl_set_bio(&ssl,NULL,bwrite,bread,NULL);
 r=mbedtls_ssl_handshake(&ssl);if(r)goto done;
 r=-6;
 if(key){
  cJSON*j=cJSON_CreateObject();
  if(j&&cJSON_AddStringToObject(j,"device_key",key)&&cJSON_AddStringToObject(j,"title",sim==1?"SIM1 · 中国电信":sim==2?"SIM2 · giffgaff":"DoubleCard · 4G")&&cJSON_AddStringToObject(j,"body",msg)&&cJSON_AddStringToObject(j,"group","DoubleCard"))payload=cJSON_PrintUnformatted(j);
  cJSON_Delete(j);if(!payload)goto done;
  int len=snprintf(buf,sizeof buf,"POST /push HTTP/1.1\r\nHost: api.day.app\r\nContent-Type: application/json\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",(unsigned)strlen(payload),payload);
  if(len>=sizeof buf)goto done;
 }else strcpy(buf,"GET / HTTP/1.1\r\nHost: api.day.app\r\nConnection: close\r\n\r\n");
 for(int j=0,k=strlen(buf);j<k;){int a=mbedtls_ssl_write(&ssl,(unsigned char*)buf+j,k-j);if(a<=0)goto done;j+=a;}
 r=-7;
 for(int j=0;j<sizeof(buf)-1;){
  int a=mbedtls_ssl_read(&ssl,(unsigned char*)buf+j,sizeof(buf)-1-j);if(a<=0)break;
  j+=a;buf[j]=0;char*body=strstr(buf,"\r\n\r\n");if(!body)continue;
  int code=0;sscanf(buf,"HTTP/%*s %d",&code);
  if(code!=200||!key){r=code?code:-8;break;}
  char*q=strchr(body,'{');if(!q)continue;
  cJSON*ans=cJSON_Parse(q);if(!ans)continue;
  cJSON*v=cJSON_GetObjectItem(ans,"code");r=cJSON_IsNumber(v)&&v->valueint>=100?v->valueint:-9;cJSON_Delete(ans);break;
 }
done:
 free(payload);mbedtls_ssl_free(&ssl);mbedtls_ssl_config_free(&cf);mbedtls_x509_crt_free(&ca);
 cmd(&one,"AT+MIPCLOSE=1","OK",1800);
 trace("debug https %d heap %d",r,esp_get_free_heap_size());return r;
}
typedef struct {U magic,seq;char key[104];uint64_t seen[2][64];U crc;} Config;
static Config cfg;
static int blocked,last,scanState[2]={1,1};
static int64_t due;
#define CFGADDR(i) (0x160000+4096*((i)&1))
#define MAGIC 0x42524b31
static U checksum(Config*c){return esp_rom_crc32_le(0xffffffff,(unsigned char*)c,offsetof(Config,crc));}
static void loadcfg(void){
 for(int i=0;i<2;i++){
  Config t;
  if(esp_flash_read(NULL,&t,CFGADDR(i),sizeof t)){blocked=1;continue;}
  if(t.magic==MAGIC&&checksum(&t)==t.crc){if(t.seq>cfg.seq)cfg=t;}
  else if(t.magic!=MAGIC){
   unsigned char page[4096];if(esp_flash_read(NULL,page,CFGADDR(i),4096)){blocked=1;continue;}
   for(int k=0;k<4096;k++)if(page[k]!=255)blocked=1;
  }
 }
}
static int persist(Config*t){
 if(blocked)return 0;
 t->magic=MAGIC;t->seq=cfg.seq+1;t->crc=checksum(t);Config v;U a=CFGADDR(t->seq);
 if(esp_flash_erase_region(NULL,a,4096)||esp_flash_write(NULL,t,a,sizeof v)||esp_flash_read(NULL,&v,a,sizeof v)||memcmp(&v,t,sizeof v))return 0;
 cfg=*t;return 1;
}
typedef struct {long long time;int sim,idx;char text[960];} Latest;
static int scan(Mod*m,Latest*l,Config*baseline){
 take(m);int ok=has(m,"AT+CMGF?","CMGF: 0")&&has(m,"AT+CPMS?","+CPMS: \"SM\"")&&cmd(m,"AT+CMGL=4","\r\nOK\r\n",12000);
 char*list=ok?strdup(m->b):NULL;give(m);if(!list)return -10;
 int sim=slot(m),result=0;char*p=list;
 while((p=strstr(p,"+CMGL:"))){
  int idx,state;char text[960];p+=6;
  if(sscanf(p," %d,%d",&idx,&state)!=2||state>1)continue;
  char*q=strchr(p,'\n');if(!q||idx<1||idx>64){result=-11;break;}q++;
  pushText=!l;int valid=decode(q,text);pushText=0;
  if(l){
   if(!valid){result=-12;continue;}
   if(stamp>l->time||(stamp==l->time&&idx>l->idx)){l->time=stamp;l->idx=idx;l->sim=sim;strcpy(l->text,text);}
   continue;
  }
  unsigned char hash[32];uint64_t id;
  if(!*q||wc_Sha256Hash((byte*)q,strcspn(q,"\r\n"),hash)){result=-13;break;}
  memcpy(&id,hash,8);
  if(baseline){baseline->seen[sim-1][idx-1]=id;continue;}
  if(cfg.seen[sim-1][idx-1]==id)continue;
  if(!valid){result=-12;continue;}
  result=https(cfg.key,sim,text);
  if(result==200){
   Config next=cfg;next.seen[sim-1][idx-1]=id;
   if(!persist(&next))result=-14;
  }
  break;
 }
 free(list);return result;
}
static void latest(int filter){
 Latest l={0};int a=filter==2?0:scan(&one,&l,NULL),b=filter==1?0:scan(&two,&l,NULL);
 if(a||b)put("Incomplete scan SIM1=%d SIM2=%d\r\n",a,b);
 if(l.sim)put("SIM%d #%d  %s\r\n",l.sim,l.idx,l.text);
 else if(!a&&!b)history(filter,2);
}
static void tick(void){
 static int next;
 if(!cfg.key[0]||blocked||now()<due)return;
 int which=next;next^=1;
 int r=scan(which?&two:&one,NULL,NULL);
 scanState[which]=(r<=-10&&r>=-14)?r:0;
 if(r&&!scanState[which])last=r;
 due=now()+(r<0||r>200?15000:2600);
}
static void barkcmd(char*s){
 if(!strcmp(s,"status")){put("Bark %s / SIM1 only / last=%d / flash=%s / revision=%u / scan1=%d scan2=%d\r\n",cfg.key[0]?"ON":"OFF",last,blocked?"blocked":"ready",cfg.seq,scanState[0],scanState[1]);return;}
 if(!strcmp(s,"off")){
  Config t={0};if(!persist(&t)){put("flash failure\r\n");return;}
  put(esp_flash_erase_region(NULL,CFGADDR(cfg.seq+1),4096)?"OFF, old sector erase failed\r\n":"Bark OFF\r\n");return;
 }
 if(!strcmp(s,"check")){put("Bark empty-key POST %d (expected 400)\r\n",https("",0,"check"));return;}
 if(!strcmp(s,"probe")){put("TLS api.day.app HTTP %d\r\n",https(NULL,0,NULL));return;}
 if(!strcmp(s,"test")||!strcmp(s,"bind")){
  Config t={0};int bind=s[0]=='b';
  if(bind){
   int i=0,invalid=0;unsigned char c;
   put("Bark Key (hidden) > ");
   for(;;){
    if(wolfSSH_stream_read(connection,&c,1)!=1)return;
    if(c==10||c==13)break;
    if(c==3||c==4)return;
    if(i>=100||(!isalnum(c)&&c!='_'&&c!='-')){invalid=1;continue;}
    t.key[i++]=c;
   }
   put("\r\n");
   if(invalid||i<10||blocked||scan(&one,NULL,&t)||scan(&two,NULL,&t)){put("binding precheck failed\r\n");return;}
  }else if(!cfg.key[0]){put("Bark OFF\r\n");return;}
  last=https(bind?t.key:cfg.key,0,"板载推送测试 · 中国电信 4G");
  if(bind&&last==200){if(persist(&t))put("BARK_BOUND\r\n");else put("save failed\r\n");}
  else put("Bark result %d\r\n",last);
 }else put("bark status|test|probe|check|bind|off\r\n");
}
