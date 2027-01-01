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
  int len=snprintf(buf,sizeof buf,"POST /push HTTP/1.1\r\nHost: api.day.app\r\nContent-Type: application/json\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",(unsigned)strlen(payload));
  if(len>=sizeof buf)goto done;
 }else strcpy(buf,"GET / HTTP/1.1\r\nHost: api.day.app\r\nConnection: close\r\n\r\n");
 for(int i=0;i<(payload?2:1);i++){
  const char*src=i?payload:buf;
  for(int j=0,k=strlen(src);j<k;){
   int a=mbedtls_ssl_write(&ssl,(const unsigned char*)src+j,k-j>1024?1024:k-j);
   if(a<=0)goto done;
   j+=a;
  }
 }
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
typedef struct {long long time;int sim,idx;char*text;} Latest;

static void displaySMS(int sim,int idx,char*text){
 put("SIM%d #%d  ",sim,idx);
 for(size_t left=strlen(text);left;){
  int n=wolfSSH_stream_send(connection,(byte*)text,left>800?800:left);
  if(n<=0)return;
  text+=n;left-=n;
 }
 put("\r\n");
}

// Each scan covers one SIM. Match a reference only within a bounded time
// window and never combine two different bodies for the same sequence.
static void groupParts(Part*v,int n){
 for(int i=0;i<n;i++){
  Part*p=v+i;p->group=i;
  if(p->total==1)continue;
  long long best=3601;
  for(int j=0;j<i;j++){
   Part*q=v+j;
   if(q->group!=j||p->total!=q->total||p->ref!=q->ref||
      p->coding!=q->coding||strcmp(p->from,q->from))continue;
   long long dt=llabs(p->time-q->time);
   if(dt>=best)continue;
   int conflict=0;
   for(int k=j;k<i;k++)if(v[k].group==j&&v[k].seq==p->seq&&strcmp(v[k].body,p->body))conflict=1;
   if(!conflict){p->group=j;best=dt;}
  }
 }
}

static int scan(Mod*m,Latest*l,Config*baseline,int show){
 take(m);int ok=has(m,"AT+CMGF?","CMGF: 0")&&has(m,"AT+CPMS?","+CPMS: \"SM\"")&&cmd(m,"AT+CMGL=4","\r\nOK\r\n",12000);
 char*list=ok?strdup(m->b):NULL;give(m);if(!list)return -10;
 Part*v=calloc(64,sizeof *v);
 if(!v){free(list);return -10;}
 int sim=slot(m),result=0,n=0;char*p=list;
 while((p=strstr(p,"+CMGL:"))){
  int idx,state;p+=6;
  if(sscanf(p," %d,%d",&idx,&state)!=2||state>1)continue;
  char*q=strchr(p,'\n');if(!q||idx<1||idx>64||n>=64){result=-11;break;}q++;
  unsigned char hash[32];
  if(!*q||wc_Sha256Hash((byte*)q,strcspn(q,"\r\n"),hash)){result=-13;break;}
  Part*t=v+n;t->idx=idx;memcpy(&t->id,hash,8);
  if(baseline){baseline->seen[sim-1][idx-1]=t->id;continue;}
  pushText=!show&&!l;int valid=decode(q,t);pushText=0;
  if(!valid){result=-12;memset(t,0,sizeof *t);continue;}
  n++;
 }
 free(list);
 groupParts(v,n);
 for(int i=0;i<n;i++){
  Part*root=v+i;
  if(root->group!=i)continue;
  Part*order[256]={0},*newest=root;
  int count=0,seen=0;size_t size=180;
  for(int j=i;j<n;j++)if(v[j].group==i){
   Part*t=v+j;
   if(!order[t->seq]){order[t->seq]=t;count++;size+=strlen(t->body);}
   if(t->time>newest->time||(t->time==newest->time&&t->idx>newest->idx))newest=t;
   if(cfg.seen[sim-1][t->idx-1]==t->id)seen=1;
  }
  // Wait for all segments. A previous delivery or binding baseline
  // suppresses replay, including messages sent by older firmware.
  if(!show&&!l&&(seen||count!=root->total))continue;
  if(l&&(newest->time<l->time||(newest->time==l->time&&newest->idx<=l->idx)))continue;
  char*text=malloc(size);if(!text){result=-10;break;}
  Part*first=order[1]?order[1]:root;
  char incomplete[40]="";
  if(count<root->total)snprintf(incomplete,sizeof incomplete," [incomplete %d/%d]",count,root->total);
  int used=snprintf(text,size,"%s  %s%s  ",first->date,first->from,incomplete);
  for(int k=1;k<=root->total;k++)if(order[k]){
   size_t len=strlen(order[k]->body);memcpy(text+used,order[k]->body,len);used+=len;
  }
  text[used]=0;
  if(l){
   free(l->text);l->text=text;l->time=newest->time;l->idx=newest->idx;l->sim=sim;
  }else if(show){
   displaySMS(sim,first->idx,text);free(text);
  }else{
   result=https(cfg.key,sim,text);free(text);
   if(result==200){
    Config next=cfg;
    for(int j=i;j<n;j++)if(v[j].group==i)next.seen[sim-1][v[j].idx-1]=v[j].id;
    if(!persist(&next))result=-14;
   }
   break;
  }
 }
 if(show&&!n&&!result)put("SIM%d empty\r\n",sim);
 for(int i=0;i<n;i++)free(v[i].body);
 free(v);return result;
}
static void inbox(Mod*m){
 if(scan(m,NULL,NULL,1))put("SIM%d incomplete scan\r\n",slot(m));
}
static void latest(int filter){
 Latest l={0};int a=filter==2?0:scan(&one,&l,NULL,0),b=filter==1?0:scan(&two,&l,NULL,0);
 if(a||b)put("Incomplete scan SIM1=%d SIM2=%d\r\n",a,b);
 if(l.sim){displaySMS(l.sim,l.idx,l.text);free(l.text);}
 else if(!a&&!b)history(filter,2);
}
static void tick(void){
 static int next;
 if(!cfg.key[0]||blocked||now()<due)return;
 int which=next;next^=1;
 int r=scan(which?&two:&one,NULL,NULL,0);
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
   if(invalid||i<10||blocked||scan(&one,NULL,&t,0)||scan(&two,NULL,&t,0)){put("binding precheck failed\r\n");return;}
  }else if(!cfg.key[0]){put("Bark OFF\r\n");return;}
  last=https(bind?t.key:cfg.key,0,"板载推送测试 · 中国电信 4G");
  if(bind&&last==200){if(persist(&t))put("BARK_BOUND\r\n");else put("save failed\r\n");}
  else put("Bark result %d\r\n",last);
 }else put("bark status|test|probe|check|bind|off\r\n");
}
