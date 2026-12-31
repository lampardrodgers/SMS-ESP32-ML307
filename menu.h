#include "gsm.h"
#include "history.h"
static void show_help(void){
 put("【设备与会话】\r\n"
     "  status         运行时间、信号、短信容量和数据保护\r\n"
     "  help           显示全部命令\r\n"
     "  exit / quit    退出 SSH，保留后台推送\r\n"
     "\r\n【查询短信】  1 = 中国电信，2 = giffgaff\r\n"
     "  latest         两卡中最新的一条\r\n"
     "  latest 1       电信最新一条\r\n"
     "  latest 2       giffgaff 最新一条\r\n"
     "  latest each    每张卡各一条，卡内为空时回查原厂存档\r\n"
     "  inbox          两卡当前收件箱\r\n"
     "  inbox 1 / inbox 2      指定卡收件箱\r\n"
     "  history        全部原厂存档（只读）\r\n"
     "  history 1 / history 2  指定卡原厂存档\r\n"
     "  history count  按卡统计存档数量\r\n");
 put("\r\n【发送短信】  仅交互模式，输入 SEND 确认，可能收费\r\n"
     "  send 1 +国际号码 正文    电信发送\r\n"
     "  send 2 +国际号码 正文    giffgaff 发送，注意漫游费\r\n"
     "\r\n【Bark 推送】  仅走 SIM1 数据\r\n"
     "  bark status    绑定状态和最近结果\r\n"
     "  bark test      向已绑定手机发送测试通知\r\n"
     "  bark probe     检查 HTTPS 连接，预期 200\r\n"
     "  bark check     空密钥检查推送接口，预期 400\r\n"
     "  bark bind      绑定或换绑，下一行输入设备 Key，不回显\r\n"
     "  bark off       停止推送并清除设备 Key\r\n");
}

static int pushText;
static char *utf(char*d,U c){
 if(pushText&&(c==10||c==13||c==9)){*d++=c;return d;}
 if(c<32||(c>=127&&c<=159)||(c>=0x202a&&c<=0x202e)||(c>=0x2066&&c<=0x2069))c=' ';
 if(c>=0xd800&&c<=0xdfff)c=0xfffd;
 if(c<128)*d++=c;
 else if(c<2048){*d++=192|(c>>6);*d++=128|(c&63);}
 else if(c<=65535){*d++=224|(c>>12);*d++=128|((c>>6)&63);*d++=128|(c&63);}
 else{*d++=240|(c>>18);*d++=128|((c>>12)&63);*d++=128|((c>>6)&63);*d++=128|(c&63);}
 return d;
}
static void unpack(char*out,unsigned char*b,int start,int count){
 int esc=0;
 for(int i=start;i<count;i++){
  int bit=7*i,j=bit/8;U v=((b[j]+256*b[j+1])>>(bit%8))&127;
  if(!esc&&v==27){esc=1;continue;}
  out=utf(out,esc?ext[v]:basic[v]);esc=0;
 }*out=0;
}
static int hx(char c){return isdigit(c)?c-'0':toupper(c)-'A'+10;}
static int swap(unsigned char c){return (c&15)*10+(c>>4);}
static long long epoch(int y,int m,int d,int h,int n,int sec,int zone){
 if(m<1||m>12||y<1)return 0;
 int days[]={0,31,59,90,120,151,181,212,243,273,304,334};
 int a=y-1;
 return ((365LL*a+a/4-a/100+a/400+days[m-1]+(m>2&&y%4==0&&(y%100||y%400==0))+d)*24+h)*3600+n*60+sec-zone*900;
}
static long long stamp;
static int decode(char*p,char*dest){
 unsigned char b[244]={0};int len=0;
 while(len<240&&isxdigit(p[0])&&isxdigit(p[1])){b[len++]=hx(p[0])*16+hx(p[1]);p+=2;}
 int i=1+b[0];if(i+3>len||(b[i]&3))return 0;
 int flags=b[i++],size=b[i++],type=b[i++],sz=(size+1)/2;
 if(size>32||i+sz+10>len)return 0;
 char sender[96]={0},body[760]={0},part[32]="";
 if((type&112)==80)unpack(sender,b+i,0,size*4/7);
 else{char*q=sender;if((type&112)==16)*q++='+';for(int k=0;k<size;k++)*q++="0123456789*#abc?"[(b[i+k/2]>>((k&1)*4))&15];}
 i+=sz+1;int coding=b[i++];unsigned char*ts=b+i;i+=7;
 stamp=epoch(2000+swap(ts[0]),swap(ts[1]),swap(ts[2]),swap(ts[3]),swap(ts[4]),swap(ts[5]),(ts[6]&8?-1:1)*swap(ts[6]&247));
 int udl=b[i++];unsigned char*data=b+i;
 int h=(flags&64)?1+data[0]:0;if(i+h>len)return 0;
 if(h>=6&&data[1]==0&&data[2]==3)snprintf(part,sizeof part," [%u/%u]",data[5],data[4]);
 if(h>=7&&data[1]==8&&data[2]==4)snprintf(part,sizeof part," [%u/%u]",data[6],data[5]);
 if((coding&12)==8||(coding&240)==224){
  if(i+udl>len)return 0;char*q=body;
  for(int k=h;k+1<udl;k+=2){U c=data[k]*256+data[k+1];
   if(c>=0xd800&&c<=0xdbff&&k+3<udl){U d=data[k+2]*256+data[k+3];if(d>=0xdc00&&d<=0xdfff){c=65536+1024*(c-0xd800)+d-0xdc00;k+=2;}}
   q=utf(q,c);
  }*q=0;
 }else if(!(coding&12)){
  if(udl>160||udl*7>(len-i)*8)return 0;
  unpack(body,data,(8*h+6)/7,udl);
 }else strcpy(body,"[binary]");
 snprintf(dest,960,"%02d-%02d %02d:%02d  %s%s  %s",swap(ts[1]),swap(ts[2]),swap(ts[3]),swap(ts[4]),sender,part,body);return 1;
}
static void take(Mod*m){if(m==&two)xSemaphoreTake(lock,portMAX_DELAY);}
static void give(Mod*m){if(m==&two)xSemaphoreGive(lock);}
static int slot(Mod*m){return m==&one?1:2;}
static void status(Mod*m){
 take(m);int reg=-1,csq=-1,used=-1,total=-1;
 if(at(m,"AT+CEREG?")){char*p=strstr(m->b,"+CEREG:");if(p)sscanf(p,"+CEREG: %*d,%d",&reg);}
 if(at(m,"AT+CSQ")){char*p=strstr(m->b,"+CSQ:");if(p)sscanf(p,"+CSQ: %d",&csq);}
 if(at(m,"AT+CPMS?")){char*p=strstr(m->b,"+CPMS:");if(p)sscanf(p,"+CPMS: \"SM\",%d,%d",&used,&total);}
 int sms=has(m,"AT+CNMI?","CNMI: 2,1,")&&has(m,"AT+CMGF?","CMGF: 0");
 int ok=m==&one?allowed():guard()&&protect();give(m);
 put("SIM%d  %s  CSQ %d  SMS %d/%d %s  %s\r\n",slot(m),reg==1?"home":reg==5?"roaming":"unregistered",csq,used,total,sms?"PDU":"check CNMI",m==&one?(ok?"China Telecom 4G / ctnet":"check network"):(ok?"giffgaff / IMS only / autodial OFF":"WARNING: IMS-only unconfirmed"));
}
static void inbox(Mod*m){
 take(m);int ok=has(m,"AT+CMGF?","CMGF: 0")&&cmd(m,"AT+CMGL=4","\r\nOK\r\n",12000);
 char*list=ok?strdup(m->b):NULL;give(m);
 if(!list){put("SIM%d read failed\r\n",slot(m));return;}
 int count=0;char*p=list;
 while((p=strstr(p,"+CMGL:"))){
  int idx,state;char text[960];p+=6;
  if(sscanf(p," %d,%d",&idx,&state)!=2||state>1)continue;
  char*q=strchr(p,'\n');if(!q)break;
  count++;if(!decode(q+1,text))strcpy(text,"[unsupported PDU]");
  if(put("SIM%d #%d  %s\r\n",slot(m),idx,text)<0)break;
 }
 free(list);if(!count)put("SIM%d empty\r\n",slot(m));
}
static int getln(char*s,int cap){
 int n=0,overflow=0;
 for(;;){
  unsigned char c;if(wolfSSH_stream_read(connection,&c,1)!=1)return -1;
  if(c==3||c==4)return -1;
  if(c=='\r'||c=='\n'){put("\r\n");if(overflow)n=0;s[n]=0;return n;}
  if(c==127||c==8){if(n){do n--;while(n&&((s[n]&192)==128));put("\b \b");}continue;}
  if(c<32)continue;
  if(n>=cap-1){overflow=1;continue;}
  s[n++]=c;wolfSSH_stream_send(connection,&c,1);
 }
}
static int encode(const char*number,const char*msg,char*hex){
 int n=strlen(number);if(*number!='+'||n<8||n>16||number[1]=='0'||!msg[0])return -1;
 number++;n--;unsigned char p[164]={0,1,0,n,145};int k=5;
 for(int i=0;i<n;i+=2){
  if(!isdigit(number[i])||(i+1<n&&!isdigit(number[i+1])))return -1;
  p[k++]=(number[i]-'0')+16*(i+1<n?number[i+1]-'0':15);
 }
 p[k++]=0;p[k++]=8;int off=k++;
 const unsigned char*x=(const unsigned char*)msg;
 while(*x){
  U c=*x++;int left=0;
  if(c>=0xc2&&c<=0xdf){c&=31;left=1;}
  else if(c>=0xe0&&c<=0xef){c&=15;left=2;}
  else if(c>=128||c<32)return -1;
  for(int j=0;j<left;j++){if((*x&192)!=128)return -1;c=c*64+(*x++&63);}
  if((left==2&&c<2048)||(c>=0xd800&&c<=0xdfff)||k-off>139)return -1;
  p[k++]=c>>8;p[k++]=c;
 }
 p[off]=k-off-1;for(int i=0;i<k;i++)sprintf(hex+2*i,"%02X",p[i]);
 return k-1;
}
static void sendmsg(char*s){
 if((s[0]!='1'&&s[0]!='2')||s[1]!=' '){put("send 1 +number text\r\n");return;}
 Mod*m=s[0]=='1'?&one:&two;char*num=s+2,*body=strchr(num,' '),hex[350],answer[20],cmdline[32];
 if(!body){put("missing text\r\n");return;}*body++=0;
 int len=encode(num,body,hex);if(len<0){put("Use +countrycode and 1-70 BMP characters.\r\n");return;}
 put("SIM%d -> %s  %s\r\n可能产生短信或漫游费用。输入 SEND 发送一次，其他输入取消 > ",slot(m),num,body);
 if(getln(answer,sizeof answer)!=4||strcmp(answer,"SEND")){put("cancelled\r\n");return;}
 snprintf(cmdline,sizeof cmdline,"AT+CMGS=%d",len);
 take(m);
 if((m==&two&&(!guard()||!protect()))||!has(m,"AT+CMGF?","CMGF: 0")||!cmd(m,cmdline,">",4000)){
  tx(m,"\x1b");give(m);put("not submitted\r\n");return;
 }
 tx(m,hex);tx(m,"\x1a");int ok=wait4at(m,"\r\nOK\r\n",80000)&&strstr(m->b,"+CMGS:");
 give(m);put(ok?"submitted (delivery unconfirmed)\r\n":"unknown result; do not resend blindly\r\n");
}
#include "bark.h"
static void dispatch(char*s,int interactive){
 if(!strcmp(s,"help"))show_help();
 else if(!strcmp(s,"status")){put("DoubleCard ESP32-C3  |  uptime %lld s  |  SSH over SIM1\r\n",now()/1000);status(&one);status(&two);}
 else if(!strcmp(s,"latest"))latest(0);
 else if(!strcmp(s,"latest 1")||!strcmp(s,"latest 2"))latest(s[7]-48);
 else if(!strcmp(s,"latest each")){latest(1);latest(2);}
 else if(!strncmp(s,"bark ",5))barkcmd(s+5);
 else if(!strcmp(s,"history")||!strcmp(s,"history count"))history(0,s[7]!=0);
 else if(!strcmp(s,"history 1")||!strcmp(s,"history 2"))history(s[8]-48,0);
 else if(!strcmp(s,"inbox")){inbox(&one);inbox(&two);}
 else if(!strcmp(s,"inbox 1"))inbox(&one);
 else if(!strcmp(s,"inbox 2"))inbox(&two);
 else if(!strncmp(s,"send ",5)&&interactive)sendmsg(s+5);
 else put("未知命令，输入 help 查看全部命令。\r\n");
}
static void menu(void){
 char line[500];put("DoubleCard · ESP32-C3  |  输入 help 查看全部命令\r\n");show_help();
 for(;;){if(put("board> ")<0||getln(line,sizeof line)<0||!strcmp(line,"exit")||!strcmp(line,"quit"))break;
 if(*line)dispatch(line,1);}
}
