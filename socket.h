static unsigned char bcache[1040];static int bpos,bend,bactive;
static int bwritenet(WOLFSSH*ssh,void*data,word32 n,void*ctx){
 unsigned char*p=data;int total=n;
 while(n){
  int k=n>800?800:n;char s[48];snprintf(s,sizeof(s),"AT+MIPSEND=1,%d",k);
  if(!cmd(&one,s,">",3500))return -5;
  uart_write_bytes(1,p,k);
  if(!wait4at(&one,"OK",3000)&&!strstr(one.b,"+MIPSEND: 1,"))return -5;
  n-=k;p+=k;
 }
 return total;
}
static int bfetch(void){
 Mod*m=&one;
 uart_flush_input(1);tx(m,"AT+MIPRD=1,1024\r");m->n=0;
 int64_t until=now()+1600;int off=0,count=0;
 while(now()<until){
  if(rx(m,30)<=0)continue;
  if(!off){
   if(strstr(m->b,"\r\nOK\r\n")&&!strstr(m->b,"+MIPRD: 1,"))return 0;
   char*p=strstr(m->b,"+MIPRD: 1,");
   if(!p){if(strstr(m->b,"ERROR")||strstr(m->b,"\"closed\""))return -1;continue;}
   p+=10;while(isdigit(*p))p++;
   if(*p==13)return 0;if(*p++!=44)continue;
   char*q;long k=strtol(p,&q,10);
   if(q==p||!*q)continue;
   if(k==0)return 0;
   if(k<0||k>1024||*q!=',')return -1;
   off=q+1-m->b;count=k;
  }
  if(m->n>=off+count+6){memcpy(bcache,m->b+off,count);bpos=0;bend=count;return count;}
 }
 if(!off){trace("rx pending n=%d",m->n);return 0;}return -1;
}
