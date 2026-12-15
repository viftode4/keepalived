#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "parser.h"
#include "utils.h"
#include "vector.h"
#include "sockaddr.h"
int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){
 if(n>512||n<2)return 0;
 char*s=malloc(n+1);memcpy(s,d,n);s[n]=0;
 int sel=s[0]&15; char*p=s+1;
 int i;unsigned u;uint64_t u6;uint32_t m;sockaddr_t sa;
 switch(sel){
 case 0:read_int(p,&i,-100,100000,true);break;
 case 1:read_unsigned(p,&u,0,1000000,true);break;
 case 2:read_unsigned64(p,&u6,0,~0ULL,false);break;
 case 3:check_valid_ipaddress(p,true);break;
 case 4:inet_stor(p,&m);break;
 case 5:{char*q=strchr(p,' ');if(q){*q++=0;inet_stosockaddr(p,q,&sa);}else inet_stosockaddr(p,NULL,&sa);}break;
 case 6:{vector_t*v=alloc_strvec_r(p,NULL);if(v){unsigned long t;read_timer(v,0,&t,0,~0UL>>1,true);free_strvec(v);}}break;
 case 7:{vector_t*v=alloc_strvec_r(p,NULL);if(v){unsigned x;read_unsigned_base_strvec(v,0,16,&x,0,~0U,false);free_strvec(v);}}break;
 case 8:{uint8_t*d8=NULL,*m8=NULL;uint16_t l8=read_hex_str(p,&d8,&m8);if(l8){FREE_ONLY(d8);}if(m8)FREE_ONLY(m8);}break;
 case 9:{uint8_t*d9=NULL;uint16_t l9=read_hex_str(p,&d9,NULL);if(l9)FREE_ONLY(d9);}break;
 }
 free(s);return 0;}
