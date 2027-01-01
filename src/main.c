#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#include <openssl/evp.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

typedef struct { char *path; char hash[65]; } Entry;
typedef struct { Entry *v; size_t n, cap; } List;
static int hexval(int c) {
    if(c>='0' && c<='9') return c-'0';
    if(c>='a' && c<='f') return c-'a'+10;
    return -1;
}
static void die(const char *m) { fprintf(stderr, "error: %s\n", m); exit(2); }
static void add(List *l, const char *path, const char *hash) {
    if(l->n==l->cap) { size_t cap=l->cap?l->cap*2:64;
        Entry *p=realloc(l->v,cap*sizeof(*p)); if(!p) die("out of memory");
        l->v=p; l->cap=cap;
    }
    Entry *e=&l->v[l->n++]; e->path=strdup(path); if(!e->path) die("out of memory"); memcpy(e->hash,hash,65);
}
static int cmp(const void *a,const void *b) { return strcmp(((const Entry*)a)->path,((const Entry*)b)->path); }
static void sort(List *l) {
    if(l->n>1) qsort(l->v,l->n,sizeof(Entry),cmp);
    for(size_t i=1;i<l->n;i++) if(!strcmp(l->v[i-1].path,l->v[i].path)) die("duplicate baseline path");
}
static void release(List *l) { for(size_t i=0;i<l->n;i++) free(l->v[i].path); free(l->v); }
static int digest(int fd, char out[65]) {
    EVP_MD_CTX *ctx=EVP_MD_CTX_new(); unsigned char b[32768], h[32]; unsigned int n=0; ssize_t r;
    if(!ctx) return -1;
    int ok=EVP_DigestInit_ex(ctx,EVP_sha256(),NULL);
    while(ok && (r=read(fd,b,sizeof(b)))>0) ok=EVP_DigestUpdate(ctx,b,(size_t)r);
    if(!ok || r<0 || !EVP_DigestFinal_ex(ctx,h,&n) || n!=32) { EVP_MD_CTX_free(ctx); return -1; }
    EVP_MD_CTX_free(ctx);
    for(unsigned i=0;i<n;i++) snprintf(out+2*i,3,"%02x",h[i]);
    return 0;
}
static char *join(const char *a,const char *b) {
    size_t n=strlen(a)+strlen(b)+2; char *s=malloc(n); if(!s) die("out of memory");
    snprintf(s,n,"%s%s%s",a,*a?"/":"",b); return s;
}
/* Directory-relative descriptors avoid traversing symlinks or opening FIFOs.
   Fail closed: a partial scan never becomes a successful baseline. */
static void scan(int dirfd,const char *prefix,List *l,unsigned depth) {
    if(depth>128) die("directory nesting exceeds 128");
    int copy=dup(dirfd); if(copy<0) die("dup failed");
    DIR *d=fdopendir(copy); if(!d) {close(copy); die("cannot read directory");}
    for(;;) {
        errno=0; struct dirent *e=readdir(d); if(!e){if(errno) die("directory read failed");break;}
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,"..")) continue;
        struct stat st; if(fstatat(dirfd,e->d_name,&st,AT_SYMLINK_NOFOLLOW)) die("cannot stat entry");
        char *path=join(prefix,e->d_name);
        if(S_ISDIR(st.st_mode)) {
            int child=openat(dirfd,e->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if(child<0) die("cannot open directory");
            scan(child,path,l,depth+1); close(child);
        } else if(S_ISREG(st.st_mode)) {
            int fd=openat(dirfd,e->d_name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
            struct stat a,b; char hash[65]={0};
            if(fd<0||fstat(fd,&a)||!S_ISREG(a.st_mode)||a.st_ino!=st.st_ino||
               a.st_dev!=st.st_dev||digest(fd,hash)||fstat(fd,&b)||
               a.st_size!=b.st_size||a.st_mtim.tv_sec!=b.st_mtim.tv_sec||
               a.st_mtim.tv_nsec!=b.st_mtim.tv_nsec) die("file changed or could not be read");
            close(fd); add(l,path,hash);
        }
        free(path);
    }
    closedir(d);
}
static void encode(FILE *f,const char *s){for(;*s;s++) fprintf(f,"%02x",(unsigned char)*s);}
static char *decode(const char *s){
    size_t n=strlen(s); if(!n||n%2) die("malformed encoded path");
    char *p=malloc(n/2+1); if(!p) die("out of memory");
    for(size_t i=0;i<n;i+=2){int a=hexval(s[i]),b=hexval(s[i+1]);if(a<0||b<0||(!a&&!b))die("invalid encoded path");p[i/2]=(char)(16*a+b);}
    p[n/2]=0;return p;
}
static void save(const char *path,List *l){
    size_t n=strlen(path)+16;char *tmp=malloc(n);if(!tmp)die("out of memory");
    snprintf(tmp,n,"%s.tmp.XXXXXX",path); int fd=mkstemp(tmp);if(fd<0)die("cannot create baseline temporary file");
    FILE *f=fdopen(fd,"w");if(!f){close(fd);unlink(tmp);die("cannot write baseline");}
    fputs("FIM1\n",f);
    for(size_t i=0;i<l->n;i++){fprintf(f,"%s\t",l->v[i].hash);encode(f,l->v[i].path);fputc('\n',f);}
    int failure=fflush(f)||ferror(f)||fsync(fd);
    if(fclose(f))failure=1;
    if(failure||rename(tmp,path)){unlink(tmp);die("cannot commit baseline");}free(tmp);
}
/* Baseline entries represent relative paths under the monitored root. */
static int valid_relative_path(const char *p){
    if(!*p||*p=='/')return 0;
    for(const char *part=p;;){
        const char *slash=strchr(part,'/');
        size_t n=slash?(size_t)(slash-part):strlen(part);
        if(!n||(n==1&&part[0]=='.')||(n==2&&part[0]=='.'&&part[1]=='.'))return 0;
        if(!slash)return 1;
        part=slash+1;
    }
}
static List load(const char *path){
    List l={0};
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)die("cannot open baseline without following symlinks");
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||
       (st.st_mode&(S_IWGRP|S_IWOTH))) {close(fd);die("baseline must be an owner-controlled regular file");}
    FILE *f=fdopen(fd,"r");if(!f){close(fd);die("cannot read baseline");}
    char *line=NULL; size_t cap=0; ssize_t n=getline(&line,&cap,f);
    if(n!=5||strcmp(line,"FIM1\n"))die("invalid baseline header");
    while((n=getline(&line,&cap,f))!=-1){
        if(n<68||line[64]!='\t'||line[n-1]!='\n')die("invalid baseline record");
        line[64]=0;line[n-1]=0;
        for(int i=0;i<64;i++)if(hexval(line[i])<0)die("invalid hash");
        char *p=decode(line+65);if(!valid_relative_path(p)){free(p);die("invalid relative path");}
        add(&l,p,line);free(p);
    }
    if(ferror(f))die("baseline read failed");
    free(line);fclose(f);sort(&l);return l;
}
/* Emit escaped byte strings for deterministic JSONL; ASCII paths are preserved. */
static void jsonstr(const char *s){putchar('"');for(;*s;s++){unsigned char c=(unsigned char)*s;
    if(c=='"'||c=='\\'){putchar('\\');putchar(c);}
    else if(c<32||c>=127)printf("\\u%04x",c);else putchar(c);}putchar('"');}
static void event(const char *kind,const Entry *old,const Entry *now,const char *source){
    const char *path=now?now->path:old->path;
    printf("{\"timestamp\":%lld,\"type\":\"file_%s\",\"source\":",(long long)time(NULL),kind);jsonstr(source);
    printf(",\"path\":");jsonstr(path);
    printf(",\"old_sha256\":");if(old)jsonstr(old->hash);else printf("null");
    printf(",\"new_sha256\":");if(now)jsonstr(now->hash);else printf("null");
    puts("}");
}
static int compare(List *a,List *b,const char *source){
    size_t i=0,j=0;int changed=0;
    while(i<a->n||j<b->n){
        int c=i==a->n?1:j==b->n?-1:strcmp(a->v[i].path,b->v[j].path);
        if(c<0){event("deleted",&a->v[i++],NULL,source);changed=1;}
        else if(c>0){event("added",NULL,&b->v[j++],source);changed=1;}
        else{if(strcmp(a->v[i].hash,b->v[j].hash)){event("modified",&a->v[i],&b->v[j],source);changed=1;}i++;j++;}
    }return changed;
}
/* Require the baseline parent outside the monitored tree. */
static void verify_baseline_location(const char *root,const char *base) {
    char *p=strdup(base);if(!p)die("out of memory");char *s=strrchr(p,'/');
    if(!s){free(p);p=strdup(".");}else if(s==p)s[1]=0;else *s=0;
    char *parent=realpath(p,NULL);free(p);if(!parent)die("baseline parent must exist");
    size_t n=strlen(root);
    if(!strcmp(root,"/")||(!strncmp(parent,root,n)&&(parent[n]==0||parent[n]=='/')))die("store baseline outside monitored directory");
    free(parent);
}
int main(int argc,char **argv){
    if(argc<4||argc>5||(strcmp(argv[1],"baseline")&&strcmp(argv[1],"check"))){
        fprintf(stderr,"Usage: %s baseline|check ROOT BASELINE [SOURCE]\n",argv[0]);return 2;}
    struct stat rootst;if(lstat(argv[2],&rootst)||!S_ISDIR(rootst.st_mode))die("root must be a real directory");
    char *root=realpath(argv[2],NULL);if(!root)die("cannot resolve root");verify_baseline_location(root,argv[3]);
    int fd=open(root,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)die("cannot open root");
    List current={0};scan(fd,"",&current,0);close(fd);sort(&current);
    int status=0;
    if(!strcmp(argv[1],"baseline")){save(argv[3],&current);fprintf(stderr,"Baseline created: %zu files\n",current.n);}
    else {List old=load(argv[3]);status=compare(&old,&current,argc==5?argv[4]:"local-endpoint");release(&old);}
    release(&current);free(root);return status;
}
