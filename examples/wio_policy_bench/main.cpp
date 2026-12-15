#ifndef WIO_POLICY_BENCH
#error Isolated Wio policy bench only
#endif
#include "target.h"
#include <InternalFileSystem.h>
#include <helpers/IdentityStore.h>
#include <helpers/StaticPoolPacketManager.h>
#include <helpers/GroupText.h>
#include <helpers/SimpleMeshTables.h>
#include <helpers/AuthFloodFrame.h>

#include <CustomLFS_QSPIFlash.h>

// The Wio QSPI driver requests format if mount fails. Forbid that entirely.
extern "C" int __wrap_lfs_format(lfs_t *,const lfs_config *) {return LFS_ERR_IO;}
constexpr char Dir[]="/wpol22";
unsigned extent,stage;
struct LabStorage {
  Adafruit_LittleFS *volume=nullptr;
  struct Path {
    char name[52];
    explicit Path(const char *p) {snprintf(name,sizeof name,"%s%s",Dir,p);}
  };
  bool exists(const char *p) {return volume->exists(Path(p).name);}
  File open(const char *p,uint8_t mode=FILE_O_READ) {return volume->open(Path(p).name,mode);}
  bool remove(const char *p) {return volume->remove(Path(p).name);}
  bool rename(const char *p,const char *q) {return volume->rename(Path(p).name,Path(q).name);}
  void _lockFS(){volume->_lockFS();}
  void _unlockFS(){volume->_unlockFS();}
  lfs_t *_getFS(){return volume->_getFS();}
} disk;
#undef FILESYSTEM
#define FILESYSTEM LabStorage
#include "../simple_repeater/RuleStore.cpp"
#include "../simple_repeater/AuthFloodRelay.h"
#undef FILESYSTEM
// LittleFS bypasses the file cache on large snapshots. The nRF QSPI DMA
// requires word-aligned RAM even for packed rules and unaligned fields.
// Keep the original filesystem geometry and use one aligned page under
// the LittleFS volume lock. An I/O error still fails the operation.
static const lfs_config *driver;
static lfs_config aligned;
alignas(4) static uint8_t page[256];
static int readPages(const lfs_config*, lfs_block_t b, lfs_off_t off, void *dst, lfs_size_t n) {
  if (n%sizeof page) return LFS_ERR_IO;
  for (unsigned i=0;i<n;i+=sizeof page) {
    if (driver->read(driver,b,off+i,page,sizeof page)) return LFS_ERR_IO;
    memcpy(static_cast<uint8_t*>(dst)+i,page,sizeof page);
  }
  return 0;
}
static int writePages(const lfs_config*, lfs_block_t b, lfs_off_t off,const void *src,lfs_size_t n) {
  if (n%sizeof page) return LFS_ERR_IO;
  for (unsigned i=0;i<n;i+=sizeof page) {
    memcpy(page,static_cast<const uint8_t*>(src)+i,sizeof page);
    if (driver->prog(driver,b,off+i,page,sizeof page) || driver->sync(driver)) return LFS_ERR_IO;
  }
  return 0;
}
bool mountLab() {
  if (QSPIFlash.begin()) {
    driver=QSPIFlash._getFS()->cfg;
    if (driver->prog_size!=sizeof page || driver->read_size!=sizeof page) return false;
    aligned=*driver;
    aligned.prog=writePages;
    aligned.read=readPages;
    QSPIFlash._getFS()->cfg=&aligned;
    disk.volume=&QSPIFlash;
    extent=QSPIFlash.getFlashSize();
  } else if (InternalFS.Adafruit_LittleFS::begin()) {
    disk.volume=&InternalFS;
    extent=28672;
  }
  return disk.volume!=nullptr;
}

extern RADIO_CLASS radio;
namespace lab {
using namespace mesh::f1;
ArduinoMillis clockMs;
StaticPoolPacketManager pool(12);
struct Parser : mesh::Dispatcher {
  Parser() : Dispatcher(radio_driver, clockMs, pool) {}
  mesh::DispatcherAction onRecvPacket(mesh::Packet*) override {return ACTION_RELEASE;}
} parser;
mesh::LocalIdentity self,peer;

Profile cfg{};
TransportKey scope{};
Service svc;
Receiver observer;
RuleStore rules;
SimpleMeshTables tables;
forward_traffic::Budget rates;
auth_relay::Limits limits{8,8,8};
Message msg;
mesh::Packet frame;
uint8_t raw[255],secret[32],plain[32],setupBytes[176];
char line[540],reply[160],cmd[130];
unsigned role=9,used,tx;
uint32_t last;
bool online,overflow,fromAir,armed,mounted,owned,started;
void out(const void *p,size_t n) {
  Serial.print("OK ");
  mesh::Utils::printHex(Serial,static_cast<const uint8_t*>(p),n);
  Serial.println();
}
bool ok(){Serial.println("OK");return true;}
bool init(const char *arg) {
  if (pool.getOutboundTotal() || !mesh::Utils::fromHex(setupBytes,sizeof setupBytes,arg)) return false;
  if (!scope.isNull() && memcmp(scope.key,setupBytes,16)) return false;
  for (int i=0;i<48;i+=16) if(mesh::Utils::isZeroes(setupBytes+i,16)) return false;
  role=9;
  armed=fromAir=false;
  observer.clear();
  cfg={};
  memcpy(scope.key,setupBytes,16);
  memcpy(cfg.network,setupBytes+16,16);
  memcpy(secret,setupBytes+32,16);
  uint8_t hash;
  mesh::Utils::sha256(&hash,1,secret,16);
  if (hash==0x11) return false;
  for (unsigned i=0;i<4;i++) {
    auto &m=cfg.members[i];
    m.role=(i%2)?'R':'C';
    m.active=1;
    memcpy(m.key,setupBytes+48+i*32,32);
    if (self.matches(m.key)) role=i;
    mesh::Utils::sha256(m.generation,16,cfg.network,16,m.key,32);
    observer.transcript.reference(m,cfg.network);
    if (cfg.lookup(m.ref,m.role)!=int(i)) return false;
  }
  cfg.enabled=1;
  cfg.width=2;
  cfg.limit=8;
  if (role==1) {
    stage=1;
    if (!mounted || started) return false;
    stage=2;
    if (!owned) {
      if (disk.volume->exists(Dir) || !disk.volume->mkdir(Dir) || !IdentityStore(*disk.volume,Dir).save("test",self)) return false;
      stage=3;
      mesh::LocalIdentity saved;
      if (!IdentityStore(*disk.volume,Dir).load("test",saved) || !self.matches(saved)) return false;
      owned=true;
    }
    stage=4;
    rules.begin(&disk,self);
    svc.begin(&disk,self);
    if (!svc.store.healthy(self) || !rules.forwardingAllowed()) return false;
    if (!svc.config().enabled) {
      stage=5;
      if (svc.store.freeBytes()<(extent>28672?131072:17200)) return false;
      svc.store.edit()=cfg;
      stage=6;
      if (!svc.store.save(self)) return false;
    }
    stage=7;
    if (memcmp(svc.config().network,cfg.network,16) ||
        memcmp(svc.config().members,cfg.members,sizeof cfg.members)) return false;
    stage=8;
    started=true;
  }
  return role<3 && ok();
}
bool rule(const char *text) {
  if (!started || role!=1) return false;
  RadioNoiseListener rng(radio);
  bool sync=false;
  reply[0]=0;
  rules.handleCommand(text,reply,self,nullptr,0,rng,true,true,sync);
  out(reply,strlen(reply));
  return true;
}
bool ready() {
  return started && role==1 && rules.mode()==RuleStore::Protected &&
    auth_relay::ready(svc,rules,self,true);
}
bool generate(unsigned seq) {
  if ((role!=0 && role!=2) || seq<1 || seq>9) return false;
  armed=false;
  auto &inner=msg.inner;
  auto length=mesh::groupText(plain,16,seq,"Wio","lab",3,false);
  mesh::Utils::sha256(inner.payload,1,secret,16);
  inner.payload_len=1+mesh::Utils::encryptThenMAC(secret,inner.payload+1,plain,length);
  if (!msg.originate(observer.transcript,cfg,scope,role,self,seq) ||
      !msg.encode(observer.transcript,cfg,scope,role,self,0,frame)) return false;
  armed=role==0 && seq==5;
  out(raw,frame.writeTo(raw));
  return true;
}
bool send(uint8_t *bytes,unsigned n) {
  if (tx>=2 || (tx && millis()-last<30000) || (n!=168 && n!=170) ||
      radio.scanChannel()!=RADIOLIB_CHANNEL_FREE) return false;
  last=millis();
  ++tx;
  return radio.transmit(bytes,n)==RADIOLIB_ERR_NONE;
}
bool accept(unsigned n,bool rf) {
  if (!parser.tryParsePacket(&frame,raw,n) || frame.header!=0x54 || !valid(frame)) return false;
  if (role==2) {
    auto *m=observer.receive(frame,cfg,scope,millis(),[](const Member &){return true;});
    if (!m || m->author!=0) return false;
    if (!rf) {
      if (frame.getPathHashCount()!=0 || !m->append(peer) ||
          !m->encode(observer.transcript,cfg,scope,3,peer,0,frame)) return false;
      out(raw,frame.writeTo(raw));
      return true;
    }
    auto &p=m->inner;
    if (m->tx!=1 || p.getPathHashCount()!=1 || counter(frame.payload)!=5 ||
        mesh::Utils::MACThenDecrypt(secret,plain,p.payload+1,p.payload_len-1)<13 ||
        memcmp(plain+5,"Wio: lab",8)) return false;
    out(raw,n);
    return true;
  }
  if (!ready() || pool.getOutboundTotal()) return false;
  if (rf && (counter(frame.payload)!=5 || frame.getPathHashCount() ||
      memcmp(frame.payload+1,cfg.members[0].ref,4))) return false;
  // USB fixtures simulate the point immediately after radio parsing. They
  // can exercise the production queue but cannot arm a radio transmission.
  frame.received_over_radio=true;
  fromAir=rf;
  auth_relay::forward(svc,rules,self,frame,scope,limits,pool,tables,rates,millis(),
    [](const mesh::Packet *p){return rules.trafficPolicy().drops(p->getPayloadType());},
    [](){return millis();});
  if (rf && pool.getOutboundTotal()!=1) return false;
  return ok();
}
bool drain() {
  auto *p=pool.getNextOutbound(millis());
  if (!p) return false;
  bool allowed=ready() && auth_relay::permitted(svc,rules,self,*p,scope,limits);
  bool rf=fromAir;
  fromAir=false;
  auto n=p->writeTo(raw);
  bool sent=allowed && rf && send(raw,n);
  svc.completed(*p,sent);
  pool.free(p);
  if (rf && !sent) return false;
  if (allowed) out(raw,n);
  else Serial.println("CANCEL");
  return true;
}
bool dispatch() {
  if (!online && !strcmp(line,"reset")) {
    ok();Serial.flush();delay(300);NVIC_SystemReset();
  }
  if (!online) return false;
  if (!strcmp(line,"id")) {out(self.pub_key,32);return true;}
  if (!strcmp(line,"peer")) {out(peer.pub_key,32);return true;}
  if (!strcmp(line,"info")) {
    uint32_t data[]={extent,stage,(uint32_t)svc.store.freeBytes()};
    out(data,sizeof data);return true;
  }
  if (!strcmp(line,"state")) {
    auto &s=svc.stats;
    uint32_t v[]={mounted,owned,started,ready(),rules.revision(),rules.mode(),
      rules.decide(RuleStore::Client,cfg.members[0].key),rules.decide(RuleStore::Client,cfg.members[2].key),
      rules.decide(RuleStore::Repeater,cfg.members[3].key),s.denied,s.replay,s.proof,s.checks,s.jobs,
      s.failed,s.frames,s.storage,s.budget,(unsigned)pool.getOutboundTotal(),(unsigned)pool.getFreeCount(),
      tx,svc.config().windows[0].high,svc.config().windows[2].high,
      (unsigned)(uxTaskGetStackHighWaterMark(nullptr)*sizeof(StackType_t))};
    out(v,sizeof v);
    return true;
  }
  if (!strcmp(line,"reset") && !pool.getOutboundTotal()) {
    ok();Serial.flush();delay(300);NVIC_SystemReset();
  }
  if (!strcmp(line,"clean")) {
    if (owned) {
      // Only remove these diagnostic files, never other directory entries.
      for (auto p : {"/f1.a","/f1.b","/f1.used","/f1.head","/f1.cfg","/f1.tmp",
           "/hardened_rules_a","/hardened_rules_b","/hardened_rules_a_rev","/hardened_rules_b_rev",
           "/hardened_rules_tmp","/hardened_rules_rev_tmp","/hardened_rules_provisioned","/test.id"})
        if (disk.exists(p) && !disk.remove(p)) return false;
      if (!disk.volume->rmdir(Dir)) return false;
      owned=false;
    }
    online=false;
    memset(secret,0,sizeof secret);
    memset(setupBytes,0,sizeof setupBytes);
    radio.sleep();
    return ok();
  }
  if (!strncmp(line,"setup ",6)) return init(line+6);
  if (role>2) return false;
  if (!strcmp(line,"protected")) return rule("mode protected");
  if (!strcmp(line,"normal")) return rule("mode normal");
  if (!strncmp(line,"delete ",7) && strlen(line)==39 && strspn(line+7,"0123456789abcdefABCDEF")==32)
    return rule(line);
  if (!strcmp(line,"allowA") || !strcmp(line,"allowC") || !strcmp(line,"denyC") || !strcmp(line,"allowR")) {
    unsigned i=strchr(line,'A')?0:strchr(line,'C')?2:3;
    char key[65];
    mesh::Utils::toHex(key,cfg.members[i].key,32);
    snprintf(cmd,sizeof cmd,"add %s %s %s local",line[0]=='d'?"deny":"allow",i==3?"repeater":"client",key);
    return rule(cmd);
  }
  if (!strncmp(line,"make ",5) && strlen(line)==6) return generate(line[5]-'0');
  if (!strncmp(line,"input ",6)) {
    size_t n=strlen(line+6);
    return n && !(n%2) && n<=510 && mesh::Utils::fromHex(raw,n/2,line+6) && accept(n/2,false);
  }
  if (!strcmp(line,"listen") && (role==1 || role==2)) {
    return radio.receive(raw,sizeof raw,7000)==RADIOLIB_ERR_NONE && accept(radio.getPacketLength(),true);
  }
  if (!strcmp(line,"send") && armed && role==0) {
    armed=false;
    unsigned n=frame.writeTo(raw);
    if (!send(raw,n)) return false;
    out(raw,n);
    return true;
  }
  return !strcmp(line,"drain") && role==1 && drain();
}
}
void setup() {
  using namespace lab;
  Serial.begin(115200);
  board.begin();
  if (!radio_init()) return;
  mounted=mountLab();
  if (mounted && disk.volume->exists(Dir)) {
    if (!IdentityStore(*disk.volume,Dir).load("test",self)) return;
    owned=true;
  } else self=radio_new_identity();
  peer=radio_new_identity();
  if (radio.setFrequency(869.45f) || radio.setBandwidth(62.5f) || radio.setSpreadingFactor(8)
      || radio.setCodingRate(8) || radio.setPreambleLength(32) || radio.setCRC(1)
      || radio.setSyncWord(0xA6) || radio.setOutputPower(-9)) return;
  online=true;
}
void loop() {
  using namespace lab;
  while (Serial.available()) {
    char c=Serial.read();
    if (c=='\n' || c=='\r') {
      line[used]=0;
      if (overflow || (used && !dispatch())) Serial.println("ERR");
      memset(line,0,sizeof line);
      used=0;overflow=false;
    } else if (used<sizeof line-1 && c) line[used++]=c;
    else overflow=true;
  }
  delay(1);
}
