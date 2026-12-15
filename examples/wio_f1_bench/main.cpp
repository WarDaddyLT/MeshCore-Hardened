#ifndef WIO_F1_BENCH
#error Only for ephemeral Wio F1 hardware tests
#endif
#include "target.h"
#include <helpers/AuthFloodFrame.h>
#include <helpers/StaticPoolPacketManager.h>
#include <helpers/GroupText.h>

extern RADIO_CLASS radio;
namespace {
using namespace mesh::f1;
struct Timer : mesh::MillisecondClock {
  unsigned long getMillis() override { return millis(); }
} timer;
StaticPoolPacketManager pool(4);
struct Parser : mesh::Dispatcher {
  Parser() : Dispatcher(radio_driver, timer, pool) {}
  mesh::DispatcherAction onRecvPacket(mesh::Packet*) override { return ACTION_RELEASE; }
} parser;
mesh::LocalIdentity self;
Profile profile{};
Receiver verifier;
TransportKey scope{};
Message current;
mesh::Packet frame;
uint8_t secret[32], wire[255], plain[184], config[144];
char line[540];
unsigned role, used, sends, generated;
uint32_t last;
bool ready, configured, pending, overflow, air;
void out(const void *p, size_t n) {
  Serial.print("OK ");
  mesh::Utils::printHex(Serial, static_cast<const uint8_t*>(p), n);
  Serial.println();
}
bool configure(const char *arg) {
  // Scope, network, private channel, ordered roster. Generations derive from
  // a fresh random network and unique disposable public keys for this run.
  if (strlen(arg)!=sizeof config*2 || !mesh::Utils::fromHex(config,sizeof config,arg)) return false;
  if (configured && memcmp(scope.key,config,16)) return false;
  for (int i=0;i<48;i+=16) if (mesh::Utils::isZeroes(config+i,16)) return false;
  configured=pending=air=false;
  generated=0;
  profile={};
  verifier.clear();
  memcpy(scope.key,config,16);
  memcpy(profile.network,config+16,16);
  memcpy(secret,config+32,16);
  uint8_t hash;
  mesh::Utils::sha256(&hash,1,secret,16);
  if (hash==0x11) return false;
  role=3;
  for (unsigned i=0;i<3;i++) {
    auto &m=profile.members[i];
    m.role=i?'R':'C';
    m.active=1;
    memcpy(m.key,config+48+32*i,32);
    if (self.matches(m.key)) role=i;
    mesh::Utils::sha256(m.generation,16,profile.network,16,m.key,32);
    verifier.transcript.reference(m,profile.network);
    if (profile.lookup(m.ref,m.role)!=int(i)) return false;
  }
  profile.enabled=1;
  profile.width=2;
  profile.limit=8;
  return configured=role<3;
}
int body(unsigned seq) {
  char text[155];
  memset(text,'x',sizeof text);
  return mesh::groupText(plain,160,seq,"Wio",text,seq==1?3:155,false);
}
bool generate(unsigned seq) {
  if (role || seq<=generated) return false;
  generated=seq;
  pending=air=false;
  profile.limit=seq==3?12:8;
  auto &inner=current.inner;
  mesh::Utils::sha256(inner.payload,1,secret,16);
  int size=body(seq);
  inner.payload_len=1+mesh::Utils::encryptThenMAC(secret,inner.payload+1,plain,size);
  pending=current.originate(verifier.transcript,profile,scope,0,self,seq);
  air=pending && seq==1;
  return pending;
}
unsigned encode(unsigned i) {
  if (!pending || !current.encode(verifier.transcript,profile,scope,role,self,i,frame)) return 0;
  return frame.writeTo(wire);
}
bool receive(unsigned n,bool rf) {
  if (!parser.tryParsePacket(&frame,wire,n) || frame.header!=0x54 || !valid(frame)) return false;
  unsigned hops=role?role-1:2;
  if (frame.getPathHashCount()!=hops || frame.getPathHashSize()!=2) return false;
  for (unsigned i=0;i<hops;i++) if (memcmp(frame.path+i*2,profile.members[i+1].key,2)) return false;
  unsigned seq=counter(frame.payload);
  if (seq<1 || seq>3 || (rf && seq!=1)) return false;
  auto checks=verifier.stats.checks, denied=verifier.stats.denied;
  auto *msg=verifier.receive(frame,profile,scope,millis(),[](const Member &){return true;});
  if (!msg) {
    if (verifier.stats.checks==checks+1 && seq>1 && verifier.stats.denied==denied) {
      Serial.println("PART");
      return true;
    }
    return false;
  }
  const auto &p=msg->inner;
  int len=mesh::Utils::MACThenDecrypt(secret,wire,p.payload+1,p.payload_len-1);
  int expected=body(seq);
  if (len<expected || memcmp(plain,wire,expected) || !profile.windows[0].take(seq)) return false;
  verifier.retire(msg->author,seq);
  current=*msg;
  if (role && !current.append(self)) return false;
  pending=role!=0;
  air=pending && rf;
  out(current.inner.payload,current.inner.payload_len);
  return true;
}
bool dispatch() {
  if (!ready) return false;
  if (!strcmp(line,"id")) { out(self.pub_key,32); return true; }
  if (!strcmp(line,"clear")) {
    configured=pending=air=false;
    memset(secret,0,sizeof secret);
    memset(config,0,sizeof config);
    verifier.clear();
    radio.sleep();
    Serial.println("OK");
    return true;
  }
  if (!strncmp(line,"setup ",6) && configure(line+6)) { Serial.println("OK"); return true; }
  if (!configured) return false;
  if (!strcmp(line,"stats")) {
    uint32_t values[]={verifier.stats.checks,verifier.stats.verifyMicros,verifier.stats.peakMicros,
      verifier.stats.proof,verifier.stats.replay,verifier.stats.denied,sends,
      uint32_t(uxTaskGetStackHighWaterMark(nullptr)*sizeof(StackType_t))};
    out(values,sizeof values);
    return true;
  }
  if (!strncmp(line,"make ",5) && strlen(line)==6 && line[5]>='1' && line[5]<='3' && generate(line[5]-'0')) {
    out(current.inner.payload,current.inner.payload_len);
    return true;
  }
  if (!strncmp(line,"get ",4) && strlen(line)==5) {
    auto n=encode(line[4]-'0');
    if (!n) return false;
    out(wire,n);
    return true;
  }
  if (!strncmp(line,"input ",6)) {
    size_t n=strlen(line+6);
    return n && !(n%2) && n<=510 && mesh::Utils::fromHex(wire,n/2,line+6) && receive(n/2,false);
  }
  if (!strcmp(line,"listen") && role) {
    if (radio.receive(wire,sizeof wire,6500)!=RADIOLIB_ERR_NONE) return false;
    return receive(radio.getPacketLength(),true);
  }
  if (!strcmp(line,"send") && air && role<2 && sends<2 && (!sends || millis()-last>=30000)) {
    auto n=encode(0);
    if (n!=168+2*role || radio.scanChannel()!=RADIOLIB_CHANNEL_FREE) return false;
    air=false;
    ++sends;
    last=millis();
    if (radio.transmit(wire,n)!=RADIOLIB_ERR_NONE) return false;
    out(wire,n);
    return true;
  }
  return false;
}
}
void setup() {
  Serial.begin(115200);
  board.begin();
  if (!radio_init()) return;
  self=radio_new_identity();
  if (radio.setFrequency(869.45f) || radio.setBandwidth(62.5f) || radio.setSpreadingFactor(8)
      || radio.setCodingRate(8) || radio.setPreambleLength(32) || radio.setCRC(1)
      || radio.setSyncWord(0xA6) || radio.setOutputPower(-9)) return;
  ready=true;
}
void loop() {
  while (Serial.available()) {
    char c=Serial.read();
    if (c=='\n' || c=='\r') {
      line[used]=0;
      if (overflow || (used && !dispatch())) Serial.println("ERR");
      memset(line,0,sizeof line);
      used=0;
      overflow=false;
    } else if (used<sizeof line-1 && c) line[used++]=c;
    else overflow=true;
  }
  delay(1);
}
