#pragma once
#ifndef FIVE_ISOLATED_USB
#error Host-controlled bench builds only
#endif
// This file is copied into a disposable build tree, never a release target.
// Mesh, Dispatcher, the application and its persistent stores operate normally.
// Only the radio boundary and USB stream demultiplexer are test doubles.
#include <Arduino.h>
#include <Mesh.h>
#include <helpers/radiolib/RadioLibWrappers.h>

class FixtureEntropy : public mesh::RNG {
public:
  void random(uint8_t* out,size_t len) override {
#ifdef NRF52_PLATFORM
    nRFCrypto.Random.generate(out, len);
#else
    esp_fill_random(out, len);
#endif
  }
};

class FiveUsbRadio : public WRAPPER_CLASS {
  uint8_t input[MAX_TRANS_UNIT]{};
  unsigned count=0;
  uint32_t done=0;
public:
  using WRAPPER_CLASS::WRAPPER_CLASS;
  void begin() override { n_sent=n_recv=n_recv_errors=0; }
  void loop() override {}
  void triggerNoiseFloorCalibrate(int) override {}
  void resetAGC() override {}
  void setParams(float,float,uint8_t,uint8_t) override {}
  void setTxPower(int8_t) {}
  bool setRxBoostedGainMode(bool) override { return false; }
  bool getRxBoostedGainMode() const override { return false; }
  bool configSideDetectors(const uint8_t[],uint8_t,float) override { return false; }
  void powerOff() override {}
  void doResetAGC() override {}
  bool isReceivingPacket() override { return false; }
  bool isReceiving() override { return false; }
  bool isInRecvMode() const override { return true; }
  float getCurrentRSSI() override { return -100; }
  float getLastRSSI() const override { return -80; }
  float getLastSNR() const override { return 9; }
  uint8_t getSpreadingFactor() const override { return LORA_SF; }
  float packetScore(float,int) override { return 1; }
  int16_t performChannelScan() override { return -100; }
  uint32_t getRngSeed() {
    uint32_t seed;
    FixtureEntropy().random(reinterpret_cast<uint8_t*>(&seed),4);
    return seed;
  }
  bool feed(const char* hex,unsigned n) {
    if (count || !n || n>sizeof input || !mesh::Utils::fromHex(input,n,hex)) return false;
    count=n;
    return true;
  }
  int recvRaw(uint8_t* dest,int capacity) override {
    unsigned n=count;
    count=0;
    if (!n || n>unsigned(capacity)) return 0;
    memcpy(dest,input,n);
    ++n_recv;
    return n;
  }
  uint32_t getEstAirtimeFor(int len) override { return 10+len; }
  bool startSendRaw(const uint8_t* buf,int len) override {
    Serial.print("\n!TX ");
    mesh::Utils::printHex(Serial,buf,len);
    Serial.println();
    ++n_sent;
    done=millis()+getEstAirtimeFor(len);
    return true;
  }
  bool isSendComplete() override { return int32_t(millis()-done)>=0; }
  void onSendFinished() override {}
};

// Host sends one command at a time. Application input is passed through its
// regular CLI / framed USB decoder. Never persist payloads on the host.
class FivePort : public Stream {
  char line[1100]{};
  uint8_t in[540]{};
  unsigned pos=0, len=0, used=0;
public:
  int available() override { return len-pos; }
  int read() override { return pos<len ? in[pos++] : -1; }
  int peek() override { return pos<len ? in[pos] : -1; }
  void flush() override { Serial.flush(); }
  size_t write(uint8_t ch) override { return Serial.write(ch); }
  size_t write(const uint8_t* data,size_t n) override {
    Serial.print("\n!APP ");
    mesh::Utils::printHex(Serial,data,n);
    Serial.println();
    return n;
  }
  void poll(FiveUsbRadio& driver,mesh::RTCClock& clock) {
    while (Serial.available()) {
      char c=Serial.read();
      if (c=='\r') continue;
      if (c!='\n') {
        if (used<sizeof(line)-1) line[used++]=c;
        continue;
      }
      line[used]=0;
      bool ok=false;
      if (!strcmp(line,"ping")) {
        Serial.printf("\n!READY %lu %lu %lu\n",(unsigned long)clock.getCurrentTime(),
                      (unsigned long)driver.getPacketsSent(),(unsigned long)driver.getPacketsRecv());
        ok=true;
      } else if (!strncmp(line,"clock ",6)) {
        uint32_t epoch=strtoul(line+6,nullptr,10);
        if (epoch>=1704067200) { clock.setCurrentTime(epoch);ok=true; }
      } else if (used>2 && used%2==0 && line[1]==' ') {
        const unsigned n=(used-2)/2;
        if (line[0]=='R') ok=driver.feed(line+2,n);
        if (line[0]=='A' && pos==len && n<=sizeof(in) && mesh::Utils::fromHex(in,n,line+2)) {
          pos=0;len=n;ok=true;
        }
      }
      memset(line,0,sizeof line);
      used=0;
      Serial.println(ok?"!OK":"!ERR");
      return;
    }
  }
};
extern FivePort fivePort;

inline bool fiveStart() {
  char line[24]{};
  unsigned n=0;
  uint32_t next=0;
  for (;;) {
    if (int32_t(millis()-next)>=0) {
      Serial.println("!BOOT");
      next=millis()+750;
    }
    while (Serial.available()) {
      char c=Serial.read();
      if(c=='\n') {
        line[n]=0;
        if(!strcmp(line,"START FRESH")) return true;
        if(!strcmp(line,"START RUN")) return false;
        n=0;
      } else if(n<sizeof(line)-1) line[n++]=c;
    }
    delay(2);
  }
}
