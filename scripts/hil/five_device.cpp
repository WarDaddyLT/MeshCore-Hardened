// Host only. A link transfers a copy of a packet in memory. No serial or radio backend.
#include <array>
#include <chrono>
#include <deque>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <Mesh.h>
#include <helpers/SimpleMeshTables.h>
#include <helpers/StaticPoolPacketManager.h>
#ifdef MESHCORE_HOP
#include "HopAdmission.h"
#include <helpers/HopFrames.h>
using namespace mesh::hop;
#endif

namespace {
using Clock = std::chrono::steady_clock;
void check(bool ok, const char* reason) { if (!ok) throw std::runtime_error(reason); }

struct Lab : mesh::Radio, mesh::MillisecondClock, mesh::RTCClock, mesh::RNG {
  unsigned seed = 0;
  void random(uint8_t* out, size_t n) override {
    while (n--) *out++ = ++seed;
  }
  unsigned long getMillis() override { return 1000; }
  uint32_t getCurrentTime() override { return 100; }
  void setCurrentTime(uint32_t) override {}
  int recvRaw(uint8_t*, int) override { return 0; }
  uint32_t getEstAirtimeFor(int n) override { return n; }
  float packetScore(float, int) override { return 1; }
  bool startSendRaw(const uint8_t*, int) override { throw std::runtime_error("RF forbidden"); }
  bool isSendComplete() override { return false; }
  void onSendFinished() override {}
  bool isInRecvMode() const override { return true; }
};

struct Node : mesh::Mesh {
  bool relay = false;
  int delivered = 0;
  mesh::GroupChannel channel{};
  mesh::Identity source;
  uint8_t expected[16]{};
  Node(Lab& lab, StaticPoolPacketManager& pool, SimpleMeshTables& table)
      : Mesh(lab, lab, lab, lab, pool, table) {
    self_id = mesh::LocalIdentity(&lab);
    channel.hash[0] = 17;
    memset(channel.secret, 49, sizeof channel.secret);
    memcpy(expected, "lab: UTF8 \xc5\xbd", 12);
  }
  bool allowPacketForward(const mesh::Packet*) override { return relay; }
  int searchPeersByHash(const uint8_t* hash) override { return !relay && source.isHashMatch(hash); }
  void getPeerSharedSecret(uint8_t* out, int) override { self_id.calcSharedSecret(out, source); }
  int searchChannelsByHash(const uint8_t* hash, mesh::GroupChannel* out, int n) override {
    if (relay || !n || *hash != channel.hash[0]) return 0;
    *out = channel;
    return 1;
  }
  void deliver(const uint8_t* data, int length) {
    check(length == 16 && !memcmp(data, expected, 16), "plaintext mismatch");
    ++delivered;
  }
  void onPeerDataRecv(mesh::Packet*, uint8_t, int, const uint8_t*, uint8_t* data, size_t len) override {
    deliver(data, len);
  }
  void onGroupDataRecv(mesh::Packet*, uint8_t, const mesh::GroupChannel&, uint8_t* data, size_t len) override {
    deliver(data, len);
  }
  bool incoming(mesh::Packet& p) { return (onRecvPacket(&p) >> 24) != 0; }
#ifdef MESHCORE_HOP
  MockFS fs;
  RuleStore rules;
  Replay replay{99};
  wire::Receiver receiver;
  std::string command(const std::string& line) {
    bool sync = false;
    char reply[160]{};
    rules.handleCommand(line.c_str(), reply, self_id, nullptr, 0, *getRNG(), true, true, sync);
    return reply;
  }
#endif
};
struct Event { int src, dst; mesh::Packet packet; };
StaticPoolPacketManager pool(8);

void run(std::string roles, std::string modes, std::string edges, int src, int dst, char kind,
         std::string trust) {
  Lab lab;
  SimpleMeshTables tables[5];
  std::unique_ptr<Node> nodes[5];
  bool links[5][5]{};
  for (int i = 0; i < 5; ++i) {
    nodes[i].reset(new Node(lab, pool, tables[i]));
    nodes[i]->relay = roles[i] == 'R';
    for (int j = 0; j < i; ++j)
      check(!nodes[j]->self_id.isHashMatch(nodes[i]->self_id.pub_key), "fixture key collision");
  }
  if (edges != "-") for (size_t i = 0; i < edges.size(); i += 2) {
    int a = edges[i]-'A', b = edges.at(i+1)-'A';
    check(a >= 0 && b > a && b < 5 && !links[a][b], "invalid edge");
    links[a][b] = links[b][a] = true;
  }
  std::string topology, trace;
  for (int i=0; i<5; ++i) for (int j=i+1; j<5; ++j)
    if (links[i][j]) { topology += 'A'+i; topology += 'A'+j; }
  if (topology.empty()) topology = "-";
  check(topology == edges, "topology readback");
  std::deque<Event> q;
  int forwards = 0, events = 0, frames = 0, complete = 0, denied = 0, verified = 0;
  auto send = [&](int i, const mesh::Packet& p) {
    ++frames;
    for (int j=0; j<5; ++j) if (links[i][j]) q.push_back({i,j,p});
  };
  if (src < 0) {
    for (int i=0; i<5; ++i) check(nodes[i]->relay == (roles[i]=='R'), "role mismatch");
    check(q.empty() && pool.getOutboundTotal() == 0, "not idle");
  } else {
    Node& start = *nodes[src];
    for (auto& n : nodes) n->source = start.self_id;
    bool priv = kind == 'p';
    const bool rejoin = trust == "rejoin";
#ifdef MESHCORE_HOP
    Scope scope{{1},{2}};
    auto mode = [&](int i) { return modes[i]=='S' ? Mode::Secure : Mode::Protected; };
#endif
    for (int phase=0; phase <= int(rejoin); ++phase) {
      if (rejoin) {
        links[2][3]=links[3][2]=phase!=0;
        for (auto& n : nodes) n->expected[15] = phase;
      }
      uint8_t secret[32];
      start.self_id.calcSharedSecret(secret, nodes[dst]->self_id);
      auto* raw = priv ? start.createDatagram(PAYLOAD_TYPE_TXT_MSG, nodes[dst]->self_id, secret, start.expected, 16)
                       : start.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, start.channel, start.expected, 16);
      check(raw, "compose");
      mesh::Packet packet = *raw;
      pool.free(raw);
      packet.header |= ROUTE_TYPE_FLOOD;
      packet.setPathHashSizeAndCount(2, 0);
      tables[src].markSeen(&packet);
      const auto deadline = Clock::now() + std::chrono::seconds(10);
#ifdef MESHCORE_HOP
      if (!phase) for (int i=0; i<5; ++i) {
        auto& n = *nodes[i];
        n.rules.begin(&n.fs, n.self_id);
        for (int j=0; j<5; ++j) if (links[i][j] || (rejoin && ((i==2 && j==3) || (i==3 && j==2)))) {
          auto edge = std::string(1,'A'+j) + char('A'+i);
          if (trust == "absent"+edge) continue;
          char key[65];
          mesh::Utils::toHex(key, nodes[j]->self_id.pub_key, 32);
          auto grant = n.command(std::string("add allow ") + (nodes[j]->relay ? "repeater " : "client ") + key);
          check(grant.substr(0,3) == "OK ", "grant");
          if (trust == "removed"+edge) check(n.command("delete "+grant.substr(3))=="OK","delete");
        }
      }
      Group original{};
      original.width = 2;
      original.limit = 32;
      original.issued = 100;
      original.nonce[0] = 1 + phase;
      original.length = packet.payload_len;
      memcpy(original.payload, packet.payload, packet.payload_len);
      if (priv) {
        original.peer.kind = PAYLOAD_TYPE_TXT_MSG + 1;
        memcpy(original.peer.destination, nodes[dst]->self_id.pub_key, 32);
      }
      check(original.sign(scope, start.self_id), "sign");
      auto emit = [&](int i, const Group& g, const Handoff* previous) {
        wire::Encoder enc;
        unsigned count = enc.prepare(scope, nodes[i]->self_id, g, previous);
        check(count > 0, "encode");
        for (unsigned k=0; k<count; ++k) {
          mesh::Packet p;
          check(enc.encode(p,k,nodes[i]->self_id), "frame");
          p.received_over_radio = true;
          send(i,p);
        }
      };
      emit(src,original,nullptr);
#else
      send(src,packet);
#endif
      while (!q.empty()) {
        check(++events <= 256 && Clock::now() < deadline, "event ceiling or timeout");
        auto e = q.front(); q.pop_front();
        int i=e.dst;
        check(links[e.src][i], "off graph");
        auto& n=*nodes[i];
        trace += char('A'+e.src); trace += char('A'+i);
#ifdef MESHCORE_HOP
        auto client = [&](const uint8_t* k) {
          return n.rules.localTrust(RuleStore::Client,k)==RuleStore::Allowed ? Trust::Allowed : Trust::Unknown;
        };
        auto relay = [&](const uint8_t* k) {
          return n.rules.localTrust(RuleStore::Repeater,k)==RuleStore::Allowed ? Trust::Allowed : Trust::Unknown;
        };
        auto permit = [&](const uint8_t* k,bool r,Mode m) {
          if (n.self_id.matches(k)) return false;
          if (!r) return (n.relay || (e.packet.payload[0] & wire::PeerFlag)) && client(k)==Trust::Allowed;
          return mode(i)==Mode::Protected || (m==Mode::Secure && relay(k)==Trust::Allowed);
        };
        wire::Message msg{};
        const auto now=101+events;
        auto result=n.receiver.accept(e.packet,scope,n.replay,now,permit,msg);
        if (result==wire::Result::Rejected) { ++denied; continue; }
        if (result!=wire::Result::Complete) continue;
        ++complete;
        check(start.self_id.matches(msg.group.author),"wrong author");
        if (n.relay) {
          Handoff next{};
          if (hop_admission::forward(n.rules,mode(i),scope,n.replay,now,n.self_id,msg.group,msg.previous(),next)) {
            ++forwards;
            emit(i,msg.group,&next);
          } else ++denied;
        } else if (i!=src) {
          auto receipt=priv ? receivePeer(scope,mode(i),n.replay,now,n.self_id,msg.group,msg.previous(),client,relay)
                            : receive(scope,mode(i),n.replay,now,msg.group,msg.last,client,relay);
          if (receipt==Receipt::Rejected) { ++denied; continue; }
          ++verified;
          uint8_t data[MAX_PACKET_PAYLOAD]{}, shared[32];
          n.self_id.calcSharedSecret(shared,start.self_id);
          int off=priv ? 2 : 1;
          int len=mesh::Utils::MACThenDecrypt(priv?shared:n.channel.secret,data,msg.group.payload+off,msg.group.length-off);
          n.deliver(data,len);
        }
#else
        if (n.incoming(e.packet)) { ++forwards; send(i,e.packet); }
#endif
      }
      if (rejoin && !phase) {
        check(nodes[dst]->delivered==0 && forwards>0 && q.empty(),"partition not demonstrated");
        trace+='|';
      }
    }
  }
  std::cout << topology << ' ' << frames << ' ' << events << ' ' << forwards << ' ' << complete
            << ' ' << denied << ' ' << verified << ' ' << (trace.empty()?"-":trace);
  for (auto& n : nodes) std::cout << ' ' << n->delivered;
  std::cout << std::endl;
}
}
int main() {
  std::string roles,modes,edges,trust;
  int src,dst;
  char kind;
  while (std::cin>>roles>>modes>>edges>>src>>dst>>kind>>trust) {
    try { run(roles,modes,edges,src,dst,kind,trust); }
    catch (const std::exception& e) { std::cout << "ERROR " << e.what() << std::endl; }
  }
}
