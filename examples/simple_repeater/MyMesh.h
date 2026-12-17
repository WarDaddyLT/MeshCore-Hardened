#pragma once
#ifdef MESHCORE_HOP
#include <helpers/HopEndpoint.h>
#include <helpers/HopClock.h>
#endif
#ifdef MESHCORE_AUTH_FLOOD
#include <helpers/AuthFlood.h>
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
#include <helpers/ProtectedGatewayStore.h>
#endif

#include <Arduino.h>
#include <Mesh.h>
#include <RTClib.h>
#include <target.h>

#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  #include <InternalFileSystem.h>
#elif defined(RP2040_PLATFORM)
  #include <LittleFS.h>
#elif defined(ESP32)
  #include <SPIFFS.h>
  using File = fs::File;
#endif

#ifdef WITH_RS232_BRIDGE
#include "helpers/bridges/RS232Bridge.h"
#define WITH_BRIDGE
#endif

#ifdef WITH_ESPNOW_BRIDGE
#include "helpers/bridges/ESPNowBridge.h"
#define WITH_BRIDGE
#endif

#include <helpers/AdvertDataHelpers.h>
#include <helpers/ArduinoHelpers.h>
#include "RepeaterACL.h"
#include <helpers/CommonCLI.h>
#include <helpers/IdentityStore.h>
#include <helpers/SimpleMeshTables.h>
#include <helpers/StaticPoolPacketManager.h>
#include <helpers/StatsFormatHelper.h>
#include <helpers/TxtDataHelpers.h>
#include <helpers/RegionMap.h>
#include <helpers/RoutingPolicy.h>
#include "RateLimiter.h"
#include "FilterPrefs.h"
#include "RuleStore.h"
#include "ChannelMatch.h"
#include "ForwardFilter.h"
#include "RepeaterPrefsPolicy.h"
#include "ReceiveWork.h"
#include "DeviceActivity.h"
#include "CliParse.h"
#include "PolicyPeerSession.h"
#ifdef MESHCORE_PUBLIC_PILOT
#include <helpers/AuthenticatedPublicSession.h>
#endif

#ifdef WITH_BRIDGE
extern AbstractBridge* bridge;
#endif

struct RepeaterStats {
  uint16_t batt_milli_volts;
  uint16_t curr_tx_queue_len;
  int16_t  noise_floor;
  int16_t  last_rssi;
  uint32_t n_packets_recv;
  uint32_t n_packets_sent;
  uint32_t total_air_time_secs;
  uint32_t total_up_time_secs;
  uint32_t n_sent_flood, n_sent_direct;
  uint32_t n_recv_flood, n_recv_direct;
  uint16_t err_events;                // was 'n_full_events'
  int16_t  last_snr;   // x 4
  uint16_t n_direct_dups, n_flood_dups;
  uint32_t total_rx_air_time_secs;
  uint32_t n_recv_errors;
};

struct NeighbourInfo {
  mesh::Identity id;
  uint32_t advert_timestamp;
  uint32_t heard_timestamp;
  int8_t snr; // multiplied by 4, user should divide to get float value
};

#ifndef FIRMWARE_BUILD_DATE
  #define FIRMWARE_BUILD_DATE   "15 Oct 2026"
#endif

#ifndef FIRMWARE_VERSION
  #define FIRMWARE_VERSION   "v1.18.0"
#endif

#define FIRMWARE_ROLE "repeater"

#define PACKET_LOG_FILE  "/packet_log"

class MyMesh : public mesh::Mesh, public CommonCLICallbacks {
  FILESYSTEM* _fs;
  uint32_t last_millis;
  uint64_t uptime_millis;
  unsigned long next_local_advert, next_flood_advert;
  NodePrefs _prefs;
  FilterPrefs _filter_prefs;
  RuleStore _rules;
  DeviceActivity _device_activity;
  probation::Ledger _probation;
  uint32_t _filter_drops = 0;
  uint32_t _identity_drops = 0;
  uint32_t _rate_drops = 0;
  uint32_t _probation_drops = 0;
  uint32_t _locked_drops = 0;
  uint32_t _frame_drops = 0;
  uint32_t _delayed_drops = 0;
  uint32_t _invalid_adverts = 0;
  uint32_t _cached_adverts = 0;
  receive_work::Budget _advert_work{250, 4};
  receive_work::Budget _anonymous_work{500, 4};
  receive_work::Budget _sync_work{500, 2};
  receive_work::Budget _room_work{500, 2};
  struct AdvertCheck {
    uint8_t digest[16];
    bool verified;
  };
  AdvertCheck _advert_checks[8];
  unsigned _advert_checks_used = 0;
  unsigned _next_advert_check = 0;
  struct ForwardingStats {
    uint32_t airtimeDrops = 0;
    uint32_t queueDrops = 0;
    uint32_t admittedAirtimeMs = 0;
  };
  ForwardingStats _forwarding_stats[forward_traffic::CategoryCount];
  forward_traffic::AirtimeBudget _forwarding_airtime[forward_traffic::CategoryCount];
  forward_traffic::Budget _radio_forward_budget;
#ifdef WITH_BRIDGE
  forward_traffic::Budget _bridge_forward_budget;
#endif
#ifndef HARDENED_NO_PRIVATE_NOTICES
  static constexpr size_t NoticeCapacity = 32;
  struct Notice {
    uint8_t key[PUB_KEY_SIZE];
    uint32_t last_seen;
    bool repeater;
    bool pending;
  };
  Notice _notices[NoticeCapacity]{};
  size_t _notice_count = 0;
  unsigned long _next_notice = 0;
#endif
  size_t _sync_cursor = RuleStore::Capacity;
  size_t _sync_peer_cursor = 0;
  enum class CheckpointTransfer { Idle, Receiving, Sending };
  CheckpointTransfer _checkpoint_transfer = CheckpointTransfer::Idle;
  RuleStore::Checkpoint _checkpoint{};
  RuleStore::Rule _checkpoint_records[RuleStore::Capacity];
  uint32_t _checkpoint_received = 0;
  uint8_t _checkpoint_cursor = 0;
  size_t _checkpoint_peer_cursor = 0;
  uint8_t _checkpoint_sender[PUB_KEY_SIZE]{};
  uint8_t _checkpoint_target[PUB_KEY_SIZE]{};
  uint8_t _checkpoint_reconcile = 0;
  unsigned long _checkpoint_expiry = 0;
  static constexpr size_t PolicyPeerCapacity = 8;
  PolicyPeerSession _policy_peers[PolicyPeerCapacity];
  size_t _subnet_mode_cursor = PolicyPeerCapacity;
  uint32_t _onboarding_review_revision = 0;
  uint8_t _onboarding_review_options = 0;
#ifndef HARDENED_MANUAL_ONBOARDING_ONLY
  enum class PeerOnboardingState : uint8_t { Idle, Request, Proof, Receiving, SendProof, Sending, Staged, Failed };
  PeerOnboardingState _peer_onboarding = PeerOnboardingState::Idle;
  RuleStore::PeerPolicy _onboarding_policy;
  RuleStore::PeerPolicyProof _onboarding_proof{};
  uint8_t _onboarding_peer[PUB_KEY_SIZE]{};
  size_t _onboarding_offset = 0;
  unsigned long _onboarding_expiry = 0;
#endif
  struct SubnetStatusReply {
    uint8_t request[4];
    uint8_t revision[8];
    uint8_t publisher[PUB_KEY_SIZE];
    uint8_t effective_mode;
    uint8_t transit;
  };
  struct SubnetPeerStatus {
    uint8_t peer[PUB_KEY_SIZE];
    SubnetStatusReply last_reply;
    uint32_t query;
    uint32_t reply_query;
    unsigned long query_until;
    unsigned long reply_until;
    unsigned long confirmed_until;
    bool query_sent;
  };
  SubnetPeerStatus _subnet_status[PolicyPeerCapacity]{};
  uint32_t _next_subnet_query = 0;
  uint32_t _peer_epoch = 0;
  uint32_t _peer_nonce_counter = 0;
  unsigned long _next_peer_epoch_attempt = 0;
  unsigned long _next_policy_tx = 0;
  unsigned long _next_policy_commit = 0;
#ifndef HARDENED_NO_ADMIN_ROOM
  mesh::LocalIdentity _room_identity;
  bool _room_identity_loaded = false;
  struct RoomSession {
    uint8_t key[PUB_KEY_SIZE];
    uint8_t path[MAX_PATH_SIZE];
    uint8_t path_len;
    uint32_t last_stamp;
    unsigned long expires;
  };
  RoomSession _room_sessions[8]{};
  unsigned long _next_room_reply = 0;
  unsigned long _next_room_advert = 0;
  uint8_t _admin_advert[MAX_TRANS_UNIT]{};
  uint8_t _admin_advert_length = 0;
  unsigned long _admin_advert_expires = 0;
#endif
  RepeaterACL acl;
  CommonCLI _cli;
  uint8_t reply_data[MAX_PACKET_PAYLOAD];
  uint8_t reply_path[MAX_PATH_SIZE];
  uint8_t reply_path_len;
  TransportKeyStore key_store;
  RegionMap region_map, temp_map;
  RegionEntry* load_stack[8];
  RegionEntry* recv_pkt_region;
  TransportKey default_scope;
  RateLimiter discover_limiter, anon_limiter;
  uint32_t pending_discover_tag;
  unsigned long pending_discover_until;
  bool region_load_active;
#if MAX_NEIGHBOURS
  NeighbourInfo neighbours[MAX_NEIGHBOURS];
#endif
  CayenneLPP telemetry;
  unsigned long set_radio_at, revert_radio_at;
  float pending_freq;
  float pending_bw;
  uint8_t pending_sf;
  uint8_t pending_cr;
  int  matching_peer_indexes[MAX_CLIENTS];
#if defined(WITH_RS232_BRIDGE)
  RS232Bridge bridge;
#elif defined(WITH_ESPNOW_BRIDGE)
  ESPNowBridge bridge;
#endif

  void putNeighbour(const mesh::Identity& id, uint32_t timestamp, float snr);
  bool repairRepeaterPrefs();
#ifdef MESHCORE_AUTH_FLOOD
  mesh::f1::Service _auth;
#ifdef MESHCORE_HOP
  mesh::hop::Endpoint _hop;
  mesh::hop::recovery::Channel _recovery;
  bool recoveryScope(mesh::hop::Scope& scope);
  void receiveRecovery(const mesh::Packet& p);

  bool hopReady();
  void onHopFrame(const mesh::Packet& p) override;
  mesh::Packet _hopInner;
  mesh::hop::Handoff _outgoingHop{};
#endif
  void authFinished(mesh::Packet* p, bool sent) {
#ifdef MESHCORE_HOP
    if (p->auth_job == mesh::hop::recovery::Job) {
      _recovery.finish(*p);
      return;
    }
    if (p->auth_job == mesh::hop::status::Job) {
      _hop.control.finish(*p);
      return;
    }
    if (p->auth_job == mesh::hop::Transmit::Job) {
      _hop.tx.finish(*p, sent);
      return;
    }
#endif
    _auth.completed(*p, sent);
  }
  bool authReady(TransportKey& key);
  bool deferAuthTransmit(const mesh::Packet& p) override;
  bool permitAuthTransmit(const mesh::Packet& p) override;
  void logTxFail(mesh::Packet* p, int) override { authFinished(p, false); }
  bool authScope(const char* name, TransportKey& key);
  bool authGrant(const mesh::f1::Member& m) const;
  void receiveAuth(const mesh::Packet& p);
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
  struct GatewayBinding {
    uint8_t id[RuleStore::IdSize];
    uint8_t generation[16];
    uint32_t counter;
  };
  struct GatewayState {
    char scope[sizeof(RegionEntry::name) + 1];
    uint8_t armed;
    GatewayBinding bindings[8];
  };
  mesh::protected_gateway::Store<GatewayState> _gateway;
  receive_work::Budget _gatewayWork{1000, 3};
  uint32_t _gatewayEpoch = 0;
  uint32_t _gatewayIngress = 0, _gatewayVerified = 0, _gatewayQueued = 0, _gatewayTx = 0;
  bool gatewayStrict() const;
  bool gatewayScope(const char* name, TransportKey& key);
  const RuleStore::Rule* gatewayRule(const GatewayBinding& binding) const;
  void gatewayCommand(const char* args, char* reply);
  void receiveGateway(mesh::Packet* packet);
  bool permitGatewayTransmit(const mesh::Packet& packet) override;
#endif
  bool shouldDropByFilter(const mesh::Packet* packet) const;
  bool shouldDropByRate(const mesh::Packet* packet, forward_traffic::Budget& budget);
  bool allowVerifiedAdvert(const mesh::Packet& packet, bool observe);
  void describeDevice(const char* args, char* reply);
#ifdef WITH_BRIDGE
  bool shouldExportToBridge(mesh::Packet* packet);
#endif
  bool shouldDenyClient(const mesh::Identity& id);
#ifndef HARDENED_NO_PRIVATE_NOTICES
  bool neighbourChannelUsable() const;
  void noteDirectNeighbour(const mesh::Identity& id, bool repeater);
  void sendNeighbourNotice();
  void handleNeighbourCommand(const char* command, char* reply, bool usb);
#endif
  bool handleSyncCommand(const char* command, char* reply, bool usb, bool can_write);
  bool handleAuthorityCommand(const char* command, char* reply, bool usb, bool can_write);
  void handleOnboardingCommand(const char* command, char* reply, bool usb, bool canWrite);
  bool handlePeerOnboardingCommand(const char* command, char* reply);
  static bool isPeerOnboardingPacket(const mesh::Packet& packet);
#ifdef HARDENED_MANUAL_ONBOARDING_ONLY
  bool peerOnboardingBusy() const { return false; }
  void clearPeerOnboarding() {}
  void receivePeerOnboarding(mesh::Packet&) {}
  void sendPeerOnboarding() {}
#else
  bool peerOnboardingBusy() const;
  void clearPeerOnboarding() { _peer_onboarding = PeerOnboardingState::Idle; }
  void receivePeerOnboarding(mesh::Packet& packet);
  void sendPeerOnboarding();
#endif
  bool handlePeerCommand(const char* command, char* reply, bool canWrite);
  static bool isPeerHandshake(const mesh::Packet& packet);
  void receivePeerHandshake(const mesh::Packet& packet);
  void servicePolicyPeers();
  void clearOutboundQueue();
  static bool isSubnetModePacket(const mesh::Packet& packet);
  void receiveSubnetMode(mesh::Packet& packet);
  void sendSubnetMode();
  void queueSubnetMode() { _subnet_mode_cursor = 0; }
  static bool isSubnetStatusPacket(const mesh::Packet& packet);
  bool handleSubnetStatusCommand(const char* command, char* reply, bool canWrite);
  void receiveSubnetStatus(mesh::Packet& packet);
  void sendSubnetStatus();
  void policyPeerConnected(const PolicyPeerSession& session);
  SubnetPeerStatus* findSubnetStatus(const uint8_t* key, bool allocate);
  bool nextPolicyPeerNonce(uint8_t* nonce);
  bool peerPermitted(PolicyPeerSession::Context context, const uint8_t* key) const;
  const char* peerContextName(PolicyPeerSession::Context context) const;
  PolicyPeerSession* findPolicyPeer(PolicyPeerSession::Context context, const uint8_t* key, bool allocate);
  void queuePolicySync() { _sync_cursor = 0; _sync_peer_cursor = 0; }
  static constexpr size_t PolicyNonceSize = 12;
  static constexpr size_t PolicyTagSize = 12;
  static constexpr size_t PolicyHeaderSize = 1 + PolicyNonceSize;
  PolicyPeerSession* openPolicyFrame(const mesh::Packet& packet, PolicyPeerSession::Context context,
                                     uint8_t* data, size_t size, const void* associated = nullptr,
                                     size_t associatedSize = 0);
  bool queuePolicyFrame(PolicyPeerSession& session, uint8_t type, const uint8_t* data, size_t size,
                        const TransportKey& transport, const void* associated = nullptr, size_t associatedSize = 0);
  bool policyScopeReceived(mesh::Packet& packet, RuleStore::Scope scope);
  void sendPolicyUpdate();
  mesh::DispatcherAction receivePolicyUpdate(mesh::Packet* packet);
  static bool isCheckpointPacket(const mesh::Packet& packet);
  bool checkpointTransport(RuleStore::Scope scope, TransportKey& transport);
  void handleCheckpointCommand(const char* args, char* reply, bool canWrite);
  void receiveCheckpointPacket(mesh::Packet& packet);
  void sendCheckpointPacket();
#ifndef HARDENED_NO_ADMIN_ROOM
  bool receiveAdminRoom(mesh::Packet* packet);
  bool handleAdminRoomCommand(const char* command, char* reply, bool usb);
  bool prepareAdminRoomIdentity();
  const char* adminRoomName(char* buffer) const;
  mesh::Packet* createAdminRoomAdvert();
  void sendAdminRoomPacket(mesh::Packet* request, mesh::Packet* response,
                           const RoomSession& session, unsigned long delay);
#endif
  bool handleProtectedPrefsCommand(uint32_t sender_timestamp, char* command, char* reply);
  void handleFilterCommand(const char* name, const char* arg, uint8_t& setting, char* reply);
  uint8_t handleLoginReq(const mesh::Identity& sender, const uint8_t* secret, uint32_t sender_timestamp, const uint8_t* data, bool is_flood);
  uint8_t handleAnonRegionsReq(const mesh::Identity& sender, uint32_t sender_timestamp, const uint8_t* data);
  uint8_t handleAnonOwnerReq(const mesh::Identity& sender, uint32_t sender_timestamp, const uint8_t* data);
  uint8_t handleAnonClockReq(const mesh::Identity& sender, uint32_t sender_timestamp, const uint8_t* data);
  int handleRequest(ClientInfo* sender, uint32_t sender_timestamp, uint8_t* payload, size_t payload_len);
  mesh::Packet* createSelfAdvert();

  bool isLooped(const mesh::Packet* packet, const uint8_t max_counters[]);

protected:
  float getAirtimeBudgetFactor() const override {
    return _prefs.airtime_factor;
  }

  bool allowPacketForward(const mesh::Packet* packet) override;
  bool admitReceivedPacket(const mesh::Packet* packet) override;
  bool admitDelayedPacket() override;
  void onMalformedPacket() override { ++_frame_drops; }
  bool verifyReceivedAdvert(const mesh::Packet& packet) override;
  bool admitAnonDecrypt() override { return _anonymous_work.admit(millis()); }
  bool admitForwardedPacket(const mesh::Packet* packet) override;
  const char* getLogDateTime() override;
  void logRxRaw(float snr, float rssi, const uint8_t raw[], int len) override;

  void logRx(mesh::Packet* pkt, int len, float score) override;
  void logTx(mesh::Packet* pkt, int len) override;
  int calcRxDelay(float score, uint32_t air_time) const override;

  uint32_t getRetransmitDelay(const mesh::Packet* packet) override;
  uint32_t getDirectRetransmitDelay(const mesh::Packet* packet) override;

  int getInterferenceThreshold() const override {
    return _prefs.interference_threshold;
  }
  bool getCADEnabled() const override {
    return _prefs.cad_enabled;
  }
  int getAGCResetInterval() const override {
    return ((int)_prefs.agc_reset_interval) * 4000;   // milliseconds
  }
  uint8_t getExtraAckTransmitCount() const override {
    return _prefs.multi_acks;
  }

#if ENV_INCLUDE_GPS == 1
  void applyGpsPrefs() {
    sensors.setSettingValue("gps", _prefs.gps_enabled?"1":"0");
  }
#endif

  mesh::DispatcherAction onRecvPacket(mesh::Packet* pkt) override;
#ifdef MESHCORE_PUBLIC_PILOT
  mesh::authenticated_public::Session _pilotSession;
  mesh::authenticated_public::Session _pilotDeliverySession;
  mesh::Identity _pilotPeer, _pilotAuthor, _pilotIngress;
  mesh::Identity _pilotDelivery;
  uint8_t _pilotScope[mesh::authenticated_public::ScopeSize]{};
  bool _pilotPeerSet = false, _pilotAuthorSet = false;
  bool _pilotDeliverySet = false;
  uint32_t _pilotReference = 0, _pilotLast = 0, _pilotEpoch = 0, _pilotToken = 0;
  unsigned long _pilotIngressCount = 0, _pilotHandoffCount = 0, _pilotQueued = 0;
  unsigned long _pilotPeerPolicyDrops = 0;
  unsigned long _pilotDeliveryQueued = 0;
  receive_work::Budget _pilotReceive{1500, 4};
  bool pilotPeerAllowed() const;
  bool pilotDeliveryAllowed() const;
  bool connectPilot(mesh::authenticated_public::Session& session, const mesh::Identity& peer);
  void receivePilotSetup(mesh::authenticated_public::Session& session, const mesh::Identity& peer,
                         const uint8_t* frame, size_t length);
  bool pilotToken(uint8_t* token);
  bool queuePilot(const uint8_t* frame, size_t length, bool forwarding);
  bool pilotCommand(const char* command, char* reply);
  void receivePilot(const mesh::Packet& packet);
#endif

  void onAnonDataRecv(mesh::Packet* packet, const uint8_t* secret, const mesh::Identity& sender, uint8_t* data, size_t len) override;
  int searchPeersByHash(const uint8_t* hash) override;
  void getPeerSharedSecret(uint8_t* dest_secret, int peer_idx) override;
  void onAdvertRecv(mesh::Packet* packet, const mesh::Identity& id, uint32_t timestamp, const uint8_t* app_data, size_t app_data_len);
  void onPeerDataRecv(mesh::Packet* packet, uint8_t type, int sender_idx, const uint8_t* secret, uint8_t* data, size_t len) override;
  bool onPeerPathRecv(mesh::Packet* packet, int sender_idx, const uint8_t* secret, uint8_t* path, uint8_t path_len, uint8_t extra_type, uint8_t* extra, uint8_t extra_len) override;
  void onControlDataRecv(mesh::Packet* packet) override;

  void sendFloodReply(mesh::Packet* packet, unsigned long delay_millis, uint8_t path_hash_size);

public:
  MyMesh(mesh::MainBoard& board, mesh::Radio& radio, mesh::MillisecondClock& ms, mesh::RNG& rng, mesh::RTCClock& rtc, mesh::MeshTables& tables);

  void begin(FILESYSTEM* fs);
  void sendNodeDiscoverReq();
  const char* getFirmwareVer() override { return FIRMWARE_VERSION; }
  const char* getBuildDate() override { return FIRMWARE_BUILD_DATE; }
  const char* getRole() override { return FIRMWARE_ROLE; }
  const char* getNodeName() { return _prefs.node_name; }
  NodePrefs* getNodePrefs() {
    return &_prefs;
  }
  bool isHiddenNode() const {
    return _prefs.advert_interval == 0 && _prefs.flood_advert_interval == 0;
  }

  void savePrefs() override {
    _cli.savePrefs(_fs);
  }

  void sendFloodScoped(const TransportKey& scope, mesh::Packet* pkt, uint32_t delay_millis, uint8_t path_hash_size);

  // CommonCLICallbacks
  void applyTempRadioParams(float freq, float bw, uint8_t sf, uint8_t cr, int timeout_mins) override;
  bool formatFileSystem() override;
  void sendSelfAdvertisement(int delay_millis, bool flood) override;
  void updateAdvertTimer() override;
  void updateFloodAdvertTimer() override;

  void setLoggingOn(bool) override {}

  void eraseLogFile() override {
    _fs->remove(PACKET_LOG_FILE);
  }

  void dumpLogFile() override {}
  void setTxPower(int8_t power_dbm) override;
  void formatNeighborsReply(char *reply) override;
  void removeNeighbor(const uint8_t* pubkey, int key_len) override;
  void formatStatsReply(char *reply) override;
  void formatRadioStatsReply(char *reply) override;
  void formatPacketStatsReply(char *reply) override;
  void startRegionsLoad() override;
  bool saveRegions() override;
  void onDefaultRegionChanged(const RegionEntry* r) override;

  mesh::LocalIdentity& getSelfId() override { return self_id; }

  void saveIdentity(const mesh::LocalIdentity& new_id) override;
  void clearStats() override;

  void handleCommand(uint32_t sender_timestamp, char* command, char* reply,
                     const ClientInfo* client = nullptr, bool ethernet = false, bool physical = false);
  void loop();

#if defined(WITH_BRIDGE)
  void setBridgeState(bool enable) override {
    if (enable == bridge.isRunning()) return;
    if (enable)
    {
      bridge.begin();
    }
    else 
    {
      bridge.end();
    }
  }

  void restartBridge() override {
    if (!bridge.isRunning()) return;
    bridge.end();
    bridge.begin();
  }
#endif

  // To check if there is pending work
  bool hasPendingWork() const;

  bool setRxBoostedGain(bool enable) override;

  #if defined(USE_LR2021)
  virtual bool configSideDetectors(const uint8_t sideDetSFs[], uint8_t num, float bw) override;
  #endif

};
