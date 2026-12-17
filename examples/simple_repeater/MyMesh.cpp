#include "MyMesh.h"
#include <algorithm>

/* ------------------------------ Config -------------------------------- */

#ifndef LORA_FREQ
  #define LORA_FREQ 915.0
#endif
#ifndef LORA_BW
  #define LORA_BW 250
#endif
#ifndef LORA_SF
  #define LORA_SF 10
#endif
#ifndef LORA_CR
  #define LORA_CR 5
#endif
#ifndef LORA_TX_POWER
  #define LORA_TX_POWER 20
#endif

#ifndef ADVERT_NAME
  #define ADVERT_NAME "repeater"
#endif
#ifndef ADVERT_LAT
  #define ADVERT_LAT 0.0
#endif
#ifndef ADVERT_LON
  #define ADVERT_LON 0.0
#endif

#ifndef SERVER_RESPONSE_DELAY
  #define SERVER_RESPONSE_DELAY 300
#endif

#ifndef TXT_ACK_DELAY
  #define TXT_ACK_DELAY 200
#endif

#define FIRMWARE_VER_LEVEL       2

#define REQ_TYPE_GET_STATUS         0x01 // same as _GET_STATS
#define REQ_TYPE_KEEP_ALIVE         0x02
#define REQ_TYPE_GET_TELEMETRY_DATA 0x03
#define REQ_TYPE_GET_ACCESS_LIST    0x05
#define REQ_TYPE_GET_NEIGHBOURS     0x06
#define REQ_TYPE_GET_OWNER_INFO     0x07     // FIRMWARE_VER_LEVEL >= 2

#define RESP_SERVER_LOGIN_OK        0 // response to ANON_REQ

#define ANON_REQ_TYPE_REGIONS      0x01
#define ANON_REQ_TYPE_OWNER        0x02
#define ANON_REQ_TYPE_BASIC        0x03   // just remote clock

#define CLI_REPLY_DELAY_MILLIS      600

static constexpr uint8_t PolicyType = 0xA1;
static constexpr size_t PolicyDataSize = RuleStore::FingerprintSize + RuleStore::WireSize;

using savemesh::matchCommand;
using savemesh::matchesValue;
using savemesh::parseUnsigned;

void MyMesh::putNeighbour(const mesh::Identity &id, uint32_t timestamp, float snr) {
#if MAX_NEIGHBOURS // check if neighbours enabled
  // find existing neighbour, else use least recently updated
  uint32_t oldest_timestamp = 0xFFFFFFFF;
  NeighbourInfo *neighbour = &neighbours[0];
  for (int i = 0; i < MAX_NEIGHBOURS; i++) {
    // if neighbour already known, we should update it
    if (id.matches(neighbours[i].id)) {
      neighbour = &neighbours[i];
      break;
    }

    // otherwise we should update the least recently updated neighbour
    if (neighbours[i].heard_timestamp < oldest_timestamp) {
      neighbour = &neighbours[i];
      oldest_timestamp = neighbour->heard_timestamp;
    }
  }

  // update neighbour info
  neighbour->id = id;
  neighbour->advert_timestamp = timestamp;
  neighbour->heard_timestamp = getRTCClock()->getCurrentTime();
  neighbour->snr = (int8_t)(snr * 4);
#endif
}

uint8_t MyMesh::handleLoginReq(const mesh::Identity& sender, const uint8_t* secret, uint32_t sender_timestamp, const uint8_t* data, bool is_flood) {
  // Mesh dispatch has already matched the shared secret against the received packet.
  ClientInfo* client = acl.getClient(sender.pub_key, PUB_KEY_SIZE);
  if (sender_timestamp <= (client ? client->last_timestamp : 0)) return 0;

  if (!client || data[0] != 0) {
    const char* password = reinterpret_cast<const char*>(data);
    // Existing administrators can sign in in every mode. New password-based
    // administrator enrollment requires Normal with enrollment open.
    bool admin_password_matches = _prefs.password[0]
        && strncmp(password, _prefs.password, sizeof(_prefs.password)) == 0;
    if (admin_password_matches) {
      if (!client || !client->isAdmin()) {
        if (!_rules.forwardingAllowed() || _rules.mode() != RuleStore::Normal || _rules.enrollmentFrozen()
            || acl.needsRecovery()) return 0;
        uint8_t permissions = client ? client->permissions & ~PERM_ACL_ROLE_MASK : 0;
        permissions |= PERM_ACL_ADMIN;
        if (!acl.updatePermissions(self_id, sender.pub_key, PUB_KEY_SIZE, permissions)) return 0;
        client = acl.getClient(sender.pub_key, PUB_KEY_SIZE);
      }
    } else {
      if (strncmp(password, _prefs.guest_password, sizeof(_prefs.guest_password)) != 0
          || (client && (client->permissions & PERM_ACL_ROLE_MASK) != PERM_ACL_GUEST)) return 0;
      if (!client) {
        if (!_rules.forwardingAllowed() || _rules.enrollmentFrozen()) return 0;
        client = acl.putClient(sender, PERM_ACL_GUEST, true);
        if (!client) return 0;
        memcpy(client->shared_secret, secret, PUB_KEY_SIZE);
      }
    }
  }

  client->last_timestamp = sender_timestamp;
  client->last_activity = getRTCClock()->getCurrentTime();
  if (is_flood) {
    client->out_path_len = OUT_PATH_UNKNOWN;  // need to rediscover out_path
  }

  uint32_t now = getRTCClock()->getCurrentTimeUnique();
  memcpy(reply_data, &now, 4);   // response packets always prefixed with timestamp
  reply_data[4] = RESP_SERVER_LOGIN_OK;
  reply_data[5] = 0;  // Legacy: was recommended keep-alive interval (secs / 16)
  reply_data[6] = client->isAdmin() ? 1 : 0;
  reply_data[7] = client->permissions;
  getRNG()->random(&reply_data[8], 4);   // random blob to help packet-hash uniqueness
  reply_data[12] = FIRMWARE_VER_LEVEL;  // New field

  return 13;  // reply length
}

uint8_t MyMesh::handleAnonRegionsReq(const mesh::Identity& sender, uint32_t sender_timestamp, const uint8_t* data) {
  if (anon_limiter.allow(rtc_clock.getCurrentTime())) {
    // request data has: {reply-path-len}{reply-path}
    reply_path_len = *data++;
    if (!mesh::Packet::isValidPathLen(reply_path_len)) return 0;  // reject - bad encoding

    mesh::Packet::writePath(reply_path, data, reply_path_len);
    // data += (uint8_t)reply_path_len * reply_path_hash_size;

    memcpy(reply_data, &sender_timestamp, 4);   // prefix with sender_timestamp, like a tag
    uint32_t now = getRTCClock()->getCurrentTime();
    memcpy(&reply_data[4], &now, 4);     // include our clock (for easy clock sync, and packet hash uniqueness)

    return 8 + region_map.exportNamesTo((char *) &reply_data[8], sizeof(reply_data) - 12, REGION_DENY_FLOOD);   // reply length
  }
  return 0;
}

uint8_t MyMesh::handleAnonOwnerReq(const mesh::Identity& sender, uint32_t sender_timestamp, const uint8_t* data) {
  if (anon_limiter.allow(rtc_clock.getCurrentTime())) {
    // request data has: {reply-path-len}{reply-path}
    reply_path_len = *data++;
    if (!mesh::Packet::isValidPathLen(reply_path_len)) return 0;  // reject - bad encoding

    mesh::Packet::writePath(reply_path, data, reply_path_len);
    // data += (uint8_t)reply_path_len * reply_path_hash_size;

    memcpy(reply_data, &sender_timestamp, 4);   // prefix with sender_timestamp, like a tag
    uint32_t now = getRTCClock()->getCurrentTime();
    memcpy(&reply_data[4], &now, 4);     // include our clock (for easy clock sync, and packet hash uniqueness)
    sprintf((char *) &reply_data[8], "%s\n%s", _prefs.node_name, _prefs.owner_info);

    return 8 + strlen((char *) &reply_data[8]);   // reply length
  }
  return 0;
}

uint8_t MyMesh::handleAnonClockReq(const mesh::Identity& sender, uint32_t sender_timestamp, const uint8_t* data) {
  if (anon_limiter.allow(rtc_clock.getCurrentTime())) {
    // request data has: {reply-path-len}{reply-path}
    reply_path_len = *data++;
    if (!mesh::Packet::isValidPathLen(reply_path_len)) return 0;  // reject - bad encoding

    mesh::Packet::writePath(reply_path, data, reply_path_len);
    // data += (uint8_t)reply_path_len * reply_path_hash_size;

    memcpy(reply_data, &sender_timestamp, 4);   // prefix with sender_timestamp, like a tag
    uint32_t now = getRTCClock()->getCurrentTime();
    memcpy(&reply_data[4], &now, 4);     // include our clock (for easy clock sync, and packet hash uniqueness)
    reply_data[8] = 0;  // features
#ifdef WITH_RS232_BRIDGE
    reply_data[8] |= 0x01;  // is bridge, type UART
#elif WITH_ESPNOW_BRIDGE
    reply_data[8] |= 0x03;  // is bridge, type ESP-NOW
#endif
    if (_prefs.disable_fwd) {   // is this repeater currently disabled
      reply_data[8] |= 0x80;  // is disabled
    }
    // TODO:  add some kind of moving-window utilisation metric, so can query 'how busy' is this repeater
    return 9;   // reply length
  }
  return 0;
}

int MyMesh::handleRequest(ClientInfo *sender, uint32_t sender_timestamp, uint8_t *payload, size_t payload_len) {
  // uint32_t now = getRTCClock()->getCurrentTimeUnique();
  // memcpy(reply_data, &now, 4);   // response packets always prefixed with timestamp
  memcpy(reply_data, &sender_timestamp, 4); // reflect sender_timestamp back in response packet (kind of like a 'tag')

  if (payload[0] == REQ_TYPE_GET_STATUS) {  // guests can also access this now
    RepeaterStats stats;
    stats.batt_milli_volts = board.getBattMilliVolts();
    stats.curr_tx_queue_len = _mgr->getOutboundTotal();
    stats.noise_floor = (int16_t)_radio->getNoiseFloor();
    stats.last_rssi = (int16_t)radio_driver.getLastRSSI();
    stats.n_packets_recv = radio_driver.getPacketsRecv();
    stats.n_packets_sent = radio_driver.getPacketsSent();
    stats.total_air_time_secs = getTotalAirTime() / 1000;
    stats.total_up_time_secs = uptime_millis / 1000;
    stats.n_sent_flood = getNumSentFlood();
    stats.n_sent_direct = getNumSentDirect();
    stats.n_recv_flood = getNumRecvFlood();
    stats.n_recv_direct = getNumRecvDirect();
    stats.err_events = _err_flags;
    stats.last_snr = (int16_t)(radio_driver.getLastSNR() * 4);
    stats.n_direct_dups = ((SimpleMeshTables *)getTables())->getNumDirectDups();
    stats.n_flood_dups = ((SimpleMeshTables *)getTables())->getNumFloodDups();
    stats.total_rx_air_time_secs = getReceiveAirTime() / 1000;
    stats.n_recv_errors = radio_driver.getPacketsRecvErrors();
    memcpy(&reply_data[4], &stats, sizeof(stats));

    return 4 + sizeof(stats); //  reply_len
  }
  if (payload[0] == REQ_TYPE_GET_TELEMETRY_DATA) {
    uint8_t perm_mask = ~(payload[1]); // NEW: first reserved byte (of 4), is now inverse mask to apply to permissions

    telemetry.reset();
    telemetry.addVoltage(TELEM_CHANNEL_SELF, (float)board.getBattMilliVolts() / 1000.0f);

    // query other sensors -- target specific
    if ((sender->permissions & PERM_ACL_ROLE_MASK) == PERM_ACL_GUEST) {
      perm_mask = 0x00;  // just base telemetry allowed
    }
    sensors.querySensors(perm_mask, telemetry);

	// This default temperature will be overridden by external sensors (if any)
    float temperature = board.getMCUTemperature();
    if(!isnan(temperature)) { // Supported boards with built-in temperature sensor. ESP32-C3 may return NAN
      telemetry.addTemperature(TELEM_CHANNEL_SELF, temperature); // Built-in MCU Temperature
    }

    uint8_t tlen = telemetry.getSize();
    memcpy(&reply_data[4], telemetry.getBuffer(), tlen);
    return 4 + tlen; // reply_len
  }
  if (payload[0] == REQ_TYPE_GET_ACCESS_LIST && sender->isAdmin()) {
    uint8_t res1 = payload[1];   // reserved for future  (extra query params)
    uint8_t res2 = payload[2];
    if (res1 == 0 && res2 == 0) {
      uint8_t ofs = 4;
      for (int i = 0; i < acl.getNumClients() && ofs + 7 <= sizeof(reply_data) - 4; i++) {
        auto c = acl.getClientByIdx(i);
        if (c->permissions == 0) continue;  // skip deleted entries
        memcpy(&reply_data[ofs], c->id.pub_key, 6); ofs += 6;  // just 6-byte pub_key prefix
        reply_data[ofs++] = c->permissions;
      }
      return ofs;
    }
  }
  if (payload[0] == REQ_TYPE_GET_NEIGHBOURS) {
    uint8_t request_version = payload[1];
    if (request_version == 0) {

      // reply data offset (after response sender_timestamp/tag)
      int reply_offset = 4;

      // get request params
      uint8_t count = payload[2]; // how many neighbours to fetch (0-255)
      uint16_t offset;
      memcpy(&offset, &payload[3], 2); // offset from start of neighbours list (0-65535)
      uint8_t order_by = payload[5]; // how to order neighbours. 0=newest_to_oldest, 1=oldest_to_newest, 2=strongest_to_weakest, 3=weakest_to_strongest
      uint8_t pubkey_prefix_length = payload[6]; // how many bytes of neighbour pub key we want
      // we also send a 4 byte random blob in payload[7...10] to help packet uniqueness

      MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS count=%d, offset=%d, order_by=%d, pubkey_prefix_length=%d", count, offset, order_by, pubkey_prefix_length);

      // clamp pub key prefix length to max pub key length
      if(pubkey_prefix_length > PUB_KEY_SIZE){
        pubkey_prefix_length = PUB_KEY_SIZE;
        MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS invalid pubkey_prefix_length=%d clamping to %d", pubkey_prefix_length, PUB_KEY_SIZE);
      }

      // create copy of neighbours list, skipping empty entries so we can sort it separately from main list
      int16_t neighbours_count = 0;
#if MAX_NEIGHBOURS
      NeighbourInfo* sorted_neighbours[MAX_NEIGHBOURS];
      for (int i = 0; i < MAX_NEIGHBOURS; i++) {
        auto neighbour = &neighbours[i];
        if (neighbour->heard_timestamp > 0) {
          sorted_neighbours[neighbours_count] = neighbour;
          neighbours_count++;
        }
      }

      // sort neighbours based on order
      if (order_by == 0) {
        // sort by newest to oldest
        MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS sorting newest to oldest");
        std::sort(sorted_neighbours, sorted_neighbours + neighbours_count, [](const NeighbourInfo* a, const NeighbourInfo* b) {
          return a->heard_timestamp > b->heard_timestamp; // desc
        });
      } else if (order_by == 1) {
        // sort by oldest to newest
        MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS sorting oldest to newest");
        std::sort(sorted_neighbours, sorted_neighbours + neighbours_count, [](const NeighbourInfo* a, const NeighbourInfo* b) {
          return a->heard_timestamp < b->heard_timestamp; // asc
        });
      } else if (order_by == 2) {
        // sort by strongest to weakest
        MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS sorting strongest to weakest");
        std::sort(sorted_neighbours, sorted_neighbours + neighbours_count, [](const NeighbourInfo* a, const NeighbourInfo* b) {
          return a->snr > b->snr; // desc
        });
      } else if (order_by == 3) {
        // sort by weakest to strongest
        MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS sorting weakest to strongest");
        std::sort(sorted_neighbours, sorted_neighbours + neighbours_count, [](const NeighbourInfo* a, const NeighbourInfo* b) {
          return a->snr < b->snr; // asc
        });
      }
#endif

      // build results buffer
      int results_count = 0;
      int results_offset = 0;
      uint8_t results_buffer[130];
      for(int index = 0; index < count && index + offset < neighbours_count; index++){

        // stop if we can't fit another entry in results
        int entry_size = pubkey_prefix_length + 4 + 1;
        if(results_offset + entry_size > sizeof(results_buffer)){
          MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS no more entries can fit in results buffer");
          break;
        }

#if MAX_NEIGHBOURS
        // add next neighbour to results
        auto neighbour = sorted_neighbours[index + offset];
        uint32_t heard_seconds_ago = getRTCClock()->getCurrentTime() - neighbour->heard_timestamp;
        memcpy(&results_buffer[results_offset], neighbour->id.pub_key, pubkey_prefix_length); results_offset += pubkey_prefix_length;
        memcpy(&results_buffer[results_offset], &heard_seconds_ago, 4); results_offset += 4;
        memcpy(&results_buffer[results_offset], &neighbour->snr, 1); results_offset += 1;
        results_count++;
#endif

      }

      // build reply
      MESH_DEBUG_PRINTLN("REQ_TYPE_GET_NEIGHBOURS neighbours_count=%d results_count=%d", neighbours_count, results_count);
      memcpy(&reply_data[reply_offset], &neighbours_count, 2); reply_offset += 2;
      memcpy(&reply_data[reply_offset], &results_count, 2); reply_offset += 2;
      memcpy(&reply_data[reply_offset], &results_buffer, results_offset); reply_offset += results_offset;

      return reply_offset;
    }
  } else if (payload[0] == REQ_TYPE_GET_OWNER_INFO) {
    sprintf((char *) &reply_data[4], "%s\n%s\n%s", FIRMWARE_VERSION, _prefs.node_name, _prefs.owner_info);
    return 4 + strlen((char *) &reply_data[4]);
  }
  return 0; // unknown command
}

mesh::Packet *MyMesh::createSelfAdvert() {
  uint8_t app_data[MAX_ADVERT_DATA_SIZE];
  uint8_t app_data_len = _cli.buildAdvertData(ADV_TYPE_REPEATER, app_data);

  return createAdvert(self_id, app_data, app_data_len);
}

static uint8_t max_loop_minimal[] =  { 0, /* 1-byte */  4, /* 2-byte */  2, /* 3-byte */  1 };
static uint8_t max_loop_moderate[] = { 0, /* 1-byte */  2, /* 2-byte */  1, /* 3-byte */  1 };
static uint8_t max_loop_strict[] =   { 0, /* 1-byte */  1, /* 2-byte */  1, /* 3-byte */  1 };

bool MyMesh::isLooped(const mesh::Packet* packet, const uint8_t max_counters[]) {
  uint8_t hash_size = packet->getPathHashSize();
  uint8_t hash_count = packet->getPathHashCount();
  uint8_t n = 0;
  const uint8_t* path = packet->path;
  while (hash_count > 0) {      // count how many times this node is already in the path
    if (self_id.isHashMatch(path, hash_size)) n++;
    hash_count--;
    path += hash_size;
  }
  return n >= max_counters[hash_size];
}

void MyMesh::sendFloodReply(mesh::Packet* packet, unsigned long delay_millis, uint8_t path_hash_size) {
  TransportKey req_scope;
  bool is_wildcard = recv_pkt_region != NULL && recv_pkt_region->isWildcard();
  bool req_scope_known = recv_pkt_region != NULL && !is_wildcard
                      && region_map.getTransportKeysFor(*recv_pkt_region, &req_scope, 1) > 0;

  switch (mesh::chooseReplyScope(req_scope_known, is_wildcard, !default_scope.isNull())) {
    case mesh::REPLY_SCOPE_REQUEST:
      sendFloodScoped(req_scope, packet, delay_millis, path_hash_size);   // reply with same scope as request
      break;
    case mesh::REPLY_SCOPE_DEFAULT:
      // requester's scope is unknown: DIRECT request (no transport codes), or code matched no Region.
      // un-scoped would be dropped at hop 0 by repeaters running flood.max.unscoped=0
      sendFloodScoped(default_scope, packet, delay_millis, path_hash_size);
      break;
    case mesh::REPLY_SCOPE_NONE:
      sendFlood(packet, delay_millis, path_hash_size);  // send un-scoped
      break;
  }
}

bool MyMesh::allowPacketForward(const mesh::Packet *packet) {
  if (_prefs.disable_fwd || !_rules.transitAllowed()) return false;
  if (packet->isRouteFlood()
      && mesh::isFloodHopLimitExceeded(packet, _prefs.flood_max, _prefs.flood_max_unscoped, _prefs.flood_max_advert)) {
    return false;
  }
  if (packet->isRouteFlood() && recv_pkt_region == NULL) {
    MESH_DEBUG_PRINTLN("allowPacketForward: unknown transport code, or wildcard not allowed for FLOOD packet");
    return false;
  }
  if (packet->isRouteFlood() && _prefs.loop_detect != LOOP_DETECT_OFF) {
    const uint8_t* maximums;
    if (_prefs.loop_detect == LOOP_DETECT_MINIMAL) {
      maximums = max_loop_minimal;
    } else if (_prefs.loop_detect == LOOP_DETECT_MODERATE) {
      maximums = max_loop_moderate;
    } else {
      maximums = max_loop_strict;
    }
    if (isLooped(packet, maximums)) {
      MESH_DEBUG_PRINTLN("allowPacketForward: FLOOD packet loop detected!");
      return false;
    }
  }
  if (shouldDropByFilter(packet)) {
    ++_filter_drops;
    return false;
  }
  if (_rules.strictTransit() && packet->getPayloadType() != PAYLOAD_TYPE_ADVERT) {
    if (_rules.mode() == RuleStore::Locked) ++_locked_drops;
    else ++_identity_drops;
    return false;
  }
  if (packet->isRouteDirect() && packet->getPayloadType() == PAYLOAD_TYPE_ADVERT) {
    if (!verifyReceivedAdvert(*packet) || !allowVerifiedAdvert(*packet, true)) return false;
  }
  return !shouldDropByRate(packet, _radio_forward_budget);
}

bool MyMesh::admitForwardedPacket(const mesh::Packet* packet) {
  if (!_rules.transitAllowed()) return false;
  const int length = packet->getRawLength();
  if (length > MAX_TRANS_UNIT) return false;

  const auto category = forward_traffic::categoryFor(packet->getPayloadType());
  auto& stats = _forwarding_stats[category];
  unsigned queued = 0;
  const int queueSize = _mgr->getOutboundTotal();
  for (int index = 0; index < queueSize; ++index) {
    const auto* pending = _mgr->getOutboundByIdx(index);
    if (forward_traffic::categoryFor(pending->getPayloadType()) == category) ++queued;
  }
  if (_mgr->getFreeCount() < forward_traffic::ReservedFreePackets
      || queued >= forward_traffic::MaxQueuedPerCategory) {
    ++stats.queueDrops;
    return false;
  }

  const uint32_t airtime = _radio->getEstAirtimeFor(length);
  const auto share = _rules.airtimeShare();
  if (share) {
    const auto refill = static_cast<unsigned>(10.0f * share / (1.0f + getAirtimeBudgetFactor()));
    const auto maxFrameAirtime = _radio->getEstAirtimeFor(MAX_TRANS_UNIT);
    if (!_forwarding_airtime[category].admit(millis(), airtime, maxFrameAirtime, refill)) {
      ++stats.airtimeDrops;
      return false;
    }
  }
  stats.admittedAirtimeMs += airtime;
  return true;
}

bool MyMesh::shouldDropByFilter(const mesh::Packet* packet) const {
  return _rules.trafficPolicy().drops(packet->getPayloadType())
      || savemesh::shouldDropOneByte(packet, _filter_prefs.filter_1byte || _rules.filterEnabled(RuleStore::OneByte))
      || savemesh::shouldDropData(packet, _filter_prefs.filter_data || _rules.filterEnabled(RuleStore::Data))
      || ((_filter_prefs.filter_public || _rules.filterEnabled(RuleStore::Public)) && isPublicChannelPacket(packet));
}

bool MyMesh::shouldDropByRate(const mesh::Packet* packet, forward_traffic::Budget& budget) {
  if (budget.admit(packet->getPayloadType(), _rules.trafficPolicy(), _rules.unknownRate(), millis())) return false;
  ++_rate_drops;
  return true;
}

bool MyMesh::admitReceivedPacket(const mesh::Packet* packet) {
#ifdef MESHCORE_HOP
  if (packet->header == mesh::hop::recovery::Header) return mesh::hop::recovery::valid(*packet);
  if (packet->header == mesh::hop::status::Header)
    return _auth.store.hopMode() && _rules.strictTransit() && mesh::hop::status::valid(*packet);
  if (packet->header == mesh::hop::wire::Header)
    return _auth.store.hopMode() && _rules.strictTransit() && mesh::hop::wire::valid(*packet);
#endif
#ifdef MESHCORE_AUTH_FLOOD
  if (mesh::f1::header(packet->header)) return mesh::f1::valid(*packet);
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
  if (packet->header == mesh::protected_gateway::Header && packet->payload_len
      && packet->payload[0] == mesh::protected_gateway::Stage) return true;
#endif
#ifdef MESHCORE_PUBLIC_PILOT
  if (packet->getPayloadVer() == PAYLOAD_VER_2) return true;
#endif
  if (receive_work::validFrame(*packet)) return true;
  ++_frame_drops;
  return false;
}

bool MyMesh::admitDelayedPacket() {
  if (_mgr->getFreeCount() >= forward_traffic::ReservedFreePackets) return true;
  ++_delayed_drops;
  return false;
}

bool MyMesh::verifyReceivedAdvert(const mesh::Packet& packet) {
  uint8_t digest[sizeof(AdvertCheck::digest)];
  mesh::Utils::sha256(digest, sizeof(digest), packet.payload, packet.payload_len);
  for (unsigned i = 0; i < _advert_checks_used; ++i) {
    const auto& check = _advert_checks[i];
    if (memcmp(check.digest, digest, sizeof(digest)) == 0) {
      ++_cached_adverts;
      return check.verified;
    }
  }
  if (!_advert_work.admit(millis())) return false;
  bool verified = mesh::Mesh::verifyReceivedAdvert(packet);
  if (!verified) ++_invalid_adverts;
  auto& entry = _advert_checks[_next_advert_check];
  memcpy(entry.digest, digest, sizeof(digest));
  entry.verified = verified;
  constexpr unsigned capacity = sizeof(_advert_checks) / sizeof(_advert_checks[0]);
  if (_advert_checks_used < capacity) ++_advert_checks_used;
  _next_advert_check = (_next_advert_check + 1) % capacity;
  return verified;
}

bool MyMesh::allowVerifiedAdvert(const mesh::Packet& packet, bool observe) {
  constexpr size_t SignedPrefixSize = PUB_KEY_SIZE + sizeof(uint32_t);
  constexpr size_t AdvertPrefixSize = SignedPrefixSize + SIGNATURE_SIZE;
  if (packet.payload_len < AdvertPrefixSize) return false;

  const size_t app_len = packet.payload_len - AdvertPrefixSize;
  const uint8_t* app_data = packet.payload + AdvertPrefixSize;
  AdvertDataParser parser(app_data, app_len);
  RuleStore::Subject subject = RuleStore::AnyDevice;
  if (parser.isValid()) {
    if (parser.getType() == ADV_TYPE_REPEATER) subject = RuleStore::Repeater;
    else if (parser.getType() == ADV_TYPE_CHAT) subject = RuleStore::Client;
  }
  const auto decision = _rules.decide(subject, packet.payload);
  if (decision == RuleStore::Denied || (subject != RuleStore::AnyDevice
      && decision == RuleStore::Unknown && _rules.mode() == RuleStore::LegacyRestricted)) {
    ++_identity_drops;
    return false;
  }

  uint32_t stamp;
  memcpy(&stamp, packet.payload + PUB_KEY_SIZE, sizeof(stamp));
  bool requireFreshAllow = _rules.mode() == RuleStore::Locked;
#ifdef MESHCORE_AUTH_FLOOD
#ifdef MESHCORE_HOP
  requireFreshAllow |= _auth.store.hopMode() != 0;
#endif
  requireFreshAllow |= _rules.mode() == RuleStore::Protected && (_auth.config().enabled || !_auth.store.healthy(self_id));
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
  requireFreshAllow = requireFreshAllow || gatewayStrict();
#endif
  if (requireFreshAllow && (subject == RuleStore::AnyDevice || decision != RuleStore::Allowed
      || !probation::freshStamp(stamp, getRTCClock()->getCurrentTime(), uptime_millis))) {
    ++_locked_drops;
    return false;
  }
  if (_rules.mode() == RuleStore::Protected && (subject == RuleStore::AnyDevice || decision != RuleStore::Allowed)) {
    if (subject == RuleStore::AnyDevice || !observe || !packet.received_over_radio) {
      ++_identity_drops;
      return false;
    }
    const bool transit = packet.isRouteFlood() || packet.getPathHashCount() > 0;
    const auto hasDecision = [this](const uint8_t* key, uint8_t storedSubject) {
      return _rules.decide(static_cast<RuleStore::Subject>(storedSubject), key) != RuleStore::Unknown;
    };
    if (_probation.admit(packet.payload, subject, stamp, getRTCClock()->getCurrentTime(), uptime_millis, transit,
                         hasDecision, !_rules.enrollmentFrozen())) {
      return true;
    }
    if (transit) ++_probation_drops;
    return false;
  }
  if (!observe || !packet.received_over_radio || subject == RuleStore::AnyDevice) return true;

  const auto isEnrolled = [this](const uint8_t* key) {
    return _rules.decide(RuleStore::AnyDevice, key) == RuleStore::Allowed;
  };
  const bool enrolled = decision == RuleStore::Allowed || isEnrolled(packet.payload);
  if (_device_activity.admit(packet.payload, enrolled, stamp, getRTCClock()->getCurrentTime(), isEnrolled)) return true;
  ++_rate_drops;
  return false;
}

void MyMesh::describeDevice(const char* args, char* reply) {
  const char* keyText;
  RuleStore::Subject subject;
  if (matchCommand(args, "client", &keyText)) subject = RuleStore::Client;
  else if (matchCommand(args, "repeater", &keyText)) subject = RuleStore::Repeater;
  else {
    strcpy(reply, "Err - use rules device <client|repeater> <public-key>");
    return;
  }
  uint8_t key[PUB_KEY_SIZE];
  if (!savemesh::isHex(keyText, sizeof(key) * 2) || !mesh::Utils::fromHex(key, sizeof(key), keyText)) {
    strcpy(reply, "Err - expected full public key");
    return;
  }
  const auto decision = _rules.decide(subject, key);
  const char* status = decision == RuleStore::Denied ? "denied" : decision == RuleStore::Allowed ? "allowed" : "unknown";
  const bool enrolled = _rules.decide(RuleStore::AnyDevice, key) == RuleStore::Allowed;
  const auto stats = _device_activity.stats(key, enrolled, getRTCClock()->getCurrentTime());
  const int hours = decision == RuleStore::Unknown ? _probation.hoursRemaining(key, uptime_millis) : -1;
  if (hours < 0) snprintf(reply, 150, "trust=%s adverts=%u limited=%u", status, stats.observations, stats.limited);
  else snprintf(reply, 150, "trust=%s probation-hours=%d", status, hours);
}

bool MyMesh::shouldDenyClient(const mesh::Identity& id) {
  auto decision = _rules.decide(RuleStore::Client, id.pub_key);
  if (decision == RuleStore::Denied) return true;
  if (decision == RuleStore::Allowed || _rules.mode() == RuleStore::Normal) return false;
  auto client = acl.getClient(id.pub_key, PUB_KEY_SIZE);
  return !client || (client->permissions & PERM_ACL_ROLE_MASK) == PERM_ACL_GUEST;
}

const char *MyMesh::getLogDateTime() {
  static char tmp[32];
  uint32_t now = getRTCClock()->getCurrentTime();
  DateTime dt = DateTime(now);
  sprintf(tmp, "%02d:%02d:%02d - %d/%d/%d U", dt.hour(), dt.minute(), dt.second(), dt.day(), dt.month(),
          dt.year());
  return tmp;
}

void MyMesh::logRxRaw(float snr, float rssi, const uint8_t raw[], int len) {
#if MESH_PACKET_LOGGING
  Serial.print(getLogDateTime());
  Serial.print(" RAW: ");
  mesh::Utils::printHex(Serial, raw, len);
  Serial.println();
#endif
}

#ifdef WITH_BRIDGE
bool MyMesh::shouldExportToBridge(mesh::Packet* packet) {
  if (packet->getPayloadVer() != PAYLOAD_VER_1) return false;
  if (_prefs.disable_fwd || !_rules.transitAllowed() || !admitReceivedPacket(packet)
      || shouldDropByFilter(packet)) return false;
  if (_rules.strictTransit() && packet->getPayloadType() != PAYLOAD_TYPE_ADVERT) return false;
  if (packet->isRouteFlood()) {
    if (mesh::isFloodHopLimitExceeded(packet, _prefs.flood_max, _prefs.flood_max_unscoped,
                                    _prefs.flood_max_advert)) return false;
    if (packet->hasTransportCodes()) {
      if (!region_map.findMatch(packet, REGION_DENY_FLOOD)) return false;
    } else if (region_map.getWildcard().flags & REGION_DENY_FLOOD) {
      return false;
    }
  }
  if (packet->getPayloadType() == PAYLOAD_TYPE_CONTROL && packet->payload_len
      && packet->payload[0] == PolicyType) return false;
  if (isCheckpointPacket(*packet)) return false;
  if (isPeerHandshake(*packet)) return false;
  if (isSubnetModePacket(*packet)) return false;
  if (isSubnetStatusPacket(*packet)) return false;
  if (isPeerOnboardingPacket(*packet)) return false;
  if (packet->getPayloadType() == PAYLOAD_TYPE_ADVERT
      && (!verifyReceivedAdvert(*packet) || !allowVerifiedAdvert(*packet, false))) return false;
  return !shouldDropByRate(packet, _bridge_forward_budget);
}
#endif

void MyMesh::logRx(mesh::Packet* packet, int, float) {
#ifdef MESHCORE_HOP
  if (packet->header == mesh::hop::wire::Header || packet->header == mesh::hop::status::Header) return;
#endif
#ifdef WITH_BRIDGE
  if (_prefs.bridge_pkt_src == 1 && shouldExportToBridge(packet)) bridge.sendPacket(packet);
#endif
}

void MyMesh::logTx(mesh::Packet* packet, int) {
#ifdef MESHCORE_AUTH_FLOOD
  if (packet->auth_job) { authFinished(packet, true); return; }
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
  if (packet->gateway_binding) {
    ++_gatewayTx;
    return;
  }
#endif
#ifdef WITH_BRIDGE
  if (_prefs.bridge_pkt_src == 0 && shouldExportToBridge(packet)) bridge.sendPacket(packet);
#endif
}

int MyMesh::calcRxDelay(float score, uint32_t air_time) const {
  if (_prefs.rx_delay_base <= 0.0f) return 0;
  return (int)((pow(_prefs.rx_delay_base, 0.85f - score) - 1.0) * air_time);
}

uint32_t MyMesh::getRetransmitDelay(const mesh::Packet *packet) {
  uint32_t t = (_radio->getEstAirtimeFor(packet->getPathByteLen() + packet->payload_len + 2) * _prefs.tx_delay_factor);
  return getRNG()->nextInt(0, 5*t + 1);
}
uint32_t MyMesh::getDirectRetransmitDelay(const mesh::Packet *packet) {
  uint32_t t = (_radio->getEstAirtimeFor(packet->getPathByteLen() + packet->payload_len + 2) * _prefs.direct_tx_delay_factor);
  return getRNG()->nextInt(0, 5*t + 1);
}

mesh::DispatcherAction MyMesh::onRecvPacket(mesh::Packet* pkt) {
#ifdef MESHCORE_AUTH_FLOOD
  if (mesh::f1::header(pkt->header)) {
    if (pkt->received_over_radio) receiveAuth(*pkt);
    return ACTION_RELEASE;
  }
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
  if (pkt->header == mesh::protected_gateway::Header && pkt->payload_len
      && pkt->payload[0] == mesh::protected_gateway::Stage) {
    if (pkt->received_over_radio) receiveGateway(pkt);
    return ACTION_RELEASE;
  }
#endif
#ifdef MESHCORE_PUBLIC_PILOT
  if (pkt->getPayloadVer() == PAYLOAD_VER_2) {
    if (pkt->received_over_radio) receivePilot(*pkt);
    return ACTION_RELEASE;
  }
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
  if (gatewayStrict() && pkt->getPayloadType() == PAYLOAD_TYPE_GRP_TXT) {
    ++_identity_drops;
    return ACTION_RELEASE;
  }
#endif
  if (!pkt->received_over_radio && !admitReceivedPacket(pkt)) return ACTION_RELEASE;
  if (pkt->getRouteType() == ROUTE_TYPE_TRANSPORT_FLOOD) {
    recv_pkt_region = region_map.findMatch(pkt, REGION_DENY_FLOOD);
  } else if (pkt->getRouteType() == ROUTE_TYPE_FLOOD) {
    if (region_map.getWildcard().flags & REGION_DENY_FLOOD) {
      recv_pkt_region = NULL;
    } else {
      recv_pkt_region =  &region_map.getWildcard();
    }
  } else {
    recv_pkt_region = NULL;
  }
  if (isCheckpointPacket(*pkt)) {
    receiveCheckpointPacket(*pkt);
    return ACTION_RELEASE;
  }
  if (isPeerHandshake(*pkt)) {
    receivePeerHandshake(*pkt);
    return ACTION_RELEASE;
  }
  if (isSubnetModePacket(*pkt)) {
    receiveSubnetMode(*pkt);
    return ACTION_RELEASE;
  }
  if (isSubnetStatusPacket(*pkt)) {
    receiveSubnetStatus(*pkt);
    return ACTION_RELEASE;
  }
  if (isPeerOnboardingPacket(*pkt)) {
    receivePeerOnboarding(*pkt);
    return ACTION_RELEASE;
  }
  if (pkt->getPayloadType() == PAYLOAD_TYPE_CONTROL && pkt->payload_len
      && pkt->payload[0] == PolicyType) {
    return receivePolicyUpdate(pkt);
  }
#ifndef HARDENED_NO_ADMIN_ROOM
  if (receiveAdminRoom(pkt)) return ACTION_RELEASE;
#endif
  return Mesh::onRecvPacket(pkt);
}

mesh::DispatcherAction MyMesh::receivePolicyUpdate(mesh::Packet* packet) {
  if (_next_policy_commit && !millisHasNowPassed(_next_policy_commit)) return ACTION_RELEASE;

  uint8_t data[PolicyDataSize];
  auto* session = openPolicyFrame(*packet, PolicyPeerSession::Context::Domain, data, sizeof(data));
  if (!session) return ACTION_RELEASE;
  RuleStore::Rule rule{};
  memcpy(&rule, data + RuleStore::FingerprintSize, RuleStore::WireSize);
  if (rule.scope != RuleStore::Global && rule.scope != RuleStore::Region) return ACTION_RELEASE;
  if (!policyScopeReceived(*packet, static_cast<RuleStore::Scope>(rule.scope))) return ACTION_RELEASE;
  const auto* requiredOrigin = _rules.relayAllowed(session->peer()) ? nullptr : session->peer();
  if (_rules.mergeRule(rule, data, self_id, requiredOrigin) == RuleStore::Changed) {
    _next_policy_commit = futureMillis(2000);
    queuePolicySync();
  }
  return ACTION_RELEASE;
}

void MyMesh::sendPolicyUpdate() {
  if (!_rules.forwardingAllowed() || _sync_cursor >= RuleStore::Capacity || _mgr->getOutboundTotal()
      || mesh::Utils::isZeroes(_rules.syncKey(), CIPHER_KEY_SIZE)
      || (_next_policy_tx && !millisHasNowPassed(_next_policy_tx))) return;
  constexpr size_t MaxPeers = sizeof(_policy_peers) / sizeof(_policy_peers[0]);
  bool eligiblePeer = false;
  for (const auto& session : _policy_peers) {
    if (session.active() && session.context() == PolicyPeerSession::Context::Domain) eligiblePeer = true;
  }
  if (!eligiblePeer) return;

  for (; _sync_cursor < RuleStore::Capacity; ++_sync_cursor, _sync_peer_cursor = 0) {
    const auto* rule = _rules.exportRule(_sync_cursor);
    if (!rule) continue;
    const auto scope = static_cast<RuleStore::Scope>(rule->scope);
    TransportKey transport{};
    if (!_rules.publisherAllowed(scope, rule->origin, self_id) || !checkpointTransport(scope, transport)) continue;
    for (; _sync_peer_cursor < MaxPeers; ++_sync_peer_cursor) {
      auto& session = _policy_peers[_sync_peer_cursor];
      if (!session.active() || session.context() != PolicyPeerSession::Context::Domain
          || memcmp(session.peer(), rule->origin, PUB_KEY_SIZE) == 0) continue;
      uint8_t data[PolicyDataSize];
      memcpy(data, rule->origin, RuleStore::FingerprintSize);
      memcpy(data + RuleStore::FingerprintSize, rule, RuleStore::WireSize);
      if (queuePolicyFrame(session, PolicyType, data, sizeof(data), transport)) ++_sync_peer_cursor;
      return;
    }
  }
}

bool MyMesh::handleSyncCommand(const char* command, char* reply, bool usb, bool can_write) {
  if (handlePeerCommand(command, reply, can_write)) return true;
  if (handleAuthorityCommand(command, reply, usb, can_write)) return true;
  if (matchesValue(command, "sync status")) {
    snprintf(reply, 150, "domain=%s region=%s key=%s sync=%s", _rules.scopeName(RuleStore::Global),
             _rules.scopeName(RuleStore::Region),
             mesh::Utils::isZeroes(_rules.syncKey(), CIPHER_KEY_SIZE) ? "off" : "set",
             _sync_cursor < RuleStore::Capacity ? "queued" : "idle");
    return true;
  }
  if (matchesValue(command, "sync")) {
    if (!can_write) strcpy(reply, "Err - write permission required");
    else if (!_rules.scopeName(RuleStore::Global)[0] || mesh::Utils::isZeroes(_rules.syncKey(), CIPHER_KEY_SIZE)) {
      strcpy(reply, "Err - configure a policy domain and key");
    }
    else {
      queuePolicySync();
      strcpy(reply, "OK - policy sync queued");
    }
    return true;
  }
  const char* arg;
  if (matchCommand(command, "checkpoint", &arg)) {
    handleCheckpointCommand(arg, reply, can_write);
    return true;
  }
  if (matchCommand(command, "sync.key", &arg)) {
    uint8_t key[CIPHER_KEY_SIZE]{};
    bool ok = usb && (matchesValue(arg, "off")
        || (savemesh::isHex(arg, 2 * sizeof(key)) && mesh::Utils::fromHex(key, sizeof(key), arg)
            && !mesh::Utils::isZeroes(key, sizeof(key)))) && _rules.setSyncKey(key);
    if (ok) {
      _checkpoint_transfer = CheckpointTransfer::Idle;
      for (auto& session : _policy_peers) session.reset();
      if (mesh::Utils::isZeroes(key, sizeof(key))) _sync_cursor = RuleStore::Capacity;
    }
    strcpy(reply, ok ? "OK" : "Err - use USB with a private 16-byte sync key");
    return true;
  }
  RuleStore::Scope scope;
  if (matchCommand(command, "domain", &arg)) scope = RuleStore::Global;
  else if (matchCommand(command, "region", &arg)) scope = RuleStore::Region;
  else scope = RuleStore::Local;
  if (scope != RuleStore::Local) {
    const bool changed = strcmp(_rules.scopeName(scope), arg) != 0;
    bool ok = usb && _rules.setScope(scope, arg);
    if (ok && changed) {
      for (auto& session : _policy_peers) {
        if (session.context() == PolicyPeerSession::Context::Domain) session.reset();
      }
      _checkpoint_transfer = CheckpointTransfer::Idle;
    }
    strcpy(reply, ok ? "OK" : "Err - use USB and an unused valid scope");
    return true;
  }
  bool trust = matchCommand(command, "trust", &arg);
  if (trust || matchCommand(command, "untrust", &arg)) {
    uint8_t key[PUB_KEY_SIZE];
    bool ok = usb && savemesh::isHex(arg, 2 * sizeof(key)) && mesh::Utils::fromHex(key, sizeof(key), arg)
           && _rules.setTrustedPeer(key, trust, self_id);
    strcpy(reply, ok ? "OK" : "Err - use USB and a valid peer key");
    return true;
  }
  return false;
}

bool MyMesh::handleAuthorityCommand(const char* command, char* reply, bool usb, bool can_write) {
  const char* args;
  if (matchCommand(command, "onboarding", &args)) {
    handleOnboardingCommand(args, reply, usb, can_write);
    return true;
  }
  if (matchCommand(command, "subnet", &args)) {
    if (handleSubnetStatusCommand(args, reply, can_write)) return true;
    const char* modeArg;
    if (matchCommand(args, "mode", &modeArg)) return false;
    if (matchesValue(args, "sync")) {
      if (!can_write) strcpy(reply, "Err - admin permission required");
      else if (!_rules.subnetModeRevision()) strcpy(reply, "Err - no subnet mode to send");
      else { queueSubnetMode(); strcpy(reply, "OK - subnet mode queued"); }
      return true;
    }
    if (!*args) {
      const auto* name = _rules.scopeName(RuleStore::Subnet);
      snprintf(reply, 150, "subnet=%s", *name ? name : "none");
    } else {
      const bool changed = strcmp(_rules.scopeName(RuleStore::Subnet), args) != 0;
      const bool ok = usb && _rules.setScope(RuleStore::Subnet, args);
      if (ok && changed) {
        _onboarding_review_revision = 0;
        clearPeerOnboarding();
        for (auto& session : _policy_peers) {
          if (session.context() == PolicyPeerSession::Context::Subnet) session.reset();
        }
        clearOutboundQueue();
      }
      strcpy(reply, ok ? "OK" : "Err - use USB with an unused valid subnet name");
    }
    return true;
  }

  const bool publisher = matchCommand(command, "publisher", &args);
  const bool relay = !publisher && matchCommand(command, "relay", &args);
  const bool inspect = !publisher && !relay && matchCommand(command, "authority", &args);
  if (!publisher && !relay && !inspect) return false;
  if (!(inspect ? can_write : usb)) {
    strcpy(reply, inspect ? "Err - admin permission required" : "Err - use USB for authority changes");
    return true;
  }
  RuleStore::Scope scope = RuleStore::Local;
  bool grant = false;
  if (publisher) {
    grant = matchCommand(args, "grant", &args);
    if (!grant && !matchCommand(args, "retire", &args)) {
      strcpy(reply, "Err - use publisher grant|retire global|region|subnet <key>");
      return true;
    }
    if (matchCommand(args, "global", &args)) scope = RuleStore::Global;
    else if (matchCommand(args, "region", &args)) scope = RuleStore::Region;
    else if (matchCommand(args, "subnet", &args)) scope = RuleStore::Subnet;
    else {
      strcpy(reply, "Err - use global, region or subnet scope");
      return true;
    }
  } else if (relay) {
    grant = matchCommand(args, "allow", &args);
    if (!grant && !matchCommand(args, "remove", &args)) {
      strcpy(reply, "Err - use relay allow|remove <key>");
      return true;
    }
  }
  uint8_t key[PUB_KEY_SIZE];
  if (!savemesh::isHex(args, 2 * sizeof(key)) || !mesh::Utils::fromHex(key, sizeof(key), args)
      || mesh::Utils::isZeroes(key, sizeof(key))) {
    strcpy(reply, "Err - expected full nonzero public key");
  } else if (inspect) {
    _rules.describeAuthority(key, self_id, reply);
  } else {
    const bool ok = publisher ? _rules.setPublisher(scope, key, grant) : _rules.setRelay(key, grant);
    if (ok && publisher && !grant) {
      _checkpoint_transfer = CheckpointTransfer::Idle;
      if (_sync_cursor < RuleStore::Capacity) queuePolicySync();
    }
    strcpy(reply, ok ? "OK" : "Err - scope unavailable, issuer retired or authority storage unavailable");
  }
  return true;
}

void MyMesh::onAnonDataRecv(mesh::Packet *packet, const uint8_t *secret, const mesh::Identity &sender,
                            uint8_t *data, size_t len) {
  if (len <= sizeof(uint32_t) || shouldDenyClient(sender)) return;
  if (packet->getPayloadType() == PAYLOAD_TYPE_ANON_REQ) { // received an initial request by a possible admin
                                                           // client (unknown at this stage)
    uint32_t timestamp;
    memcpy(&timestamp, data, 4);

    data[len] = 0;  // ensure null terminator
    uint8_t reply_len;

    reply_path_len = 0xFF;
    if (data[4] == 0 || data[4] >= ' ') {   // is password, ie. a login request
      reply_len = handleLoginReq(sender, secret, timestamp, &data[4], packet->isRouteFlood());
    } else if (data[4] == ANON_REQ_TYPE_REGIONS && packet->isRouteDirect()) {
      reply_len = handleAnonRegionsReq(sender, timestamp, &data[5]);
    } else if (data[4] == ANON_REQ_TYPE_OWNER && packet->isRouteDirect()) {
      reply_len = handleAnonOwnerReq(sender, timestamp, &data[5]);
    } else if (data[4] == ANON_REQ_TYPE_BASIC && packet->isRouteDirect()) {
      reply_len = handleAnonClockReq(sender, timestamp, &data[5]);
    } else {
      reply_len = 0;  // unknown/invalid request type
    }

    if (reply_len == 0) return;   // invalid request

    // a DIRECT login can reply via the stored out_path, as onPeerDataRecv() does for REQ
    ClientInfo* client = acl.getClient(sender.pub_key, PUB_KEY_SIZE);
    bool have_out_path = client != NULL && client->out_path_len != OUT_PATH_UNKNOWN;

    auto route = mesh::chooseReplyRoute(packet->isRouteFlood(), reply_path_len != 0xFF, have_out_path);

    if (route == mesh::REPLY_ROUTE_PATH_RETURN) {
      // let this sender know path TO here, so they can use sendDirect(), and ALSO encode the response
      mesh::Packet* path = createPathReturn(sender, secret, packet->path, packet->path_len,
                                            PAYLOAD_TYPE_RESPONSE, reply_data, reply_len);
      if (path) sendFloodReply(path, SERVER_RESPONSE_DELAY, packet->getPathHashSize());
      return;
    }

    mesh::Packet* reply = createDatagram(PAYLOAD_TYPE_RESPONSE, sender, secret, reply_data, reply_len);
    if (reply == NULL) return;

    if (route == mesh::REPLY_ROUTE_DIRECT_SUPPLIED) {
      sendDirect(reply, reply_path, reply_path_len, SERVER_RESPONSE_DELAY);
    } else if (route == mesh::REPLY_ROUTE_DIRECT_OUT_PATH) {
      sendDirect(reply, client->out_path, client->out_path_len, SERVER_RESPONSE_DELAY);
    } else {
      sendFloodReply(reply, SERVER_RESPONSE_DELAY, packet->getPathHashSize());
    }
  }
}

int MyMesh::searchPeersByHash(const uint8_t *hash) {
  int n = 0;
  for (int i = 0; i < acl.getNumClients(); i++) {
    if (acl.getClientByIdx(i)->id.isHashMatch(hash)) {
      matching_peer_indexes[n++] = i; // store the INDEXES of matching contacts (for subsequent 'peer' methods)
    }
  }
  return n;
}

void MyMesh::getPeerSharedSecret(uint8_t *dest_secret, int peer_idx) {
  int i = matching_peer_indexes[peer_idx];
  if (i >= 0 && i < acl.getNumClients()) {
    // lookup pre-calculated shared_secret
    memcpy(dest_secret, acl.getClientByIdx(i)->shared_secret, PUB_KEY_SIZE);
  } else {
    MESH_DEBUG_PRINTLN("getPeerSharedSecret: Invalid peer idx: %d", i);
  }
}

static bool isShare(const mesh::Packet *packet) {
  if (packet->hasTransportCodes()) {
    return packet->transport_codes[0] == 0 && packet->transport_codes[1] == 0;  // codes { 0, 0 } means 'send to nowhere'
  }
  return false;
}

#ifndef HARDENED_NO_PRIVATE_NOTICES
bool MyMesh::neighbourChannelUsable() const {
  static_assert(RuleStore::ChannelKeySize == CIPHER_KEY_SIZE, "Check notice channel key size");
  const uint8_t* key = _rules.neighbourChannel();
  return !mesh::Utils::isZeroes(key, RuleStore::ChannelKeySize) && !isPublicChannelKey(key);
}

void MyMesh::noteDirectNeighbour(const mesh::Identity& id, bool repeater) {
  if (!neighbourChannelUsable()) return;
  uint32_t now = getRTCClock()->getCurrentTime();
  for (size_t i = 0; i < _notice_count; i++) {
    if (id.matches(_notices[i].key)) {
      _notices[i].last_seen = now;
      return;
    }
  }
  if (_notice_count == NoticeCapacity) return;
  auto& entry = _notices[_notice_count++];
  memcpy(entry.key, id.pub_key, PUB_KEY_SIZE);
  entry.last_seen = now;
  entry.repeater = repeater;
  entry.pending = true;
}

void MyMesh::sendNeighbourNotice() {
  if (!_rules.forwardingAllowed() || !neighbourChannelUsable()) return;
  if (_next_notice && !millisHasNowPassed(_next_notice)) return;
  if (_mgr->getOutboundTotal() != 0) return;
  for (size_t i = 0; i < _notice_count; i++) {
    auto& entry = _notices[i];
    if (!entry.pending) continue;
    mesh::GroupChannel channel{};
    memcpy(channel.secret, _rules.neighbourChannel(), RuleStore::ChannelKeySize);
    mesh::Utils::sha256(channel.hash, sizeof(channel.hash), channel.secret, RuleStore::ChannelKeySize);

    uint8_t message[80];
    uint32_t stamp = getRTCClock()->getCurrentTimeUnique();
    memcpy(message, &stamp, sizeof(stamp));
    message[4] = TXT_TYPE_PLAIN << 2;
    char fingerprint[13];
    mesh::Utils::toHex(fingerprint, entry.key, 6);
    size_t length = snprintf(reinterpret_cast<char*>(message + 5), sizeof(message) - 5,
                             "MeshCore Hardened: direct %s %s",
                             entry.repeater ? "repeater" : "client", fingerprint);
    auto packet = createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, channel, message, 5 + length);
    if (!packet) return;
    if (region_map.getDefaultRegion() && !default_scope.isNull()) {
      sendFloodScoped(default_scope, packet, 0, _prefs.path_hash_mode + 1);
    } else {
      sendZeroHop(packet);
    }
    entry.pending = false;
    _next_notice = futureMillis(5 * 60 * 1000UL);
    return;
  }
}

void MyMesh::handleNeighbourCommand(const char* command, char* reply, bool usb) {
  const char* arg;
  if (matchesValue(command, "status")) {
    const char* channel = isPublicChannelKey(_rules.neighbourChannel()) ? "blocked"
        : neighbourChannelUsable() ? "set" : "off";
    unsigned pending = 0;
    for (size_t i = 0; i < _notice_count; i++) pending += _notices[i].pending;
    snprintf(reply, 150, "channel=%s observed=%u pending=%u",
             channel, static_cast<unsigned>(_notice_count), pending);
    return;
  }
  if (matchCommand(command, "show", &arg)) {
    uint16_t index;
    if (!parseUnsigned(arg, &index) || index >= _notice_count) {
      strcpy(reply, "Err - no neighbour at that index");
      return;
    }
    const auto& entry = _notices[index];
    char key[PUB_KEY_SIZE * 2 + 1];
    mesh::Utils::toHex(key, entry.key, PUB_KEY_SIZE);
    snprintf(reply, 150, "%s %s last=%lu", entry.repeater ? "repeater" : "client",
             key, static_cast<unsigned long>(entry.last_seen));
    return;
  }
  if (!usb) {
    strcpy(reply, "Err - use USB for neighbour settings");
    return;
  }
  if (matchesValue(command, "reset")) {
    _notice_count = 0;
    strcpy(reply, "OK");
    return;
  }
  if (!matchCommand(command, "channel", &arg)) {
    strcpy(reply, "Err - use neighbours status/show/reset/channel");
    return;
  }
  uint8_t key[RuleStore::ChannelKeySize]{};
  if (!matchesValue(arg, "off")) {
    if (!savemesh::isHex(arg, 2 * sizeof(key)) || !mesh::Utils::fromHex(key, sizeof(key), arg)
        || mesh::Utils::isZeroes(key, sizeof(key)) || isPublicChannelKey(key)) {
      strcpy(reply, "Err - expected a 16-byte private channel key");
      return;
    }
  }
  if (!_rules.setNeighbourChannel(key)) {
    strcpy(reply, "Err - channel storage write failed");
    return;
  }
  _notice_count = 0;
  strcpy(reply, "OK");
}
#endif

void MyMesh::onAdvertRecv(mesh::Packet *packet, const mesh::Identity &id, uint32_t timestamp,
                          const uint8_t *app_data, size_t app_data_len) {
  const bool observe = !isShare(packet) && (packet->isRouteDirect() || recv_pkt_region);
  if (!allowVerifiedAdvert(*packet, observe)) {
    packet->markDoNotRetransmit();
    return;
  }
  mesh::Mesh::onAdvertRecv(packet, id, timestamp, app_data, app_data_len); // chain to super impl

  // if this a zero hop advert (and not via 'Share'), add it to neighbours
  if (packet->getPathHashCount() == 0 && !isShare(packet)) {
    AdvertDataParser parser(app_data, app_data_len);
    if (parser.isValid() && parser.getType() == ADV_TYPE_REPEATER) { // just keep neigbouring Repeaters
      putNeighbour(id, timestamp, packet->getSNR());
    }
#ifndef HARDENED_NO_PRIVATE_NOTICES
    if (packet->received_over_radio && parser.isValid() && (!packet->isRouteFlood() || recv_pkt_region)) {
      if (parser.getType() == ADV_TYPE_REPEATER) noteDirectNeighbour(id, true);
      else if (parser.getType() == ADV_TYPE_CHAT
               && _rules.decide(RuleStore::Client, id.pub_key) == RuleStore::Allowed) {
        noteDirectNeighbour(id, false);
      }
    }
#endif
  }
}

void MyMesh::onPeerDataRecv(mesh::Packet *packet, uint8_t type, int sender_idx, const uint8_t *secret,
                            uint8_t *data, size_t len) {
  int i = matching_peer_indexes[sender_idx];
  if (i < 0 || i >= acl.getNumClients()) { // get from our known_clients table (sender SHOULD already be known in this context)
    MESH_DEBUG_PRINTLN("onPeerDataRecv: invalid peer idx: %d", i);
    return;
  }
  ClientInfo* client = acl.getClientByIdx(i);
  if (len <= sizeof(uint32_t) || shouldDenyClient(client->id)) return;

  if (type == PAYLOAD_TYPE_REQ) { // request (from a Known admin client!)
    uint32_t timestamp;
    memcpy(&timestamp, data, 4);

    if (timestamp > client->last_timestamp) { // prevent replay attacks
      int reply_len = handleRequest(client, timestamp, &data[4], len - 4);
      if (reply_len == 0) return; // invalid command

      client->last_timestamp = timestamp;
      client->last_activity = getRTCClock()->getCurrentTime();

      if (packet->isRouteFlood()) {
        // let this sender know path TO here, so they can use sendDirect(), and ALSO encode the response
        mesh::Packet *path = createPathReturn(client->id, secret, packet->path, packet->path_len,
                                              PAYLOAD_TYPE_RESPONSE, reply_data, reply_len);
        if (path) sendFloodReply(path, SERVER_RESPONSE_DELAY, packet->getPathHashSize());
      } else {
        mesh::Packet *reply =
            createDatagram(PAYLOAD_TYPE_RESPONSE, client->id, secret, reply_data, reply_len);
        if (reply) {
          if (client->out_path_len != OUT_PATH_UNKNOWN) { // we have an out_path, so send DIRECT
            sendDirect(reply, client->out_path, client->out_path_len, SERVER_RESPONSE_DELAY);
          } else {
            sendFloodReply(reply, SERVER_RESPONSE_DELAY, packet->getPathHashSize());
          }
        }
      }
    } else {
      MESH_DEBUG_PRINTLN("onPeerDataRecv: possible replay attack detected");
    }
  } else if (type == PAYLOAD_TYPE_TXT_MSG && len > 5
             && (client->permissions & PERM_ACL_ROLE_MASK) != PERM_ACL_GUEST) {
    uint32_t sender_timestamp;
    memcpy(&sender_timestamp, data, 4); // timestamp (by sender's RTC clock - which could be wrong)
    uint8_t flags = (data[4] >> 2);        // message attempt number, and other flags

    if (!(flags == TXT_TYPE_PLAIN || flags == TXT_TYPE_CLI_DATA || flags == TXT_TYPE_CLI_COMMAND)) {
      MESH_DEBUG_PRINTLN("onPeerDataRecv: unsupported text type received: flags=%02x", (uint32_t)flags);
    } else if (sender_timestamp >= client->last_timestamp) { // prevent replay attacks
      bool is_retry = (sender_timestamp == client->last_timestamp);
      client->last_timestamp = sender_timestamp;
      client->last_activity = getRTCClock()->getCurrentTime();

      // len can be > original length, but 'text' will be padded with zeroes
      data[len] = 0; // need to make a C string again, with null terminator
      if (!client->isAdmin()) {
        const char* command = reinterpret_cast<const char*>(&data[5]);
        while (*command == ' ') ++command;
        if (strlen(command) > 4 && command[2] == '|') command += 3;
        const char* args;
        if (!matchCommand(command, "rules", &args)) return;
      }

      if (flags == TXT_TYPE_PLAIN) { // for legacy CLI, send Acks
        uint32_t ack_hash; // calc truncated hash of the message timestamp + text + sender pub_key, to prove
                           // to sender that we got it
        mesh::Utils::sha256((uint8_t *)&ack_hash, 4, data, 5 + strlen((char *)&data[5]), client->id.pub_key,
                            PUB_KEY_SIZE);

        mesh::Packet *ack = createAck(ack_hash);
        if (ack) {
          if (client->out_path_len == OUT_PATH_UNKNOWN) {
            sendFloodReply(ack, TXT_ACK_DELAY, packet->getPathHashSize());
          } else {
            sendDirect(ack, client->out_path, client->out_path_len, TXT_ACK_DELAY);
          }
        }
      }

      uint8_t temp[166];
      char *command = (char *)&data[5];
      char *reply = (char *)&temp[5];
      // An ACL command can remove or move the entry for the current sender.
      const mesh::Identity sender = client->id;
      uint8_t cli_reply_path[MAX_PATH_SIZE];
      uint8_t cli_reply_path_len = client->out_path_len;
      if (cli_reply_path_len != OUT_PATH_UNKNOWN) {
        mesh::Packet::copyPath(cli_reply_path, client->out_path, cli_reply_path_len);
      }
      if (is_retry) {
        *reply = 0;
      } else {
        handleCommand(sender_timestamp, command, reply, client);
      }
      int text_len = strlen(reply);
      if (text_len > 0) {
        uint32_t timestamp = getRTCClock()->getCurrentTimeUnique();
        if (timestamp == sender_timestamp) {
          // WORKAROUND: the two timestamps need to be different, in the CLI view
          timestamp++;
        }
        memcpy(temp, &timestamp, 4);        // mostly an extra blob to help make packet_hash unique
        temp[4] = (TXT_TYPE_CLI_DATA << 2); // NOTE: legacy was: TXT_TYPE_PLAIN

        auto reply = createDatagram(PAYLOAD_TYPE_TXT_MSG, sender, secret, temp, 5 + text_len);
        if (reply) {
          if (cli_reply_path_len == OUT_PATH_UNKNOWN) {
            sendFloodReply(reply, CLI_REPLY_DELAY_MILLIS, packet->getPathHashSize());
          } else {
            sendDirect(reply, cli_reply_path, cli_reply_path_len, CLI_REPLY_DELAY_MILLIS);
          }
        }
      }
    } else {
      MESH_DEBUG_PRINTLN("onPeerDataRecv: possible replay attack detected");
    }
  }
}

bool MyMesh::onPeerPathRecv(mesh::Packet *packet, int sender_idx, const uint8_t *secret, uint8_t *path,
                            uint8_t path_len, uint8_t extra_type, uint8_t *extra, uint8_t extra_len) {
  // TODO: prevent replay attacks
  int i = matching_peer_indexes[sender_idx];

  if (i >= 0 && i < acl.getNumClients()) { // get from our known_clients table (sender SHOULD already be known in this context)
    MESH_DEBUG_PRINTLN("PATH to client, path_len=%d", (uint32_t)path_len);
    auto client = acl.getClientByIdx(i);
    if (shouldDenyClient(client->id)) return false;

    // store a copy of path, for sendDirect()
    client->out_path_len = mesh::Packet::copyPath(client->out_path, path, path_len);
    client->last_activity = getRTCClock()->getCurrentTime();
  } else {
    MESH_DEBUG_PRINTLN("onPeerPathRecv: invalid peer idx: %d", i);
  }

  // NOTE: no reciprocal path send!!
  return false;
}

#define CTL_TYPE_NODE_DISCOVER_REQ   0x80
#define CTL_TYPE_NODE_DISCOVER_RESP  0x90

void MyMesh::onControlDataRecv(mesh::Packet* packet) {
  uint8_t type = packet->payload[0] & 0xF0;    // just test upper 4 bits
  if (type == CTL_TYPE_NODE_DISCOVER_REQ && packet->payload_len >= 6
      && !_rules.strictTransit()
      && !_prefs.disable_fwd && discover_limiter.allow(rtc_clock.getCurrentTime())
      && !isHiddenNode()   // this node wishes to NOT be discoverable
  ) {
    int i = 1;
    uint8_t  filter = packet->payload[i++];
    uint32_t tag;
    memcpy(&tag, &packet->payload[i], 4); i += 4;
    uint32_t since;
    if (packet->payload_len >= i+4) {   // optional since field
      memcpy(&since, &packet->payload[i], 4); i += 4;
    } else {
      since = 0;
    }

    if ((filter & (1 << ADV_TYPE_REPEATER)) != 0 && _prefs.discovery_mod_timestamp >= since) {
      bool prefix_only = packet->payload[0] & 1;
      uint8_t data[6 + PUB_KEY_SIZE];
      data[0] = CTL_TYPE_NODE_DISCOVER_RESP | ADV_TYPE_REPEATER;   // low 4-bits for node type
      data[1] = packet->_snr;   // let sender know the inbound SNR ( x 4)
      memcpy(&data[2], &tag, 4);     // include tag from request, for client to match to
      memcpy(&data[6], self_id.pub_key, PUB_KEY_SIZE);
      auto resp = createControlData(data, prefix_only ? 6 + 8 : 6 + PUB_KEY_SIZE);
      if (resp) {
        sendZeroHop(resp, getRetransmitDelay(resp)*4);  // apply random delay (widened x4), as multiple nodes can respond to this
      }
    }
  } else if (type == CTL_TYPE_NODE_DISCOVER_RESP && packet->payload_len >= 6) {
    uint8_t node_type = packet->payload[0] & 0x0F;
    if (node_type != ADV_TYPE_REPEATER) {
      return;
    }
    if (packet->payload_len < 6 + PUB_KEY_SIZE) {
      MESH_DEBUG_PRINTLN("onControlDataRecv: DISCOVER_RESP pubkey too short: %d", (uint32_t)packet->payload_len);
      return;
    }

    if (pending_discover_tag == 0 || millisHasNowPassed(pending_discover_until)) {
      pending_discover_tag = 0;
      return;
    }
    uint32_t tag;
    memcpy(&tag, &packet->payload[2], 4);
    if (tag != pending_discover_tag) {
      return;
    }

    mesh::Identity id(&packet->payload[6]);
    if (id.matches(self_id)) {
      return;
    }
    putNeighbour(id, rtc_clock.getCurrentTime(), packet->getSNR());
  }
}

void MyMesh::sendNodeDiscoverReq() {
  uint8_t data[10];
  data[0] = CTL_TYPE_NODE_DISCOVER_REQ; // prefix_only=0
  data[1] = (1 << ADV_TYPE_REPEATER);
  getRNG()->random(&data[2], 4); // tag
  memcpy(&pending_discover_tag, &data[2], 4);
  pending_discover_until = futureMillis(60000);
  uint32_t since = 0;
  memcpy(&data[6], &since, 4);

  auto pkt = createControlData(data, sizeof(data));
  if (pkt) {
    sendZeroHop(pkt);
  }
}

MyMesh::MyMesh(mesh::MainBoard &board, mesh::Radio &radio, mesh::MillisecondClock &ms, mesh::RNG &rng,
               mesh::RTCClock &rtc, mesh::MeshTables &tables)
    : mesh::Mesh(radio, ms, rng, rtc, *new StaticPoolPacketManager(
#if defined(STM32_PLATFORM) && defined(MESHCORE_AUTH_FLOOD)
          12  // 64 KiB SRAM shared with LittleFS caches, packet buffers and the stack
#else
          32
#endif
          ), tables),
      region_map(key_store), temp_map(key_store),
      _cli(board, rtc, sensors, region_map, acl, &_prefs, this),
      telemetry(MAX_PACKET_PAYLOAD - 4),
      discover_limiter(4, 120),  // max 4 every 2 minutes
      anon_limiter(4, 180)   // max 4 every 3 minutes
#if defined(WITH_RS232_BRIDGE)
      , bridge(&_prefs, WITH_RS232_BRIDGE, _mgr, &rtc)
#endif
#if defined(WITH_ESPNOW_BRIDGE)
      , bridge(&_prefs, _mgr, &rtc)
#endif
{
  last_millis = 0;
  uptime_millis = 0;
  next_local_advert = next_flood_advert = 0;
  set_radio_at = revert_radio_at = 0;
  region_load_active = false;
  recv_pkt_region = NULL;

#if MAX_NEIGHBOURS
  memset(neighbours, 0, sizeof(neighbours));
#endif

  // defaults
  _prefs.airtime_factor = 1.0;
  _prefs.rx_delay_base = 0.0f;   // turn off by default, was 10.0;
  _prefs.tx_delay_factor = 0.5f; // was 0.25f
  _prefs.direct_tx_delay_factor = 0.3f; // was 0.2
  StrHelper::strncpy(_prefs.node_name, ADVERT_NAME, sizeof(_prefs.node_name));
  _prefs.node_lat = ADVERT_LAT;
  _prefs.node_lon = ADVERT_LON;
  _prefs.freq = LORA_FREQ;
  _prefs.sf = LORA_SF;
  _prefs.bw = LORA_BW;
  _prefs.cr = LORA_CR;
  _prefs.tx_power_dbm = LORA_TX_POWER;
  _prefs.advert_interval = 1;        // default to 2 minutes for NEW installs
  _prefs.flood_advert_interval = 47; // 47 hours
  _prefs.flood_max = 64;
  _prefs.flood_max_unscoped = 64;
  _prefs.flood_max_advert = 8;
  _prefs.interference_threshold = 0; // disabled
  _prefs.cad_enabled = 0;            // hardware CAD before TX (off by default; 'set cad on')
  _prefs.loop_detect = LOOP_DETECT_MINIMAL;

  // bridge defaults
  _prefs.bridge_enabled = 1;    // enabled
  _prefs.bridge_delay   = 500;  // milliseconds
  _prefs.bridge_pkt_src = 0;    // logTx
  _prefs.bridge_baud = 115200;  // baud rate
  _prefs.bridge_channel = 1;    // channel 1

  StrHelper::strncpy(_prefs.bridge_secret, "LVSITANOS", sizeof(_prefs.bridge_secret));

  // GPS defaults
  _prefs.gps_enabled = 0;
  _prefs.gps_interval = 0;
  _prefs.advert_loc_policy = ADVERT_LOC_PREFS;

  _prefs.adc_multiplier = 0.0f; // 0.0f means use default board multiplier

#if defined(USE_SX1262) || defined(USE_SX1268)
#ifdef SX126X_RX_BOOSTED_GAIN
  _prefs.rx_boosted_gain = SX126X_RX_BOOSTED_GAIN;
#else
  _prefs.rx_boosted_gain = 1; // enabled by default;
#endif
#endif
  _prefs.radio_fem_rxgain = 1;
  _prefs.radio_fem_txgain = 0;

  pending_discover_tag = 0;
  pending_discover_until = 0;

  memset(default_scope.key, 0, sizeof(default_scope.key));
}

void MyMesh::begin(FILESYSTEM *fs) {
  mesh::Mesh::begin();
  _fs = fs;
  // load persisted prefs
  _cli.loadPrefs(_fs);
  repairRepeaterPrefs();
  _filter_prefs.begin(_fs);
  acl.begin(_fs, self_id);
  _rules.begin(_fs, self_id);
#ifdef MESHCORE_AUTH_FLOOD
  _auth.begin(_fs,self_id);
#endif
#ifdef MESHCORE_PROTECTED_GATEWAY
  _gateway.begin(_fs, self_id);
#endif
  _probation.begin(_rules.probationState(), uptime_millis);
#ifndef HARDENED_NO_ADMIN_ROOM
  _room_identity_loaded = _rules.loadRoomIdentity(_room_identity)
                       && _room_identity.pub_key[0] != self_id.pub_key[0];
#endif
  // TODO: key_store.begin();
  region_map.load(_fs);

  // establish default-scope
  {
    RegionEntry* r = region_map.getDefaultRegion();
    if (r) {
      region_map.getTransportKeysFor(*r, &default_scope, 1);
    } else {
#ifdef DEFAULT_FLOOD_SCOPE_NAME
      r = region_map.findByName(DEFAULT_FLOOD_SCOPE_NAME);
      if (r == NULL) {
        r = region_map.putRegion(DEFAULT_FLOOD_SCOPE_NAME, 0);  // auto-create the default scope region
        if (r) { r->flags = 0; }   // Allow-flood
      }
      if (r) {
        region_map.setDefaultRegion(r);
        region_map.getTransportKeysFor(*r, &default_scope, 1);
      }
#endif
    }
  }

#if defined(WITH_BRIDGE)
  if (_prefs.bridge_enabled) {
    bridge.begin();
  }
#endif

  radio_driver.setParams(_prefs.freq, _prefs.bw, _prefs.sf, _prefs.cr);
  radio_driver.setTxPower(_prefs.tx_power_dbm);

  radio_driver.setRxBoostedGainMode(_prefs.rx_boosted_gain);
  MESH_DEBUG_PRINTLN("RX Boosted Gain Mode: %s",
                     radio_driver.getRxBoostedGainMode() ? "Enabled" : "Disabled");

  board.attachDynamicPrefs(_prefs.getCustom());

  updateAdvertTimer();
  updateFloodAdvertTimer();

  board.setAdcMultiplier(_prefs.adc_multiplier);

#if ENV_INCLUDE_GPS == 1
  applyGpsPrefs();
#endif
}

void MyMesh::sendFloodScoped(const TransportKey& scope, mesh::Packet* pkt, uint32_t delay_millis, uint8_t path_hash_size) {
  if (scope.isNull()) {
    sendFlood(pkt, delay_millis, path_hash_size);
  } else {
    uint16_t codes[2];
    codes[0] = scope.calcTransportCode(pkt);
    codes[1] = 0;  // REVISIT: set to 'home' Region, for sender/return region?
    sendFlood(pkt, codes, delay_millis, path_hash_size);
  }
}

void MyMesh::applyTempRadioParams(float freq, float bw, uint8_t sf, uint8_t cr, int timeout_mins) {
  set_radio_at = futureMillis(2000); // give CLI reply some time to be sent back, before applying temp radio params
  pending_freq = freq;
  pending_bw = bw;
  pending_sf = sf;
  pending_cr = cr;

  revert_radio_at = futureMillis(2000 + timeout_mins * 60 * 1000); // schedule when to revert radio params
}

bool MyMesh::formatFileSystem() {
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  return InternalFS.format();
#elif defined(RP2040_PLATFORM)
  return LittleFS.format();
#elif defined(ESP32)
  return SPIFFS.format();
#else
#error "need to implement file system erase"
  return false;
#endif
}

void MyMesh::sendSelfAdvertisement(int delay_millis, bool flood) {
  mesh::Packet *pkt = createSelfAdvert();
  if (pkt) {
    if (flood) {
      sendFloodScoped(default_scope, pkt, delay_millis, _prefs.path_hash_mode + 1);
    } else {
      sendZeroHop(pkt, delay_millis);
    }
  } else {
    MESH_DEBUG_PRINTLN("ERROR: unable to create advertisement packet!");
  }
}

void MyMesh::updateAdvertTimer() {
  if (_prefs.advert_interval > 0) { // schedule local advert timer
    next_local_advert = futureMillis(((uint32_t)_prefs.advert_interval) * 2 * 60 * 1000);
  } else {
    next_local_advert = 0; // stop the timer
  }
}

void MyMesh::updateFloodAdvertTimer() {
  if (_prefs.flood_advert_interval > 0) { // schedule flood advert timer
    next_flood_advert = futureMillis(((uint32_t)_prefs.flood_advert_interval) * 60 * 60 * 1000);
  } else {
    next_flood_advert = 0; // stop the timer
  }
}

void MyMesh::setTxPower(int8_t power_dbm) {
  radio_driver.setTxPower(power_dbm);
}

bool MyMesh::setRxBoostedGain(bool enable) {
  return radio_driver.setRxBoostedGainMode(enable);
}

#if defined(USE_LR2021)
bool MyMesh::configSideDetectors(const uint8_t sideDetSFs[], uint8_t num, float bw) {
  return radio_driver.configSideDetectors(sideDetSFs, num, bw);
}
#endif

void MyMesh::formatNeighborsReply(char *reply) {
  char *dp = reply;

#if MAX_NEIGHBOURS
  // create copy of neighbours list, skipping empty entries so we can sort it separately from main list
  int16_t neighbours_count = 0;
  NeighbourInfo* sorted_neighbours[MAX_NEIGHBOURS];
  for (int i = 0; i < MAX_NEIGHBOURS; i++) {
    auto neighbour = &neighbours[i];
    if (neighbour->heard_timestamp > 0) {
      sorted_neighbours[neighbours_count] = neighbour;
      neighbours_count++;
    }
  }

  // sort neighbours newest to oldest
  std::sort(sorted_neighbours, sorted_neighbours + neighbours_count, [](const NeighbourInfo* a, const NeighbourInfo* b) {
    return a->heard_timestamp > b->heard_timestamp; // desc
  });

  for (int i = 0; i < neighbours_count && dp - reply < 134; i++) {
    NeighbourInfo *neighbour = sorted_neighbours[i];

    // add new line if not first item
    if (i > 0) *dp++ = '\n';

    char hex[10];
    // get 4 bytes of neighbour id as hex
    mesh::Utils::toHex(hex, neighbour->id.pub_key, 4);

    // add next neighbour
    uint32_t secs_ago = getRTCClock()->getCurrentTime() - neighbour->heard_timestamp;
    sprintf(dp, "%s:%d:%d", hex, secs_ago, neighbour->snr);
    while (*dp)
      dp++; // find end of string
  }
#endif
  if (dp == reply) { // no neighbours, need empty response
    strcpy(dp, "-none-");
    dp += 6;
  }
  *dp = 0; // null terminator
}

void MyMesh::removeNeighbor(const uint8_t *pubkey, int key_len) {
#if MAX_NEIGHBOURS
  for (int i = 0; i < MAX_NEIGHBOURS; i++) {
    NeighbourInfo *neighbour = &neighbours[i];
    if (memcmp(neighbour->id.pub_key, pubkey, key_len) == 0) {
      neighbours[i] = NeighbourInfo(); // clear neighbour entry
    }
  }
#endif
}

void MyMesh::startRegionsLoad() {
  temp_map.resetFrom(region_map);   // rebuild regions in a temp instance
  memset(load_stack, 0, sizeof(load_stack));
  load_stack[0] = &temp_map.getWildcard();
  region_load_active = true;
}

bool MyMesh::saveRegions() {
  return region_map.save(_fs);
}

void MyMesh::onDefaultRegionChanged(const RegionEntry* r) {
  if (r) {
    region_map.getTransportKeysFor(*r, &default_scope, 1);
  } else {
    memset(default_scope.key, 0, sizeof(default_scope.key));
  }
}

void MyMesh::formatStatsReply(char *reply) {
  StatsFormatHelper::formatCoreStats(reply, board, *_ms, _err_flags, _mgr);
}

void MyMesh::formatRadioStatsReply(char *reply) {
  StatsFormatHelper::formatRadioStats(reply, _radio, radio_driver, getTotalAirTime(), getReceiveAirTime());
}

void MyMesh::formatPacketStatsReply(char *reply) {
  StatsFormatHelper::formatPacketStats(reply, radio_driver, getNumSentFlood(), getNumSentDirect(),
                                       getNumRecvFlood(), getNumRecvDirect());
}

void MyMesh::saveIdentity(const mesh::LocalIdentity &new_id) {
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  IdentityStore store(*_fs, "");
#elif defined(ESP32)
  IdentityStore store(*_fs, "/identity");
#elif defined(RP2040_PLATFORM)
  IdentityStore store(*_fs, "/identity");
#else
#error "need to define saveIdentity()"
#endif
  store.save("_main", new_id);
}

void MyMesh::clearStats() {
  radio_driver.resetStats();
  resetStats();
  ((SimpleMeshTables *)getTables())->resetStats();
}

bool MyMesh::repairRepeaterPrefs() {
  bool changed = savemesh::repair(_prefs);
  if (changed && !_cli.savePrefs(_fs)) {
    MESH_DEBUG_PRINTLN("Unable to save repaired repeater preferences");
  }
  return changed;
}

bool MyMesh::handleProtectedPrefsCommand(uint32_t sender_timestamp, char* command, char* reply) {
  const char* arg;
  uint16_t value;

  if (matchCommand(command, "set path.hash.mode", &arg)) {
    if (!parseUnsigned(arg, &value) || !savemesh::isPathHashModeAllowed(value)) {
      strcpy(reply, "Error: path.hash.mode must be 1 or 2");
    } else {
      _cli.handleCommand(sender_timestamp, command, reply);
    }
    return true;
  }
  if (matchCommand(command, "set multi.acks", &arg)) {
    if (!parseUnsigned(arg, &value) || !savemesh::isMultiAcksAllowed(value)) {
      strcpy(reply, "Error: multi.acks must be 1");
    } else {
      _cli.handleCommand(sender_timestamp, command, reply);
    }
    return true;
  }
  if (matchCommand(command, "set loop.detect", &arg)) {
    if (!matchesValue(arg, "minimal") && !matchesValue(arg, "moderate")
        && !matchesValue(arg, "strict")) {
      strcpy(reply, "Error: loop.detect must be minimal, moderate or strict");
    } else {
      _cli.handleCommand(sender_timestamp, command, reply);
    }
    return true;
  }
  if (matchCommand(command, "set advert.interval", &arg)) {
    if (!parseUnsigned(arg, &value) || !savemesh::isAdvertIntervalAllowed(value)) {
      strcpy(reply, "Error: advert.interval must be 0");
    } else {
      _cli.handleCommand(sender_timestamp, command, reply);
    }
    return true;
  }
  if (matchCommand(command, "set flood.advert.interval", &arg)) {
    if (!parseUnsigned(arg, &value) || !savemesh::isFloodAdvertIntervalAllowed(value)) {
      strcpy(reply, "Error: flood.advert.interval must be 0 or 47-168 hours");
    } else {
      _cli.handleCommand(sender_timestamp, command, reply);
    }
    return true;
  }
  return false;
}

void MyMesh::handleFilterCommand(const char* name, const char* arg, uint8_t& setting, char* reply) {
  while (*arg == ' ') arg++;
  if (*arg == 0) {
    sprintf(reply, "> filter %s %s", name, setting ? "on" : "off");
    return;
  }

  uint8_t value;
  if (!savemesh::parseOnOff(arg, &value)) {
    strcpy(reply, "Error, must be: on or off");
    return;
  }

  if (setting == value) {
    sprintf(reply, "OK - filter %s %s", name, value ? "on" : "off");
    return;
  }

  uint8_t previous = setting;
  setting = value;
  if (_filter_prefs.save(_fs)) {
    sprintf(reply, "OK - filter %s %s", name, value ? "on" : "off");
  } else {
    setting = previous;  // keep RAM and flash in agreement
    strcpy(reply, "Error - could not save filter settings");
  }
}

void MyMesh::handleCommand(uint32_t sender_timestamp, char *command, char *reply,
                           const ClientInfo* client, bool ethernet, bool physical) {
#ifdef MESHCORE_PROTECTED_GATEWAY
  if (!ethernet && strncmp(command, "gw ", 3) == 0) {
    if (client && !client->isAdmin()) strcpy(reply, "Err - admin required");
    else if (!client && sender_timestamp == 0 && strcmp(command + 3, "recover") == 0) {
      GatewayState safe{};
      safe.armed = 1;
      ++_gatewayEpoch;
      strcpy(reply, _gateway.recover(self_id, safe) ? "OK - enroll fresh bindings" : "Err - gateway storage");
    } else gatewayCommand(command + 3, reply);
    return;
  }
#endif

#ifdef MESHCORE_PUBLIC_PILOT
  if (!ethernet && !client && sender_timestamp == 0 && pilotCommand(command, reply)) return;
#endif
  if (ethernet) {
    while (*command == ' ') ++command;
    if (matchesValue(command, "ver") || matchesValue(command, "board")) {
      _cli.handleCommand(sender_timestamp, command, reply);
    } else {
      strcpy(reply, "Err - use USB or authenticated mesh CLI");
    }
    return;
  }

  if (region_load_active && (!client || client->isAdmin())) {
    if (StrHelper::isBlank(command)) {  // empty/blank line, signal to terminate 'load' operation
      region_map = temp_map;  // copy over the temp instance as new current map
      region_load_active = false;

      sprintf(reply, "OK - loaded %d regions", region_map.getCount());
    } else {
      char *np = command;
      while (*np == ' ') np++;   // skip indent
      int indent = np - command;

      char *ep = np;
      while (RegionMap::is_name_char(*ep)) ep++;
      if (*ep) { *ep++ = 0; }  // set null terminator for end of name

      while (*ep && *ep != 'F') ep++;  // look for (optional) flags

      if (indent > 0 && indent < 8 && strlen(np) > 0) {
        auto parent = load_stack[indent - 1];
        if (parent) {
          auto old = region_map.findByName(np);
          auto nw = temp_map.putRegion(np, parent->id, old ? old->id : 0);  // carry-over the current ID (if name already exists)
          if (nw) {
            nw->flags = old ? old->flags : (*ep == 'F' ? 0 : REGION_DENY_FLOOD);   // carry-over flags from curr

            load_stack[indent] = nw;  // keep pointers to parent regions, to resolve parent_id's
          }
        }
      }
      reply[0] = 0;
    }
    return;
  }

  while (*command == ' ') command++; // skip leading spaces

  if (strlen(command) > 4 && command[2] == '|') { // optional prefix (for companion radio CLI)
    memcpy(reply, command, 3);                    // reflect the prefix back
    reply += 3;
    command += 3;
  }

#ifdef MESHCORE_AUTH_FLOOD
  if (!strncmp(command,"auth ",5)) {
    if (!physical && (!client || !client->isAdmin())) { strcpy(reply,"Err - admin required"); return; }
    TransportKey key;
    const bool wasEnabled = _auth.config().enabled;
    _auth.command(command+5,reply,self_id,'R',_rules.modeName(),authReady(key),_rules.enrollmentFrozen(),physical,
        [this](const mesh::f1::Member& m) { return authGrant(m); },
        [this](const char* name) { TransportKey k; return authScope(name,k); });
#ifdef MESHCORE_HOP
    if (!strncmp(command + 5, "hop ", 4) && !strcmp(reply, "OK")) {
      _hop.reset();
      clearOutboundQueue();
    }
#endif
    if (!wasEnabled && _auth.config().enabled && _rules.strictTransit()) clearOutboundQueue();
    return;
  }
#endif
  const char* args;
#ifndef HARDENED_NO_ADMIN_ROOM
  if ((!client || client->isAdmin()) && handleAdminRoomCommand(command, reply, !client)) return;
#else
  if ((!client || client->isAdmin()) && matchesValue(command, "get admin.enabled")) {
    strcpy(reply, "off");
    return;
  }
#endif
  if ((!client || client->isAdmin()) && matchCommand(command, "neighbours", &args)) {
#ifndef HARDENED_NO_PRIVATE_NOTICES
    handleNeighbourCommand(args, reply, !client);
#else
    strcpy(reply, "Err - private notices unavailable in this build");
#endif
    return;
  }
  if (matchCommand(command, "rules", &args)) {
    const char* device;
    if (matchCommand(args, "device", &device)) {
      describeDevice(device, reply);
      return;
    }
#if defined(NRF52_PLATFORM)
    if (matchesValue(args, "storage")) {
      if (client) strcpy(reply, "Err - use USB for policy storage");
      else _rules.handleRecoveryCommand(args, reply);
      return;
    }
#endif
    const char* recovery_arg;
    if (matchesValue(args, "recovery") || matchesValue(args, "resume") || matchCommand(args, "recover", &recovery_arg)) {
      if (client) strcpy(reply, "Err - use USB for policy recovery");
      else {
        _rules.handleRecoveryCommand(args, reply);
        if (strncmp(reply, "OK", 2) == 0 && matchCommand(args, "recover", &recovery_arg)) {
          _checkpoint_transfer = CheckpointTransfer::Idle;
          for (auto& session : _policy_peers) session.reset();
          _peer_epoch = 0;
          _peer_nonce_counter = 0;
          _next_peer_epoch_attempt = 0;
          _onboarding_review_revision = 0;
          clearPeerOnboarding();
          _probation.begin(_rules.probationState(), uptime_millis);
          _rules.restartFreezeTimer(uptime_millis);
        }
      }
      return;
    }
    const char* work;
    if (matchCommand(args, "work", &work)) {
      if (!*work) {
        snprintf(reply, 150, "frame=%lu delayed=%lu invalid-advert=%lu cached-advert=%lu",
                 static_cast<unsigned long>(_frame_drops), static_cast<unsigned long>(_delayed_drops),
                 static_cast<unsigned long>(_invalid_adverts), static_cast<unsigned long>(_cached_adverts));
      } else {
        const receive_work::Budget* budget = nullptr;
        if (matchesValue(work, "advert")) budget = &_advert_work;
        else if (matchesValue(work, "anonymous")) budget = &_anonymous_work;
        else if (matchesValue(work, "sync")) budget = &_sync_work;
        else if (matchesValue(work, "room")) budget = &_room_work;
        if (budget) {
          snprintf(reply, 150, "attempts=%lu dropped=%lu", static_cast<unsigned long>(budget->attempts),
                   static_cast<unsigned long>(budget->drops));
        } else {
          strcpy(reply, "Err - use rules work [advert|anonymous|sync|room]");
        }
      }
      return;
    }
    const char* category;
    if (matchCommand(args, "drops", &category)) {
      if (!*category) {
        uint32_t airtimeDrops = 0;
        uint32_t queueDrops = 0;
        for (const auto& stats : _forwarding_stats) {
          airtimeDrops += stats.airtimeDrops;
          queueDrops += stats.queueDrops;
        }
        snprintf(reply, 150, "filter=%lu identity=%lu rate=%lu airtime=%lu queue=%lu probation=%lu locked=%lu",
                 static_cast<unsigned long>(_filter_drops), static_cast<unsigned long>(_identity_drops),
                 static_cast<unsigned long>(_rate_drops), static_cast<unsigned long>(airtimeDrops),
                 static_cast<unsigned long>(queueDrops), static_cast<unsigned long>(_probation_drops),
                 static_cast<unsigned long>(_locked_drops));
        return;
      }
      for (unsigned index = 0; index < forward_traffic::CategoryCount; ++index) {
        if (!matchesValue(category, forward_traffic::CategoryNames[index])) continue;
        const auto& stats = _forwarding_stats[index];
        snprintf(reply, 150, "%s airtime=%lu queue=%lu admitted-ms=%lu", forward_traffic::CategoryNames[index],
                 static_cast<unsigned long>(stats.airtimeDrops), static_cast<unsigned long>(stats.queueDrops),
                 static_cast<unsigned long>(stats.admittedAirtimeMs));
        return;
      }
      strcpy(reply, "Err - unknown category; see rules traffic");
      return;
    }
    bool can_write = !client || client->isAdmin();
#ifdef MESHCORE_HOP
    const char* modeArg;
    if (_auth.store.hopMode() && matchCommand(args, "mode", &modeArg) && *modeArg) {
      strcpy(reply, "Err - use auth hop off before changing policy mode");
      return;
    }
#endif
    if (handleSyncCommand(args, reply, !client, can_write)) return;
    bool sync_requested = false;
    const auto previousMode = _rules.mode();
    const auto previousSubnetRevision = _rules.subnetModeRevision();
    _rules.handleCommand(args, reply, self_id, client ? &client->id : nullptr,
                         sender_timestamp, *getRNG(), can_write, can_write, sync_requested, uptime_millis);
    if (_rules.strictTransit() && previousMode != _rules.mode()) {
      clearOutboundQueue();
    }
    if (_rules.subnetModeRevision() != previousSubnetRevision) queueSubnetMode();
    if (sync_requested) queuePolicySync();
    return;
  }
  if (client && !client->isAdmin()) {
    strcpy(reply, "Err - admin permission required");
    return;
  }

  if (matchCommand(command, "log", &args)) {
    if (matchesValue(args, "erase") && !client) {
      eraseLogFile();
      strcpy(reply, _fs->exists(PACKET_LOG_FILE) ? "Err - legacy log could not be erased" : "OK - no legacy log");
    } else if (matchesValue(args, "stop")) {
      strcpy(reply, "OK - packet logging disabled");
    } else {
      strcpy(reply, "Err - packet logging disabled; use rules work");
    }
    return;
  }

  if (matchCommand(command, "password", &args)) {
    if (strlen(args) >= sizeof(_prefs.password)) {
      strcpy(reply, "Err - password too long");
      return;
    }
    char previous[sizeof(_prefs.password)];
    memcpy(previous, _prefs.password, sizeof(previous));
    StrHelper::strncpy(_prefs.password, args, sizeof(_prefs.password));
    if (!_cli.savePrefs(_fs)) {
      memcpy(_prefs.password, previous, sizeof(previous));
      strcpy(reply, "Err - password write failed");
      return;
    }
    strcpy(reply, *args ? "OK - password saved" : "OK - password enrollment disabled");
    return;
  }

  if (handleProtectedPrefsCommand(sender_timestamp, command, reply)) return;

  // handle ACL related commands
  if (memcmp(command, "setperm ", 8) == 0) {   // format:  setperm {pubkey-hex} {permissions-int8}
    char* hex = &command[8];
    while (*hex == ' ') ++hex;
    char* separator = strchr(hex, ' ');
    if (!separator) {
      strcpy(reply, "Err - bad params");
      return;
    }
    *separator++ = 0;
    while (*separator == ' ') ++separator;

    uint16_t permissions;
    if (!parseUnsigned(separator, &permissions) || permissions > UINT8_MAX) {
      strcpy(reply, "Err - invalid permissions");
      return;
    }

    size_t hex_len = strlen(hex);
    size_t key_len = hex_len / 2;
    uint8_t pubkey[PUB_KEY_SIZE];
    if (hex_len == 0 || hex_len % 2 != 0 || key_len > PUB_KEY_SIZE
        || !savemesh::isHex(hex, hex_len) || !mesh::Utils::fromHex(pubkey, key_len, hex)) {
      strcpy(reply, "Err - bad pubkey");
      return;
    }
    if (key_len < PUB_KEY_SIZE && (permissions & PERM_ACL_ROLE_MASK) == PERM_ACL_GUEST) {
      unsigned matches = 0;
      for (int i = 0; i < acl.getNumClients(); ++i) {
        if (memcmp(acl.getClientByIdx(i)->id.pub_key, pubkey, key_len) == 0) ++matches;
      }
      if (matches > 1) {
        strcpy(reply, "Err - ambiguous key prefix");
        return;
      }
    }
    if (!acl.updatePermissions(self_id, pubkey, key_len, static_cast<uint8_t>(permissions))) {
      strcpy(reply, "Err - ACL update failed");
      return;
    }
    strcpy(reply, "OK");
  } else if (sender_timestamp == 0 && strcmp(command, "get acl") == 0) {
    Serial.println("ACL:");
    if (acl.needsRecovery()) Serial.println("ACL recovery required. Enroll a trusted key over USB.");
    for (int i = 0; i < acl.getNumClients(); i++) {
      auto c = acl.getClientByIdx(i);
      if (c->permissions == 0) continue;  // skip deleted (or guest) entries

      Serial.printf("%02X ", c->permissions);
      mesh::Utils::printHex(Serial, c->id.pub_key, PUB_KEY_SIZE);
      Serial.printf("\n");
    }
    reply[0] = 0;
  } else if (memcmp(command, "filter", 6) == 0 && StrHelper::isBlank(&command[6])) {
    sprintf(reply, "> 1byte %s, data %s, public %s",
            _filter_prefs.filter_1byte ? "on" : "off",
            _filter_prefs.filter_data ? "on" : "off",
            _filter_prefs.filter_public ? "on" : "off");
  } else if (memcmp(command, "filter 1byte", 12) == 0 && (command[12] == 0 || command[12] == ' ')) {
    handleFilterCommand("1byte", &command[12], _filter_prefs.filter_1byte, reply);
  } else if (memcmp(command, "filter data", 11) == 0 && (command[11] == 0 || command[11] == ' ')) {
    handleFilterCommand("data", &command[11], _filter_prefs.filter_data, reply);
  } else if (memcmp(command, "filter public", 13) == 0 && (command[13] == 0 || command[13] == ' ')) {
    handleFilterCommand("public", &command[13], _filter_prefs.filter_public, reply);
  } else if (memcmp(command, "discover.neighbors", 18) == 0) {
    const char* sub = command + 18;
    while (*sub == ' ') sub++;
    if (*sub != 0) {
      strcpy(reply, "Err - discover.neighbors has no options");
    } else {
      sendNodeDiscoverReq();
      strcpy(reply, "OK - Discover sent");
    }
  } else{
    _cli.handleCommand(sender_timestamp, command, reply);  // common CLI commands
  }
}

void MyMesh::clearOutboundQueue() {
  while (_mgr->getOutboundTotal()) {
    auto* p = _mgr->removeOutboundByIdx(0);
#ifdef MESHCORE_AUTH_FLOOD
    authFinished(p, false);
#endif
    releasePacket(p);
  }
}

void MyMesh::loop() {
#ifdef WITH_BRIDGE
  bridge.loop();
#endif

  mesh::Mesh::loop();
#ifdef MESHCORE_HOP
  _recovery.tick(millis());
  if (_auth.store.hopMode() && !_hop.initialized()) hopReady();
  if (_hop.tx.waiting() && hopReady())
    _hop.pump(*_mgr, self_id, futureMillis(0), forward_traffic::ReservedFreePackets,
              forward_traffic::MaxQueuedPerCategory);
#endif
#ifndef HARDENED_NO_PRIVATE_NOTICES
  sendNeighbourNotice();
#endif
  servicePolicyPeers();
  sendPeerOnboarding();
  sendSubnetMode();
  sendSubnetStatus();
  sendCheckpointPacket();
  sendPolicyUpdate();

  if (next_flood_advert && millisHasNowPassed(next_flood_advert)) {
    mesh::Packet *pkt = createSelfAdvert();
    uint32_t delay_millis = 0;
    if (pkt) sendFloodScoped(default_scope, pkt, delay_millis, _prefs.path_hash_mode + 1);

    updateFloodAdvertTimer(); // schedule next flood advert
    updateAdvertTimer();      // also schedule local advert (so they don't overlap)
  } else if (next_local_advert && millisHasNowPassed(next_local_advert)) {
    mesh::Packet *pkt = createSelfAdvert();
    if (pkt) sendZeroHop(pkt);

    updateAdvertTimer(); // schedule next local advert
  }

  if (set_radio_at && millisHasNowPassed(set_radio_at)) { // apply pending (temporary) radio params
    set_radio_at = 0;                                     // clear timer
    radio_driver.setParams(pending_freq, pending_bw, pending_sf, pending_cr);
    MESH_DEBUG_PRINTLN("Temp radio params");
  }

  if (revert_radio_at && millisHasNowPassed(revert_radio_at)) { // revert radio params to orig
    revert_radio_at = 0;                                        // clear timer
    radio_driver.setParams(_prefs.freq, _prefs.bw, _prefs.sf, _prefs.cr);
    MESH_DEBUG_PRINTLN("Radio params restored");
  }

  // update uptime
  uint32_t now = millis();
  uptime_millis += now - last_millis;
  last_millis = now;
  _rules.advanceFreeze(uptime_millis);
  if (_rules.forwardingAllowed()) {
    _probation.checkpoint(uptime_millis, [this](const probation::Snapshot& state) {
      return _rules.saveProbation(state);
    });
  }
}

// To check if there is pending work
bool MyMesh::hasPendingWork() const {
#if defined(WITH_BRIDGE)
  if (bridge.isRunning()) return true;  // bridge needs WiFi radio, can't sleep
#endif
  return _mgr->getOutboundTotal() > 0;
}

#ifdef MESHCORE_PROTECTED_GATEWAY
namespace gw = mesh::protected_gateway;

bool MyMesh::gatewayStrict() const {
  return _rules.mode() == RuleStore::Protected
      && (_gateway.state().armed || !_gateway.healthy(self_id));
}

bool MyMesh::gatewayScope(const char* name, TransportKey& key) {
  key = {};
  if (strcmp(name, "*") == 0) return !(region_map.getWildcard().flags & REGION_DENY_FLOOD);
  auto* region = name[0] == '#' ? region_map.findByName(name) : nullptr;
  return region && !(region->flags & REGION_DENY_FLOOD)
      && region_map.getTransportKeysFor(*region, &key, 1) == 1 && !key.isNull();
}

const RuleStore::Rule* MyMesh::gatewayRule(const GatewayBinding& binding) const {
  if (mesh::Utils::isZeroes(binding.generation, sizeof binding.generation)) return nullptr;
  return _rules.activeLocalClientAllow(binding.id);
}

void MyMesh::gatewayCommand(const char* args, char* reply) {
  auto next = _gateway.state();
  const bool healthy = _gateway.healthy(self_id);
  if (strcmp(args, "status") == 0) {
    unsigned count = 0;
    for (const auto& binding : next.bindings) if (gatewayRule(binding)) ++count;
    snprintf(reply, 125, "%s armed=%u active=%u scope=%.31s binds=%u fs=%s", _rules.modeName(),
             next.armed, healthy && next.armed && gatewayStrict(), next.scope, count,
             healthy ? "ok" : "recover");
    return;
  }
  if (strcmp(args, "stats") == 0) {
    snprintf(reply, 125, "in=%lu verified=%lu queued=%lu tx=%lu", (unsigned long)_gatewayIngress,
             (unsigned long)_gatewayVerified, (unsigned long)_gatewayQueued, (unsigned long)_gatewayTx);
    return;
  }
  strcpy(reply, "Err - invalid gateway command");
  if (!healthy) {
    strcpy(reply, "Err - gateway storage recovery required");
    return;
  }
  if (strcmp(args, "off") == 0) next.armed = 0;
  else if (strcmp(args, "on") == 0) {
    TransportKey key;
    if (!gatewayScope(next.scope, key)) return;
    next.armed = 1;
  } else if (strncmp(args, "scope ", 6) == 0) {
    TransportKey key;
    if (strlen(args + 6) >= sizeof next.scope || !gatewayScope(args + 6, key)) return;
    strcpy(next.scope, args + 6);
  } else {
    const bool rotate = strncmp(args, "rotate ", 7) == 0;
    if (!rotate && strncmp(args, "bind ", 5) != 0) return;
    uint8_t id[RuleStore::IdSize];
    if (!gw::decodeHex(args + (rotate ? 7 : 5), id, sizeof id)) return;
    const auto* rule = _rules.activeLocalClientAllow(id);
    if (!rule || _rules.decide(RuleStore::Client, rule->subject_key) != RuleStore::Allowed) return;
    GatewayBinding* existing = nullptr;
    GatewayBinding* free = nullptr;
    for (auto& binding : next.bindings) {
      auto* bound = gatewayRule(binding);
      if (!bound) {
        if (!free) free = &binding;
      } else if (memcmp(binding.id, id, sizeof id) == 0) {
        if (existing) return;
        existing = &binding;
      } else if (memcmp(bound->subject_key, rule->subject_key, PUB_KEY_SIZE) == 0) return;
    }
    if (existing && !rotate) {
      mesh::Utils::toHex(reply, existing->generation, sizeof existing->generation);
      return;
    }
    if (_rules.enrollmentFrozen() || !(existing || free)) return;
    auto* entry = existing ? existing : free;
    GatewayBinding replacement{};
    memcpy(replacement.id, id, sizeof id);
    getRNG()->random(replacement.generation, sizeof replacement.generation);
    if (mesh::Utils::isZeroes(replacement.generation, sizeof replacement.generation)) return;
    uint8_t ref[4];
    gw::reference(ref, mesh::Identity(rule->subject_key), self_id, replacement.generation);
    for (auto& binding : next.bindings) {
      if (memcmp(binding.generation, replacement.generation, sizeof replacement.generation) == 0) return;
      const auto* bound = gatewayRule(binding);
      if (!bound) continue;
      uint8_t other[4];
      gw::reference(other, mesh::Identity(bound->subject_key), self_id, binding.generation);
      if (memcmp(other, ref, sizeof ref) == 0) return;
    }
    *entry = replacement;
    if (!_gateway.commit(next, self_id)) {
      strcpy(reply, "Err - gateway storage");
      return;
    }
    ++_gatewayEpoch;
    mesh::Utils::toHex(reply, replacement.generation, sizeof replacement.generation);
    return;
  }
  if (_gateway.commit(next, self_id)) {
    ++_gatewayEpoch;
    strcpy(reply, "OK");
  } else strcpy(reply, "Err - gateway storage");
}

void MyMesh::receiveGateway(mesh::Packet* packet) {
  if (!gatewayStrict() || !_gateway.healthy(self_id) || _prefs.disable_fwd || !_rules.transitAllowed()) return;
  ++_gatewayIngress;
  const auto& state = _gateway.state();
  TransportKey scope;
  if (!gatewayScope(state.scope, scope)) return;

  uint8_t wire[gw::MaxWire];
  if (packet->payload_len > sizeof wire - 2) return;
  wire[0] = packet->header;
  wire[1] = packet->path_len;
  memcpy(wire + 2, packet->payload, packet->payload_len);
  gw::FrameView frame;
  if (!frame.parse(wire, packet->payload_len + 2)) return;

  size_t selected = sizeof state.bindings / sizeof state.bindings[0];
  const RuleStore::Rule* author = nullptr;
  for (size_t i = 0; i < sizeof state.bindings / sizeof state.bindings[0]; ++i) {
    const auto& binding = state.bindings[i];
    auto* rule = gatewayRule(binding);
    if (!rule) continue;
    uint8_t ref[4];
    gw::reference(ref, mesh::Identity(rule->subject_key), self_id, binding.generation);
    if (memcmp(ref, frame.reference(), sizeof ref) == 0) {
      if (author) return;
      author = rule;
      selected = i;
    }
  }
  if (!author || frame.counter() <= state.bindings[selected].counter
      || _rules.decide(RuleStore::Client, author->subject_key) != RuleStore::Allowed
      || !_gatewayWork.admit(millis())) return;
  const auto header = scope.isNull() ? gw::UnscopedHeader : gw::ScopedHeader;
  if (!gw::verify(frame, mesh::Identity(author->subject_key), self_id,
                  state.bindings[selected].generation, scope.key, header)) return;
  ++_gatewayVerified;

  auto* out = obtainNewPacket();
  if (!out) return;
  if (!gw::prepareExport(*out, frame, header, _prefs.path_hash_mode + 1)) {
    releasePacket(out);
    return;
  }
  if (!scope.isNull()) out->transport_codes[0] = scope.calcTransportCode(out);
  if (mesh::isFloodHopLimitExceeded(out, _prefs.flood_max, _prefs.flood_max_unscoped, _prefs.flood_max_advert)
      || getTables()->wasSeen(out) || shouldDropByFilter(out) || shouldDropByRate(out, _radio_forward_budget)) {
    releasePacket(out);
    return;
  }
  gw::appendExportHop(*out, self_id);
  if (!admitForwardedPacket(out)) {
    releasePacket(out);
    return;
  }
  auto next = state;
  next.bindings[selected].counter = frame.counter();
  if (!_gateway.commit(next, self_id)) {
    releasePacket(out);
    return;
  }
  out->gateway_binding = selected + 1;
  out->gateway_revision = _rules.revision();
  out->gateway_epoch = _gatewayEpoch;
  getTables()->markSeen(out);
  ++_gatewayQueued;
  sendPacket(out, 1, getRetransmitDelay(out));
}

bool MyMesh::permitGatewayTransmit(const mesh::Packet& packet) {
  if (!packet.gateway_binding) return true;
  if (!gatewayStrict() || !_gateway.healthy(self_id) || _prefs.disable_fwd || !_rules.transitAllowed()
      || packet.gateway_revision != _rules.revision() || packet.gateway_epoch != _gatewayEpoch
      || shouldDropByFilter(&packet) || packet.getPathHashSize() != _prefs.path_hash_mode + 1) return false;
  TransportKey scope;
  if (!gatewayScope(_gateway.state().scope, scope)
      || packet.hasTransportCodes() == scope.isNull()
      || (!scope.isNull() && packet.transport_codes[0] != scope.calcTransportCode(&packet))) return false;
  auto initial = packet;
  initial.setPathHashCount(0);
  if (mesh::isFloodHopLimitExceeded(&initial, _prefs.flood_max, _prefs.flood_max_unscoped,
                                   _prefs.flood_max_advert)) return false;
  const auto* rule = gatewayRule(_gateway.state().bindings[packet.gateway_binding - 1]);
  return rule && _rules.decide(RuleStore::Client, rule->subject_key) == RuleStore::Allowed;
}
#endif

#ifdef MESHCORE_AUTH_FLOOD
#include "AuthFloodRelay.h"

bool MyMesh::authScope(const char* name, TransportKey& key) {
  key = {};
  if (!strcmp(name,"*")) return !(region_map.getWildcard().flags & REGION_DENY_FLOOD);
  auto* region = name[0]=='#' ? region_map.findByName(name) : nullptr;
  return region && !(region->flags & REGION_DENY_FLOOD)
      && region_map.getTransportKeysFor(*region,&key,1)==1 && !key.isNull();
}

bool MyMesh::authGrant(const mesh::f1::Member& m) const {
  return auth_relay::grant(_rules, self_id, m);
}

bool MyMesh::authReady(TransportKey& key) {
  return auth_relay::ready(_auth, _rules, self_id, !_prefs.disable_fwd)
      && authScope(_auth.config().scope, key) && _prefs.flood_max
      && (!key.isNull() || _prefs.flood_max_unscoped);
}

void MyMesh::receiveAuth(const mesh::Packet& p) {
  TransportKey key;
  if (!authReady(key)) { ++_auth.stats.denied; return; }
  auth_relay::forward(_auth, _rules, self_id, p, key,
      {_prefs.flood_max, _prefs.flood_max_unscoped, _prefs.flood_max_advert},
      *_mgr, *getTables(), _radio_forward_budget, millis(),
      [this](const mesh::Packet* inner) { return shouldDropByFilter(inner); },
      [&]() { return futureMillis(getRetransmitDelay(&p)); });
}

// The normal per-category bucket only holds two maximum frames. Debit each
// actual fragment at dispatch, allowing credit to refill before the third.
bool MyMesh::deferAuthTransmit(const mesh::Packet& p) {
  const auto category = forward_traffic::categoryFor(p.getPayloadType());
  const auto airtime = _radio->getEstAirtimeFor(p.getRawLength());
  const auto share = _rules.airtimeShare();
  if (share) {
    const auto refill = static_cast<unsigned>(10.0f * share / (1.0f + getAirtimeBudgetFactor()));
    if (!_forwarding_airtime[category].admit(millis(),airtime,_radio->getEstAirtimeFor(MAX_TRANS_UNIT),refill))
      return true;
  }
  _forwarding_stats[category].admittedAirtimeMs += airtime;
  return false;
}

bool MyMesh::permitAuthTransmit(const mesh::Packet& p) {
#ifdef MESHCORE_HOP
  if (p.header == mesh::hop::recovery::Header || p.auth_job == mesh::hop::recovery::Job) {
    mesh::hop::Scope scope;
    return recoveryScope(scope) && _recovery.permit(p, scope, self_id, _rules.revision(),
                                                    _auth.store.revision(), millis());
  }
  if (p.header == mesh::hop::status::Header || p.auth_job == mesh::hop::status::Job) {
    return hopReady() && !_rules.trafficPolicy().drops(PAYLOAD_TYPE_CONTROL) &&
           _hop.control.permit(p, _hop.scope, self_id, _rules.revision(), getRTCClock()->getCurrentTime());
  }
  if (p.header == mesh::hop::wire::Header || p.auth_job == mesh::hop::Transmit::Job) {
    return hopReady() && _hop.permit(p) && !shouldDropByFilter(&_hopInner) &&
           _hopInner.getPathHashCount() < _prefs.flood_max &&
           (!_rules.airtimeShare() || 10.0f * _rules.airtimeShare() >= 1.0f + getAirtimeBudgetFactor());
  }
#endif
  const auto* job = _auth.pending(p);
  TransportKey key;
  if (!job || !authReady(key) || shouldDropByFilter(&job->inner)) return false;
  if (_rules.airtimeShare() && 10.0f * _rules.airtimeShare() < 1.0f + getAirtimeBudgetFactor()) return false;
  return auth_relay::permitted(_auth, _rules, self_id, p, key,
      {_prefs.flood_max, _prefs.flood_max_unscoped, _prefs.flood_max_advert});
}
#endif

#ifdef MESHCORE_HOP
#include "HopAdmission.h"

bool MyMesh::hopReady() {
  TransportKey key;
  auto mode = _auth.store.hopMode();
  auto required = mode == uint8_t(mesh::hop::Mode::Secure) ? RuleStore::Locked : RuleStore::Protected;
  if (!mode || _rules.mode() != required || !_rules.transitAllowed() || _prefs.disable_fwd ||
      !_prefs.flood_max || !authScope(_auth.config().scope, key)) {
    _hop.reset();
    return false;
  }
  return _hop.sync(_auth.store, self_id, key, _rules.revision(), getRTCClock()->getCurrentTime());
}

void MyMesh::onHopFrame(const mesh::Packet& p) {
  if (p.header == mesh::hop::recovery::Header) return receiveRecovery(p);
  if (!hopReady()) return;
  if (p.header == mesh::hop::status::Header) {
    auto now = getRTCClock()->getCurrentTime();
    mesh::hop::status::Report report;
    if (p.payload[0] || !_hop.control.canSend(now) || _rules.trafficPolicy().drops(PAYLOAD_TYPE_CONTROL) ||
        !_hop.control.inspect(p, _hop.scope, self_id, now, report) ||
        shouldDropByRate(&p, _radio_forward_budget)) return;
    report.response = 1;
    report.mode = uint8_t(_hop.mode);
    report.decision = _rules.localTrust(RuleStore::Client, report.from) == RuleStore::Allowed ? 1 : 2;
    memcpy(report.to, report.from, PUB_KEY_SIZE);
    memcpy(report.name, _prefs.node_name, strnlen(_prefs.node_name, sizeof report.name));
    _hop.control.queue(*_mgr, self_id, _hop.scope, _rules.revision(), report, now,
                       futureMillis(getRetransmitDelay(&p)));
    return;
  }
  if (_hop.tx.busy() || p.getPathHashCount() >= _prefs.flood_max) return;
  auto permitSender = [this](const uint8_t* key, bool relay, mesh::hop::Mode mode) {
    if (self_id.matches(key)) return false;
    auto d = _rules.localTrust(relay ? RuleStore::Repeater : RuleStore::Client, key);
    if (!relay) return d == RuleStore::Allowed;
    return _hop.mode == mesh::hop::Mode::Secure
        ? d == RuleStore::Allowed && mode == _hop.mode : d != RuleStore::Denied;
  };
  if (!_hop.assemble(p, permitSender)) return;
  _hop.inner(_hopInner, p);
  if (shouldDropByFilter(&_hopInner)) return;
  auto& msg = _hop.message;
  uint32_t now = getRTCClock()->getCurrentTime();
  if (!hop_admission::forward(_rules, _hop.mode, _hop.scope, _hop.replay, now, self_id,
                              msg.group, msg.previous(), _outgoingHop) ||
      !_auth.store.reserveTime(self_id, now) ||
      !_hop.tx.start(self_id, _hop.scope, _hop.mode, _rules.revision(), now, msg.group, &_outgoingHop)) return;
  auto budget = _radio_forward_budget;
  for (unsigned i = 0; i < _hop.tx.remaining(); ++i) {
    if (!budget.admit(_hopInner.getPayloadType(), _rules.trafficPolicy(), _rules.unknownRate(), millis())) {
      _hop.tx.cancel();
      ++_rate_drops;
      return;
    }
  }
  _radio_forward_budget = budget;
  if (hopReady())
    _hop.pump(*_mgr, self_id, futureMillis(getRetransmitDelay(&p)), forward_traffic::ReservedFreePackets,
              forward_traffic::MaxQueuedPerCategory);
}
#endif

#ifdef MESHCORE_HOP
bool MyMesh::recoveryScope(mesh::hop::Scope& scope) {
  TransportKey key;
  const auto& c = _auth.config();
  if (!_auth.store.healthy(self_id) || !_rules.transitAllowed() || _prefs.disable_fwd ||
      !_prefs.flood_max || c.scope[0] != '#' || !authScope(c.scope, key) ||
      _rules.trafficPolicy().drops(PAYLOAD_TYPE_CONTROL) ||
      (_rules.mode() != RuleStore::Normal && !_rules.strictTransit())) return false;
  memcpy(scope.network, c.network, 16);
  memcpy(scope.region, key.key, 16);
  return scope.valid();
}

void MyMesh::receiveRecovery(const mesh::Packet& p) {
  namespace rtc = mesh::hop::recovery;
  mesh::hop::Scope scope;
  if (!recoveryScope(scope) || !rtc::valid(p) || shouldDropByFilter(&p)) return;
  rtc::Frame f;
  memcpy(&f, p.payload, sizeof f);
  const bool local = self_id.matches(f.destination());
  auto* entry = local && !acl.needsRecovery() ? acl.getClient(f.admin, PUB_KEY_SIZE) : nullptr;
  if (!hop_admission::clockAllowed(_rules, f, local, entry && entry->isAdmin(), _prefs.flood_max)) return;
  uint32_t ms = millis();
  if (!_recovery.receive(p, scope, self_id, ms, f) || shouldDropByRate(&p, _radio_forward_budget)) return;
  if (local) {
    if (f.step == rtc::Login) {
      f.step = rtc::Authorized;
      mesh::hop::wire::writeTime(f.data + 18, getRTCClock()->getCurrentTime());
    } else if (f.step == rtc::Query) {
      if (!_recovery.session.challenge(f, scope, radio_new_identity().pub_key, ms)) return;
    } else {
      uint32_t estimate;
      if (!_recovery.session.consume(f, scope, ms, estimate) ||
          estimate < mesh::f1::Storage::EarliestUTC || estimate > UINT32_MAX - 120 ||
          estimate < getRTCClock()->getCurrentTime()) return;
      getRTCClock()->setCurrentTime(estimate);
      uint32_t actual = getRTCClock()->getCurrentTime();
      if (actual < estimate || actual - estimate > 1) return;
      f.step = rtc::Receipt;
      mesh::hop::wire::writeTime(f.data + 18, actual);
    }
  }
  _recovery.queue(*_mgr, f, scope, self_id, !local, _rules.revision(), _auth.store.revision(),
                  ms, futureMillis(getRetransmitDelay(&p)));
}
#endif
