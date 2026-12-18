#pragma once

// SaveMeshcore: identifies group-channel packets by channel key.
//
// A group packet names its channel with one hash byte, which many channels
// share. The packet's 2-byte MAC is computed with the channel key, so a MAC
// that verifies proves the channel. Only the MAC is checked: nothing is
// decrypted, so the repeater cannot read the messages it matches.

#include <Packet.h>

// True if the packet is GRP_TXT or GRP_DATA on the default "Public" channel.
bool isPublicChannelPacket(const mesh::Packet* packet);

// True if the 16-byte key is the built-in "Public" channel key.
bool isPublicChannelKey(const uint8_t* key);

// Apply the same notice policy at provisioning and before each send.
bool isPrivateNoticeKey(const uint8_t* key);
