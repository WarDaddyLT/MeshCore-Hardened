#include <gtest/gtest.h>
#include "RepeaterACL.h"
#include "CliParse.h"

namespace {
TEST(ManagementTransport, UsbHidesOnlySecretArgumentsAsTheyArrive) {
  for (std::string prefix : {"password ", "  77|password   ", "set guest.password ",
                             "neighbours channel ", "rules sync.key "}) {
    std::string input = prefix + "temporary value";
    std::string echo;
    for (size_t n = 1; n <= input.size(); ++n) {
      if (!savemesh::hideSecretInput(input.substr(0, n).c_str())) echo += input[n - 1];
    }
    EXPECT_EQ(prefix, echo);
  }
  EXPECT_FALSE(savemesh::hideSecretInput("rules status"));
  EXPECT_FALSE(savemesh::hideSecretInput("password"));
  EXPECT_FALSE(savemesh::hideSecretInput("get acl"));
}

TEST(ManagementTransport, EthernetDispatcherAllowsOnlyBoardAndVersion) {
  EXPECT_TRUE(savemesh::ethernetStatusOnly("ver"));
  EXPECT_TRUE(savemesh::ethernetStatusOnly("board  "));
  for (auto command : {"ver more", "board set", "get acl", "password", "setperm", "reboot",
                       "rules status", "rules mode normal", "auth hop off", "00|ver", "region load"}) {
    EXPECT_FALSE(savemesh::ethernetStatusOnly(command));
  }
}

struct RepeaterAccess : testing::Test {
  struct Random : mesh::RNG {
    unsigned next = 0;
    void random(uint8_t* out, size_t count) override {
      while (count--) *out++ = ++next;
    }
  } rng;
  mesh::LocalIdentity self{&rng}, admin{&rng}, replacement{&rng};
  MockFS fs;

  bool set(RepeaterACL& acl, const mesh::Identity& id, uint8_t permissions) {
    return acl.updatePermissions(self, id.pub_key, PUB_KEY_SIZE, permissions);
  }

  bool granted(RepeaterACL& acl, const mesh::Identity& id) {
    auto entry = acl.getClient(id.pub_key, PUB_KEY_SIZE);
    return entry && entry->isAdmin();
  }
};

TEST_F(RepeaterAccess, LegacyGrantDoesNotReturnAfterRevocationAndRestart) {
  ClientACL legacy;
  ASSERT_TRUE(legacy.applyPermissions(self, admin.pub_key, PUB_KEY_SIZE, PERM_ACL_ADMIN));
  legacy.save(&fs);
  RepeaterACL migrated;
  migrated.begin(&fs, self);
  ASSERT_TRUE(granted(migrated, admin));
  ASSERT_TRUE(set(migrated, admin, 0));
  RepeaterACL empty;
  empty.begin(&fs, self);
  ASSERT_FALSE(empty.needsRecovery());
  ASSERT_FALSE(granted(empty, admin));
  EXPECT_FALSE(empty.updatePermissions(self, replacement.pub_key, 6, PERM_ACL_ADMIN));
  ASSERT_TRUE(set(empty, replacement, PERM_ACL_ADMIN));
  RepeaterACL restored;
  restored.begin(&fs, self);
  EXPECT_TRUE(granted(restored, replacement));
  EXPECT_FALSE(granted(restored, admin));
}

TEST_F(RepeaterAccess, CorruptLatestSlotHoldsOlderGrantUntilLocalRecovery) {
  RepeaterACL acl;
  acl.begin(&fs, self);
  ASSERT_TRUE(set(acl, admin, PERM_ACL_ADMIN));
  ASSERT_TRUE(set(acl, admin, 0));
  fs.files.at("/hacl_b").back() ^= 1;
  RepeaterACL held;
  held.begin(&fs, self);
  ASSERT_TRUE(held.needsRecovery());
  ASSERT_EQ(0, held.getNumClients());
  ASSERT_TRUE(set(held, replacement, PERM_ACL_ADMIN));
  RepeaterACL recovered;
  recovered.begin(&fs, self);
  EXPECT_FALSE(recovered.needsRecovery());
  EXPECT_FALSE(granted(recovered, admin));
  EXPECT_TRUE(granted(recovered, replacement));
}

TEST_F(RepeaterAccess, InterruptedRemovalKeepsLastCommitOrCompleteRevocation) {
  RepeaterACL acl;
  acl.begin(&fs, self);
  ASSERT_TRUE(set(acl, admin, PERM_ACL_ADMIN));
  ASSERT_TRUE(set(acl, admin, PERM_ACL_READ_ONLY));
  ASSERT_TRUE(set(acl, admin, PERM_ACL_ADMIN));
  const auto size = fs.files.at("/hacl_a").size();
  // Cut at open, partial writes, inactive-slot removal and rename.
  for (int cut : {0, 1, 2, int(size / 2), int(size), int(size + 1), int(size + 2), int(size + 3)}) {
    SCOPED_TRACE(cut);
    MockFS trial = fs;
    RepeaterACL live;
    live.begin(&trial, self);
    ASSERT_TRUE(granted(live, admin));
    trial.mutations_before_cut = cut;
    const bool saved = set(live, admin, 0);
    EXPECT_EQ(cut == int(size + 3), saved);
    EXPECT_EQ(!saved, granted(live, admin));
    trial.mutations_before_cut = -1;
    RepeaterACL restarted;
    restarted.begin(&trial, self);
    EXPECT_FALSE(restarted.needsRecovery());
    EXPECT_EQ(!saved, granted(restarted, admin));
    if (!saved) ASSERT_TRUE(set(restarted, admin, 0));
    RepeaterACL finalState;
    finalState.begin(&trial, self);
    EXPECT_FALSE(granted(finalState, admin));
  }
}
}  // namespace
