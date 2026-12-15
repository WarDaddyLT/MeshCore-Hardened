#include <gtest/gtest.h>
#include <helpers/IdentityStore.h>

// Compile the boot interlock itself against a synthetic nRF52 block device.
#define NRF52_PLATFORM
#include "../../src/helpers/AuthFloodBoot.cpp"
#undef NRF52_PLATFORM

namespace {
int formats = 0;
int fault = 0;
int readBlock(const lfs_config *, unsigned b, unsigned offset, void *buffer, unsigned n) {
  memset(buffer, 0xff, n);
  if (b == 3 && offset == 256) {
    if (fault == 1) return -1;
    if (fault == 2) static_cast<uint8_t *>(buffer)[n - 1] = 0;
  }
  return 0;
}
} // namespace

extern "C" int __real_lfs_format(lfs_t *, const lfs_config *) {
  ++formats;
  return 0;
}

TEST(AuthFloodBoot, NoFormatOnReadErrorOrNonemptyMedia) {
  lfs_config cfg{ 4, 512, 256, readBlock };
  lfs_t lfs{};
  Serial.input = "INITIALIZE EMPTY\r";
  for (int issue : { 1, 2 }) {
    fault = issue;
    EXPECT_EQ(LFS_ERR_IO, __wrap_lfs_format(&lfs, &cfg));
    EXPECT_EQ(0, formats);
    EXPECT_EQ(17, Serial.input.size());
  }
  fault = 0;
  Serial.input = "INITIALIZE EMPTY EXTRA\rINITIALIZE EMPTY\r";
  ASSERT_EQ(0, __wrap_lfs_format(&lfs, &cfg));
  EXPECT_EQ(1, formats);
  EXPECT_TRUE(Serial.input.empty());
  MockFS fs;
  EXPECT_FALSE(mesh::f1::provisioned(fs));
  for (auto file : { "/_main.id", "/f1.cfg", "/f1.a", "/f1.b", "/f1.tmp", "/f1.head", "/f1.used" }) {
    fs.files.clear();
    fs.files[file] = "partial";
    EXPECT_TRUE(mesh::f1::provisioned(fs));
  }
}

#include "../../examples/companion_radio/AuthFloodMigration.h"

TEST(AuthFloodBoot, MigrationPreservesConflictingOrIncompleteIdentities) {
  using mesh::f1::migration::migrate;
  MockFS primary, secondary;
  const std::string original(PUB_KEY_SIZE + PRV_KEY_SIZE, 'A');
  primary.files["/_main.id"] = original;
  secondary.files["/_main.id"] = std::string(original.size(), 'B');
  EXPECT_FALSE(migrate(primary, secondary));
  EXPECT_EQ(original, primary.files.at("/_main.id"));
  EXPECT_EQ(std::string(original.size(), 'B'), secondary.files.at("/_main.id"));
  primary.files.clear();
  secondary.files["/_main.id"].pop_back();
  EXPECT_FALSE(migrate(primary, secondary));
  EXPECT_FALSE(primary.exists("/_main.id"));
  secondary.files["/_main.id"] = original;
  secondary.mutations_before_cut = 0;
  EXPECT_FALSE(migrate(primary, secondary));
  EXPECT_EQ(original, primary.files.at("/_main.id"));
  EXPECT_EQ(original, secondary.files.at("/_main.id"));
  secondary.mutations_before_cut = -1;
  ASSERT_TRUE(migrate(primary, secondary));
  EXPECT_FALSE(secondary.exists("/_main.id"));
  EXPECT_EQ(original, primary.files.at("/_main.id"));
}

TEST(AuthFloodBoot, MigrationRecoversAfterEveryInterruptedCopy) {
  using mesh::f1::migration::migrate;
  std::string contacts;
  for (int i = 0; i < 355; ++i) contacts += static_cast<char>(i);
  for (int cut = 0; cut < int(contacts.size()) + 3; ++cut) {
    MockFS primary, secondary;
    primary.files["/contacts3"] = contacts;
    secondary.mutations_before_cut = cut;
    if (!migrate(primary, secondary)) {
      EXPECT_EQ(contacts, primary.files.at("/contacts3"));
      EXPECT_FALSE(secondary.exists("/contacts3"));
    }
    secondary.mutations_before_cut = -1;
    ASSERT_TRUE(migrate(primary, secondary));
    EXPECT_EQ(contacts, secondary.files.at("/contacts3"));
    EXPECT_FALSE(primary.exists("/contacts3"));
    EXPECT_FALSE(secondary.exists("/f1-move-contacts"));
  }
}

TEST(AuthFloodBoot, MigrationFailsClosedAndPreservesLegacyRecords) {
  using mesh::f1::migration::migrate;
  MockFS primary, secondary;
  primary.files["/adv_blobs"] = std::string(3600, 'Z');
  primary.files["/channels2"] = "";
  secondary.files["/new_prefs"] = "legacy";
  secondary.files["/f1-move-contacts"] = "orphan";
  EXPECT_FALSE(migrate(primary, secondary));
  EXPECT_EQ("orphan", secondary.files.at("/f1-move-contacts"));
  secondary.files.erase("/f1-move-contacts");
  secondary.fail_rename = true;
  EXPECT_FALSE(migrate(primary, secondary));
  EXPECT_TRUE(primary.exists("/channels2"));
  secondary.fail_rename = false;
  secondary.fail_writes = true;
  EXPECT_FALSE(migrate(primary, secondary));
  EXPECT_EQ(std::string(3600, 'Z'), primary.files.at("/adv_blobs"));
  secondary.fail_writes = false;
  ASSERT_TRUE(migrate(primary, secondary));
  ASSERT_TRUE(migrate(primary, secondary));
  EXPECT_EQ(std::string(3600, 'Z'), secondary.files.at("/adv_blobs"));
  EXPECT_EQ("", secondary.files.at("/channels2"));
  EXPECT_EQ("legacy", primary.files.at("/new_prefs"));
}
