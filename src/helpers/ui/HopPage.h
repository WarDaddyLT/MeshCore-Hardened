#pragma once

#include <helpers/HopStatus.h>
#include <stdio.h>

namespace mesh {
namespace hop {

// The Wio's default fixed font advances six pixels, so 21 cells fit at 1x.
struct PageRows {
  char line[6][22]{};

  template<class Display>
  void draw(Display& display) const {
    for (unsigned i = 0; i < 6; ++i) {
      display.setCursor(1, i ? 3 + 10 * i : 1);
      display.print(line[i]);
    }
    display.fillRect(0, 10, 128, 1);
  }

  void pair(unsigned row, const char* label, const char* value) {
    snprintf(line[row], sizeof line[row], "%s%*s", label, int(21 - strlen(label)), value);
  }

  void render(const status::Observation& peer, uint32_t now, bool healthy, bool configured, bool on, bool clockReady = true) {
    pair(0, "HARDENED", !healthy ? "HOLD" : on ? "ON" : "OFF");
    if (!healthy || !configured || !on) {
      strcpy(line[1], !healthy ? "Storage unavailable" : !configured ? "Setup required" : "Stock messaging");
      strcpy(line[3], !configured || !healthy ? "Use USB Rescue" : "Profile retained");
      strcpy(line[5], !configured || !healthy ? "<       BACK        >" : "Press for actions");
      return;
    }
    if (!clockReady) {
      strcpy(line[1], "Clock hold");
      strcpy(line[3], "Check UTC or wait");
      strcpy(line[5], "Press for actions");
      return;
    }
    if (peer.selected()) {
      char key[7];
      Utils::toHex(key, peer.peer, 3);
      snprintf(line[1], sizeof line[1], "%-14.14s %s", peer.name[0] ? peer.name : "Repeater", key);
    } else strcpy(line[1], "No repeater selected");
    pair(2, "Mode", peer.modeText(now));
    pair(3, "Access", peer.accessText(now));
    pair(4, "Last TX", peer.txText(now));
    char age[12] = "--";
    if (peer.answered && now >= peer.answered) {
      uint32_t seconds = now - peer.answered;
      if (seconds > 9999) strcpy(age, ">9999s");
      else snprintf(age, sizeof age, "%lus", (unsigned long)seconds);
    }
    snprintf(line[5], sizeof line[5], "Age %-6s Press menu", age);
  }
};

class PageMenu {
public:
  enum Action { None, Check, Next, Toggle, Back };

private:
  Action choice = None;
  bool paused = false;
  bool confirming = false, yes = false;
  uint32_t touched = 0;

public:
  bool open(uint32_t now) {
    if (uint32_t(now - touched) >= 12000) close();
    return choice != None;
  }
  void close() {
    choice = None;
    confirming = yes = false;
  }
  void move(bool right, uint32_t now) {
    if (!open(now)) return;
    touched = now;
    if (confirming) yes = !yes;
    else if (paused) choice = choice == Toggle ? Back : Toggle;
    else choice = Action(1 + (unsigned(choice) - 1 + (right ? 1 : 3)) % 4);
  }
  Action press(bool enabled, uint32_t now) {
    bool active = open(now);
    touched = now;
    if (!active) {
      paused = !enabled;
      choice = enabled ? Check : Toggle;
      return None;
    }
    if (choice == Toggle && !confirming) {
      confirming = true;
      return None;
    }
    Action result = confirming && !yes ? Back : choice;
    close();
    return result;
  }
  void render(PageRows& rows, bool enabled) const {
    rows.pair(0, "HARDENED", enabled ? "ON" : "OFF");
    if (confirming) {
      strcpy(rows.line[1], enabled ? "Use stock messaging?" : "Enable signed text?");
      strcpy(rows.line[3], yes ? "  Cancel    [Yes]" : " [Cancel]    Yes");
      strcpy(rows.line[5], "<   Press to set    >");
      return;
    }
    const char* labels[] = {"Check access", "Next repeater", enabled ? "Turn off" : "Turn on", "Back"};
    for (unsigned i = enabled ? 0 : 2; i < 4; ++i)
      snprintf(rows.line[i+1], sizeof rows.line[0], "%c %s", unsigned(choice) == i+1 ? '>' : ' ', labels[i]);
    strcpy(rows.line[5], "<   Press to pick   >");
  }
};

} // namespace hop
} // namespace mesh
