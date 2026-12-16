// Host-only capture of the production splash drawing commands.
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include "HardenedSplash.h"

ColorVal UIColor::primary_txt = 1;

class Capture final : public DisplayDriver {
  int x = 0, y = 0;
  uint16_t advance, versionWidth;
public:
  Capture(int w, int h, int a, int v) : DisplayDriver(w, h), advance(a), versionWidth(v) {}
  int panelWidth, panelHeight, lineHeight;
  float scaleY;
  SplashRows drawSplashLogo(const uint8_t* bits, bool twoLines) override {
    if (!lineHeight) return DisplayDriver::drawSplashLogo(bits, twoLines);
    drawXbm(0, 0, bits, 128, 44);
    return rasterSplash(bits, panelWidth, panelHeight, scaleY, lineHeight, twoLines,
        [](int x, int y, int w, int h) { printf("run %d %d %d %d\n", x, y, w, h); });
  }
  bool isOn() override { return true; }
  void turnOn() override {}
  void turnOff() override {}
  void clear() override {}
  void startFrame(ColorVal) override {}
  void endFrame() override {}
  void setTextSize(int n) override { if (n != 1) abort(); }
  void setColor(ColorVal) override {}
  void setCursor(int a, int b) override { x = a; y = b; }
  void print(const char* s) override { printf("text %d %d %s\n", x, y, s); }
  void fillRect(int,int,int,int) override { abort(); }
  void drawRect(int,int,int,int) override { abort(); }
  uint16_t getTextWidth(const char* s) override {
    return width() == 72 ? strlen(s) * 5 : (*s == 'v' ? versionWidth : advance);
  }
  void drawXbm(int a, int b, const uint8_t* bits, int w, int h) override {
    if (w != 128 || h != 44) abort();
    printf("logo %d %d ", a, b);
    for (int i = 0; i < w*h/8; ++i) printf("%02x", bits[i]);
    puts("");
  }
};

int main(int argc, char** argv) {
  if (argc != 11) return 2;
  Capture display(atoi(argv[1]), atoi(argv[2]), atoi(argv[3]), atoi(argv[5]));
  display.panelWidth = atoi(argv[7]);
  display.panelHeight = atoi(argv[8]);
  display.scaleY = atof(argv[9]);
  display.lineHeight = atoi(argv[10]);
  char version[32];
  for (const char* input : {"v0.1.0-alpha.1", "v0.1.0-alpha.1-abcdef0", "v0.1.0-alpha.1-abcdef0-dirty"}) {
    splashVersion(version, sizeof(version), input);
    if (strcmp(version, "v0.1.0-alpha.1")) return 3;
  }
  splashVersion(version, sizeof(version), argv[6]);
  drawHardenedSplash(display, argv[4], version);
}
