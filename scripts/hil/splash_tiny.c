// Render the compact panel's actual U8g2 font without initializing any hardware.
#include <stdio.h>
#include "u8g2.h"

int main(int argc, char **argv) {
  u8g2_t u;
  u8g2_Setup_ssd1306_72x40_er_f(&u, U8G2_R0, NULL, NULL);
  u8g2_ClearBuffer(&u);
  u8g2_SetFont(&u, u8g2_font_5x7_mr);
  u8g2_SetFontPosTop(&u);
  u8g2_SetFontMode(&u, 1);
  for (int i = 1; i < argc; ++i)
    u8g2_DrawStr(&u, 36 - u8g2_GetStrWidth(&u, argv[i])/2, (i-1)*10, argv[i]);
  fwrite(u8g2_GetBufferPtr(&u), 1, 360, stdout);
}
