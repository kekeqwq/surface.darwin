#ifndef DENALI_RETURN_H
#define DENALI_RETURN_H
#include "denali_ec0_field_display.h"

/* Evidence only. No stage or result controls startup, authentication or the stop. */
void denali_return_save(unsigned result, unsigned phase);
void denali_return_note(unsigned step);
void denali_return_draw(volatile unsigned *row, unsigned step, unsigned phase);
#endif
