#pragma once
// Keep the window title, copied diagnostics and PE version resource aligned.
#define LOCKPEEK_VERSION_NUMERIC 0,1,11,0
#define LOCKPEEK_VERSION_TEXT "0.1.11"
#ifndef RC_INVOKED
#define LOCKPEEK_WIDEN_INNER(s) L##s
#define LOCKPEEK_WIDEN(s) LOCKPEEK_WIDEN_INNER(s)
#define LOCKPEEK_VERSION_WIDE LOCKPEEK_WIDEN(LOCKPEEK_VERSION_TEXT)
#endif
