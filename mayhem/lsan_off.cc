// Disable LeakSanitizer at build time (fleet policy, SPEC §6.2 item 15); ASan stays active.
extern "C" int __lsan_is_turned_off() { return 1; }
