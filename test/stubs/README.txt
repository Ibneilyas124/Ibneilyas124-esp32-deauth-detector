Minimal stand-ins for the ESP-IDF headers main.c uses, so that main.c can be compiled and run on a PC
(test/test_handlers.c). They are NOT the real API: the real compile is done by idf.py in CI.
