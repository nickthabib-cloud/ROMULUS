This directory deliberately holds no mention pattern files. The test suite points ROMULUS_MENTION_DIR and the
shipped-corpus default here (tests/conftest.py), so hunts in tests run with an empty pattern set. It must exist:
a pattern directory that does not exist is an error.
