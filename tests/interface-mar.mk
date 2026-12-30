# Use the configured sensor's exact build options and libraries for the fixture.
interface-mar-fixture: $(OBJ) ../lib/argus_common.a
	$(CC) $(CFLAGS) -Dmain=ArgusSensorMain -c argus.c -o "$(fixture_dir)/main.o"
	$(CC) $(CFLAGS) -o "$(fixture_dir)/fixture" ../tests/interface-mar.c "$(fixture_dir)/main.o" $(filter-out argus.o,$(OBJ)) $(LDFLAGS) $(LIB)
