# Invoke from netify-stats. Only the daemon and RPC entry points are native.
# The packet reader stays in C. It has no C++ or JSON dependency.
BUILD ?= native/.build
DEPS ?= native/.deps
INC = -Inative -I$(DEPS) -I.
OPT = -fPIC -ffunction-sections -fdata-sections -fvisibility=hidden -Wall -Wextra
NATIVE_SOURCES = $(wildcard native/*.cpp)
OBJECTS = $(patsubst native/%.cpp,$(BUILD)/%.o,$(NATIVE_SOURCES)) \
          $(BUILD)/egress_queue.o $(BUILD)/egress_budget.o $(BUILD)/blake.o

all: $(BUILD)/betterdpid
objects: $(OBJECTS)
$(BUILD):
	mkdir -p $@
$(BUILD)/%.o: native/%.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(INC) $(CXXFLAGS) $(OPT) -std=c++17 -MMD -MP -c $< -o $@
$(BUILD)/egress_%.o: egress_%.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(INC) $(CFLAGS) $(OPT) -std=c11 -fno-strict-aliasing -MMD -MP -c $< -o $@
$(BUILD)/blake.o: $(DEPS)/blake/blake2b-ref.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(INC) $(CFLAGS) $(OPT) -std=c11 -MMD -MP -c $< -o $@
$(BUILD)/betterdpid: $(OBJECTS)
	$(CXX) $(CXXFLAGS) $(OBJECTS) $(LDFLAGS) -o $@ -lsqlite3 -lz -lcrypto -lpthread -ldl

-include $(OBJECTS:.o=.d)
.PHONY: all objects
