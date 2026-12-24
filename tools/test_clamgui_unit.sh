#!/bin/bash
# usage: test_clamgui_unit.sh [none|asan|tsan]   builds and runs the ClamGUI unit tests (Linux)
. "$(dirname "$0")/lib.sh"
san=${1:-none}; v=$(gui_ver); O=$ROOT/build/out; mkdir -p "$O"
case $san in none) f=(-O1);; asan) f=(-O1 -g -fsanitize="address,undefined" -fno-sanitize-recover=undefined -fno-omit-frame-pointer);; tsan) f=(-O1 -g -fsanitize=thread);; *) die "san: none|asan|tsan";; esac
# shellcheck disable=SC2046
g++ -std=gnu++17 -Wall -Wextra -Werror -Wno-missing-field-initializers "${f[@]}" -o "$O/clamgui_v${v}_unit" "$ROOT/clamgui/clamgui_v${v}_unit_test.cpp" $(fltk-config --cxxflags --ldstaticflags) -pthread
LSAN_OPTIONS="suppressions=$ROOT/tools/lsan.supp:print_suppressions=0" "$O/clamgui_v${v}_unit"
