# cmake -S examples -B build -DCMAKE_PREFIX_PATH=/path/to/sawabona-sdk-c-<version>-<target>
# cmake --build build && ./build/sawabona_smoke
cmake_minimum_required(VERSION 3.16)
project(sawabona_smoke LANGUAGES C)

find_package(SawabonaSdk 0.1 REQUIRED)

add_executable(sawabona_smoke sawabona_smoke.c)
set_target_properties(sawabona_smoke PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
target_link_libraries(sawabona_smoke PRIVATE SawabonaSdk::sawabona)
