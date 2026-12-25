# find_package(SawabonaSdk) for an extracted sawabona-sdk-c release archive.
#
#   cmake -DCMAKE_PREFIX_PATH=/path/to/sawabona-sdk-c-<version>-<target> ...
#
# Imported targets:
#   SawabonaSdk::sawabona          the C SDK (static library) with its
#                                  dependencies: libcurl, cJSON, libsodium
#                                  (found with pkg-config) and the kernel
#   SawabonaSdk::proof_ffi         the kernel, shared library
#   SawabonaSdk::proof_ffi_static  the kernel, static library, with the system
#                                  libraries it needs (lib/native-static-libs.txt)
#
# SawabonaSdk::sawabona links the shared kernel; CMake then gives the build
# tree an rpath to this archive's lib/. Set SAWABONA_SDK_STATIC_KERNEL to ON
# before find_package to link the static kernel instead, for a binary that
# needs no libsawabona_proof_ffi beside it.

get_filename_component(_sawabona_prefix "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)

include(CMakeFindDependencyMacro)
find_dependency(PkgConfig)
if(NOT TARGET PkgConfig::SAWABONA_SDK_DEPS)
  pkg_check_modules(SAWABONA_SDK_DEPS QUIET IMPORTED_TARGET libcurl libcjson libsodium)
endif()
if(NOT TARGET PkgConfig::SAWABONA_SDK_DEPS)
  set(SawabonaSdk_FOUND FALSE)
  set(SawabonaSdk_NOT_FOUND_MESSAGE
      "SawabonaSdk needs libcurl, libcjson and libsodium, found with pkg-config "
      "(Debian/Ubuntu: apt-get install pkg-config libcurl4-openssl-dev libcjson-dev libsodium-dev)")
  return()
endif()

if(NOT TARGET SawabonaSdk::sawabona)
  set(_sawabona_lib "${_sawabona_prefix}/lib")
  set(_sawabona_inc "${_sawabona_prefix}/include")
  if(APPLE)
    set(_sawabona_dylib "libsawabona_proof_ffi.dylib")
    set(_sawabona_soname "@rpath/libsawabona_proof_ffi.dylib")
  else()
    set(_sawabona_dylib "libsawabona_proof_ffi.so")
    set(_sawabona_soname "libsawabona_proof_ffi.so")
  endif()

  add_library(SawabonaSdk::proof_ffi SHARED IMPORTED)
  set_target_properties(SawabonaSdk::proof_ffi PROPERTIES
    IMPORTED_LOCATION "${_sawabona_lib}/${_sawabona_dylib}"
    IMPORTED_SONAME "${_sawabona_soname}"
    INTERFACE_INCLUDE_DIRECTORIES "${_sawabona_inc}")

  file(READ "${_sawabona_lib}/native-static-libs.txt" _sawabona_native)
  string(STRIP "${_sawabona_native}" _sawabona_native)
  separate_arguments(_sawabona_native UNIX_COMMAND "${_sawabona_native}")
  add_library(SawabonaSdk::proof_ffi_static STATIC IMPORTED)
  set_target_properties(SawabonaSdk::proof_ffi_static PROPERTIES
    IMPORTED_LOCATION "${_sawabona_lib}/libsawabona_proof_ffi.a"
    IMPORTED_LINK_INTERFACE_LANGUAGES "C"
    INTERFACE_INCLUDE_DIRECTORIES "${_sawabona_inc}"
    INTERFACE_LINK_LIBRARIES "${_sawabona_native}")

  if(SAWABONA_SDK_STATIC_KERNEL)
    set(_sawabona_kernel SawabonaSdk::proof_ffi_static)
  else()
    set(_sawabona_kernel SawabonaSdk::proof_ffi)
  endif()
  add_library(SawabonaSdk::sawabona STATIC IMPORTED)
  set_target_properties(SawabonaSdk::sawabona PROPERTIES
    IMPORTED_LOCATION "${_sawabona_lib}/libsawabona.a"
    IMPORTED_LINK_INTERFACE_LANGUAGES "C"
    INTERFACE_INCLUDE_DIRECTORIES "${_sawabona_inc}"
    INTERFACE_LINK_LIBRARIES "${_sawabona_kernel};PkgConfig::SAWABONA_SDK_DEPS")

  unset(_sawabona_lib)
  unset(_sawabona_inc)
  unset(_sawabona_dylib)
  unset(_sawabona_soname)
  unset(_sawabona_native)
  unset(_sawabona_kernel)
endif()
unset(_sawabona_prefix)
