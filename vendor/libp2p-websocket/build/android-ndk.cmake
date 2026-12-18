# NDK toolchain wrapper for boring-sys. Cargo's CC/CXX variables point at
# `*-clang.cmd`, which CMake rejects when it re-configures; with a toolchain file
# boring-sys leaves compiler selection to the NDK. Android API matches minSdk 24.
if("$ENV{CARGO_CFG_TARGET_ARCH}" STREQUAL "aarch64")
  set(ANDROID_ABI arm64-v8a)
elseif("$ENV{CARGO_CFG_TARGET_ARCH}" STREQUAL "x86_64")
  set(ANDROID_ABI x86_64)
elseif("$ENV{CARGO_CFG_TARGET_ARCH}" STREQUAL "arm")
  set(ANDROID_ABI armeabi-v7a)
elseif("$ENV{CARGO_CFG_TARGET_ARCH}" STREQUAL "x86")
  set(ANDROID_ABI x86)
else()
  message(FATAL_ERROR "unsupported Android arch: $ENV{CARGO_CFG_TARGET_ARCH}")
endif()
set(ANDROID_PLATFORM android-24)
set(ANDROID_STL c++_shared)
include("$ENV{ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake")
