# Authentic QNX SDP 8.0 CMake cross-compilation toolchain for aarch64le (QEMU virt / Raspberry Pi 4)
# Usage:
#   source $QNX_SDP_ROOT/qnxsdp-env.sh
#   cmake -B build-aarch64le -DCMAKE_TOOLCHAIN_FILE=cmake/qnx8-aarch64le.cmake
#   cmake --build build-aarch64le

set(CMAKE_SYSTEM_NAME QNX)
set(CMAKE_SYSTEM_VERSION 8.0.0)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

if(NOT DEFINED ENV{QNX_HOST} OR NOT DEFINED ENV{QNX_TARGET})
    message(FATAL_ERROR "QNX_HOST and QNX_TARGET must be set. Source qnxsdp-env.sh from QNX SDP 8.0 first.")
endif()

set(QNX_HOST "$ENV{QNX_HOST}")
set(QNX_TARGET "$ENV{QNX_TARGET}")
set(QNX_ARCH "gcc_ntoaarch64le")

set(CMAKE_C_COMPILER "${QNX_HOST}/usr/bin/qcc")
set(CMAKE_CXX_COMPILER "${QNX_HOST}/usr/bin/q++")

set(CMAKE_C_COMPILER_TARGET "${QNX_ARCH}")
set(CMAKE_CXX_COMPILER_TARGET "${QNX_ARCH}")

set(CMAKE_C_FLAGS_INIT "-V${QNX_ARCH} -Wall -Wextra -D_QNX_SOURCE")
set(CMAKE_CXX_FLAGS_INIT "-V${QNX_ARCH} -Wall -Wextra -D_QNX_SOURCE")

set(CMAKE_FIND_ROOT_PATH "${QNX_TARGET}/aarch64le")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
