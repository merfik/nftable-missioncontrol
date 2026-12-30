cmake_minimum_required(VERSION 3.16)
project(nftable-missioncontrol VERSION 2.0.2 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(WITH_HARDENING "Enable compiler hardening flags" ON)
option(BUILD_SHARED_LIBS "Build shared libraries" OFF)
option(WITH_EE "Build optional extra modules (ee/)" ON)
option(ENABLE_DPI "Build DPI/NFQUEUE components (needs libnetfilter-queue + libmnl)" OFF)
option(ENABLE_NDPI "Build nDPI application detection (needs libnetfilter-queue + libmnl + libndpi)" OFF)

if(WITH_HARDENING)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie -Wl,-z,relro,-z,now")
endif()

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wpedantic -Werror")

find_package(PkgConfig REQUIRED)
pkg_check_modules(MARIADB REQUIRED mariadb)
find_package(OpenSSL REQUIRED)

# Optional DPI/NFQUEUE components (ROADMAP-2.0). Off by default so minimal
# builds work without libnetfilter-queue/libmnl; release packaging enables it
# to ship the full nftmc-dpi inspection daemon.
if(ENABLE_DPI)
    pkg_check_modules(NFQUEUE REQUIRED libnetfilter_queue)
    pkg_check_modules(MNL REQUIRED libmnl)
    message(STATUS "DPI enabled: libnetfilter_queue + libmnl detected")
endif()

# Optional nDPI application detection (ROADMAP-2.0 Milestone 3). Requires
# ENABLE_DPI (NFQUEUE worker feeds packets to nDPI) and libndpi-dev.
if(ENABLE_NDPI)
    if(NOT ENABLE_DPI)
        message(FATAL_ERROR "ENABLE_NDPI requires ENABLE_DPI")
    endif()
    pkg_check_modules(NDPI REQUIRED libndpi)
    # nDPI headers use named variadic macros, not allowed with -Wpedantic.
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-variadic-macros")
    message(STATUS "nDPI enabled: libndpi detected")
endif()

enable_testing()

add_subdirectory(shared/c)
add_subdirectory(services/nftmc-api)
add_subdirectory(services/nftmc-dpi)
if(WITH_EE)
    add_subdirectory(ee)
endif()

# Shell regression tests for the deploy tooling (run under ctest alongside the
# C unit tests; no root or network required).
add_test(NAME deploy-vip-control
         COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/deploy/tests/test-vip-control.sh")

# Tenant-isolation smoke test: requires a running nftmc-api + MariaDB and two
# admin tokens (NFTMC_TOKEN_A/NFTMC_TOKEN_B); skipped gracefully otherwise.
add_test(NAME deploy-tenant-isolation
         COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/deploy/tests/test-tenant-isolation.sh")

# Webhook SSRF-protection smoke test (C-02 regression): requires a running
# nftmc-api + MariaDB and an admin token (NFTMC_TOKEN); skipped otherwise.
add_test(NAME deploy-webhook-smoke
         COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/deploy/tests/test-webhook-smoke.sh")
