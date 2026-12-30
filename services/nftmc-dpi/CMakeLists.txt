cmake_minimum_required(VERSION 3.16)

# nftmc-dpi — standalone DPI inspection daemon (ROADMAP-2.0 Milestone 2).
# Control socket, policy store, dissectors, verdict matcher and self-watchdog
# build without external dependencies; the NFQUEUE worker joins behind the
# ENABLE_DPI library detection in the root CMakeLists.

add_library(nftmc_dpi STATIC
    control.c
    dissect.c
    policy_store.c
    verdict.c
    watchdog.c
)
target_compile_definitions(nftmc_dpi PUBLIC
    NFTMC_DPI_VERSION="${PROJECT_VERSION}"
)
target_link_libraries(nftmc_dpi PUBLIC nftmc_shared pthread)

# NFQUEUE worker (Milestone 2): built when the root CMake detected
# libnetfilter_queue under -DENABLE_DPI=ON. Minimal builds skip it.
if(ENABLE_DPI AND NFQUEUE_FOUND)
    target_sources(nftmc_dpi PRIVATE nfqueue.c)
    target_compile_definitions(nftmc_dpi PUBLIC NFTMC_DPI_NFQUEUE=1)
    target_include_directories(nftmc_dpi PUBLIC ${NFQUEUE_INCLUDE_DIRS})
    target_link_libraries(nftmc_dpi PUBLIC ${NFQUEUE_LINK_LIBRARIES})
endif()

add_executable(nftmc-dpi main.c)
target_link_libraries(nftmc-dpi PRIVATE nftmc_dpi)

add_subdirectory(tests)
