add_executable(test_dpi_daemon test_dpi_daemon.c)
target_include_directories(test_dpi_daemon PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(test_dpi_daemon PRIVATE nftmc_dpi nftmc_shared)
add_test(NAME dpi_daemon COMMAND test_dpi_daemon)

add_executable(test_dpi_dissect test_dpi_dissect.c)
target_include_directories(test_dpi_dissect PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(test_dpi_dissect PRIVATE nftmc_dpi nftmc_shared)
add_test(NAME dpi_dissect COMMAND test_dpi_dissect)

add_executable(test_dpi_verdict test_dpi_verdict.c)
target_include_directories(test_dpi_verdict PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(test_dpi_verdict PRIVATE nftmc_dpi nftmc_shared)
add_test(NAME dpi_verdict COMMAND test_dpi_verdict)

# nDPI flow tracker test: only built when ENABLE_NDPI (NFTMC_DPI_NDPI).
if(ENABLE_NDPI AND NDPI_FOUND)
    add_executable(test_dpi_flow test_dpi_flow.c)
    target_include_directories(test_dpi_flow PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
    target_link_libraries(test_dpi_flow PRIVATE nftmc_dpi nftmc_shared ${NDPI_LINK_LIBRARIES})
    target_compile_options(test_dpi_flow PRIVATE -Wno-variadic-macros)
    add_test(NAME dpi_flow COMMAND test_dpi_flow)
    set_tests_properties(dpi_flow PROPERTIES TIMEOUT 5)
endif()

# CLI probes must never start the daemon or touch its control socket.
add_test(NAME dpi_cli_version COMMAND nftmc-dpi --version)
set_tests_properties(dpi_cli_version PROPERTIES
    PASS_REGULAR_EXPRESSION "nftmc-dpi ${PROJECT_VERSION} "
    TIMEOUT 5)

add_test(NAME dpi_cli_help COMMAND nftmc-dpi --help)
set_tests_properties(dpi_cli_help PROPERTIES
    PASS_REGULAR_EXPRESSION "Usage: nftmc-dpi"
    TIMEOUT 5)
