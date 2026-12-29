add_executable(test_ast_render test_ast_render.c)
target_include_directories(test_ast_render PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_ast_render PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME ast_renderer COMMAND test_ast_render)

add_executable(test_ast_v2 test_ast_v2.c)
target_include_directories(test_ast_v2 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_ast_v2 PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME ast_v2_validation COMMAND test_ast_v2)

add_executable(test_dpi_gate test_dpi_gate.c)
target_include_directories(test_dpi_gate PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_dpi_gate PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME dpi_feature_gate COMMAND test_dpi_gate)

add_executable(test_dpi_compile test_dpi_compile.c)
target_include_directories(test_dpi_compile PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_dpi_compile PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME dpi_split_compile COMMAND test_dpi_compile)

add_executable(test_dpi_policy test_dpi_policy.c)
target_include_directories(test_dpi_policy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_dpi_policy PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME dpi_policy_contract COMMAND test_dpi_policy)

add_executable(test_dpi_bridge test_dpi_bridge.c)
target_include_directories(test_dpi_bridge PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_dpi_bridge PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME dpi_bridge COMMAND test_dpi_bridge)

add_executable(test_shared test_shared.c)
target_link_libraries(test_shared PRIVATE nftmc_shared)
add_test(NAME shared_helpers COMMAND test_shared)

add_executable(test_core test_core.c)
target_link_libraries(test_core PRIVATE nftmc_core nftmc_shared)
add_test(NAME core_rbac_ratelimit_audit COMMAND test_core)

add_executable(test_admin test_admin.c)
target_include_directories(test_admin PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/admin)
target_link_libraries(test_admin PRIVATE nftmc_admin nftmc_shared)
add_test(NAME admin_validators COMMAND test_admin)

add_executable(test_ws test_ws.c)
target_link_libraries(test_ws PRIVATE nftmc_shared)
add_test(NAME websocket_helpers COMMAND test_ws)

add_executable(test_transfer test_transfer.c)
target_include_directories(test_transfer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_transfer PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME transfer_validation COMMAND test_transfer)

add_executable(test_sets test_sets.c)
target_include_directories(test_sets PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_sets PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME named_set_validation COMMAND test_sets)

add_executable(test_set_render test_set_render.c)
target_include_directories(test_set_render PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_set_render PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME named_set_renderer COMMAND test_set_render)

add_executable(test_set_fuzz test_set_fuzz.c)
target_include_directories(test_set_fuzz PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/firewall)
target_link_libraries(test_set_fuzz PRIVATE nftmc_firewall nftmc_shared)
add_test(NAME named_set_fuzz COMMAND test_set_fuzz)

add_executable(test_totp test_totp.c)
target_link_libraries(test_totp PRIVATE nftmc_shared)
add_test(NAME totp_vectors COMMAND test_totp)

add_executable(test_diag test_diag.c)
target_include_directories(test_diag PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/diagnostics)
target_link_libraries(test_diag PRIVATE nftmc_diagnostics nftmc_shared)
add_test(NAME diagnostics_validation COMMAND test_diag)

add_executable(test_cluster test_cluster.c)
target_include_directories(test_cluster PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../modules/cluster
    ${CMAKE_CURRENT_SOURCE_DIR}/../core
)
target_link_libraries(test_cluster PRIVATE nftmc_cluster nftmc_core nftmc_shared)
add_test(NAME cluster_validation COMMAND test_cluster)

add_executable(test_terminal test_terminal.c)
target_include_directories(test_terminal PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/terminal)
target_link_libraries(test_terminal PRIVATE nftmc_terminal nftmc_shared)
add_test(NAME terminal_limits COMMAND test_terminal)

add_executable(test_feeds test_feeds.c)
target_link_libraries(test_feeds PRIVATE nftmc_feeds nftmc_shared)
add_test(NAME feed_parser COMMAND test_feeds)

add_executable(test_feed_fuzz test_feed_fuzz.c)
target_link_libraries(test_feed_fuzz PRIVATE nftmc_feeds nftmc_shared)
add_test(NAME feed_fuzz COMMAND test_feed_fuzz)

add_executable(test_policy test_policy.c)
target_include_directories(test_policy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../modules/policy)
target_link_libraries(test_policy PRIVATE nftmc_policy nftmc_firewall nftmc_shared)
add_test(NAME policy_validation COMMAND test_policy)
