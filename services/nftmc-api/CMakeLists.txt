cmake_minimum_required(VERSION 3.16)

add_library(nftmc_core STATIC
    core/rbac.c
    core/ratelimit.c
    core/audit.c
    core/metrics.c
)
target_include_directories(nftmc_core PUBLIC
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/core
)
target_link_libraries(nftmc_core PUBLIC nftmc_shared)

add_library(nftmc_approval STATIC
    modules/approval/api.c
    modules/approval/approval.c
)
target_include_directories(nftmc_approval PUBLIC
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/core
)
target_link_libraries(nftmc_approval PUBLIC nftmc_core nftmc_shared)

add_library(nftmc_firewall STATIC
    modules/firewall/api.c
    modules/firewall/nft.c
    modules/firewall/ast.c
    modules/firewall/dpi.c
    modules/firewall/dpi_bridge.c
    modules/firewall/render.c
    modules/firewall/sets.c
    modules/firewall/sets_api.c
    modules/firewall/transfer.c
)
target_include_directories(nftmc_firewall PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/approval
)
target_link_libraries(nftmc_firewall PUBLIC nftmc_approval)

add_library(nftmc_feeds STATIC
    modules/feeds/feeds.c
    modules/feeds/feed_fetch.c
    modules/feeds/feeds_api.c
)
target_include_directories(nftmc_feeds PUBLIC
    ${CMAKE_SOURCE_DIR}/shared/c
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/feeds
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/firewall
)
target_include_directories(nftmc_feeds PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/approval
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/policy
)
target_link_libraries(nftmc_feeds PUBLIC nftmc_firewall nftmc_policy nftmc_shared)

add_library(nftmc_network STATIC
    modules/network/api.c
)
target_include_directories(nftmc_network PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
)

add_library(nftmc_system STATIC
    modules/system/api.c
)
target_include_directories(nftmc_system PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
)

add_library(nftmc_diagnostics STATIC
    modules/diagnostics/api.c
)
target_include_directories(nftmc_diagnostics PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
)

add_library(nftmc_terminal STATIC
    modules/terminal/api.c
)
target_include_directories(nftmc_terminal PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
)

add_library(nftmc_cluster STATIC
    modules/cluster/api.c
    modules/cluster/breaker.c
    modules/cluster/cluster.c
    modules/cluster/cluster_url.c
    modules/cluster/terminal_proxy.c
)
target_include_directories(nftmc_cluster PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/terminal
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/approval
)
target_link_libraries(nftmc_cluster PUBLIC nftmc_shared nftmc_terminal nftmc_approval)

add_library(nftmc_policy STATIC
    modules/policy/api.c
    modules/policy/groups.c
    modules/policy/policy.c
    modules/policy/policy_util.c
    modules/policy/rollouts.c
    modules/policy/templates.c
)
target_include_directories(nftmc_policy PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/firewall
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/cluster
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/approval
)
target_link_libraries(nftmc_policy PUBLIC nftmc_shared nftmc_cluster nftmc_firewall nftmc_approval)

add_library(nftmc_alerts STATIC
    modules/alerts/alerts.c
    modules/alerts/api.c
)
target_include_directories(nftmc_alerts PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/cluster
    ${CMAKE_CURRENT_SOURCE_DIR}/core
)
target_link_libraries(nftmc_alerts PUBLIC nftmc_shared nftmc_core nftmc_cluster)

add_library(nftmc_replication STATIC
    modules/replication/replication.c
)
target_include_directories(nftmc_replication PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
)
target_link_libraries(nftmc_replication PUBLIC nftmc_shared)

add_library(nftmc_admin STATIC
    modules/admin/users.c
    modules/admin/audit.c
)
target_include_directories(nftmc_admin PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${MARIADB_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/approval
)
target_link_libraries(nftmc_admin PUBLIC nftmc_shared nftmc_approval)

add_executable(nftmc-api
    core/main.c
    db.c
    auth.c
)

target_compile_definitions(nftmc-api PRIVATE NFTMC_VERSION="${PROJECT_VERSION}")

target_include_directories(nftmc-api PRIVATE
    ${CMAKE_SOURCE_DIR}/shared/c
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/firewall
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/network
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/system
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/admin
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/terminal
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/diagnostics
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/cluster
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/policy
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/approval
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/alerts
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/replication
    ${CMAKE_CURRENT_SOURCE_DIR}/modules/feeds
)

target_link_libraries(nftmc-api PRIVATE
    nftmc_core
    nftmc_firewall
    nftmc_network
    nftmc_system
    nftmc_admin
    nftmc_terminal
    nftmc_cluster
    nftmc_policy
    nftmc_approval
    nftmc_alerts
    nftmc_replication
    nftmc_diagnostics
    nftmc_feeds
    nftmc_shared
)

install(TARGETS nftmc-api
    RUNTIME DESTINATION bin
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE
)

add_subdirectory(tests)
