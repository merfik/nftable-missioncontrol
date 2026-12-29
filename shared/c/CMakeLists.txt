cmake_minimum_required(VERSION 3.16)

add_library(nftmc_shared STATIC
    nftmc_json.c
    nftmc_http.c
    nftmc_db.c
    nftmc_config.c
    nftmc_password.c
    nftmc_ws.c
    nftmc_sha1.c
    nftmc_sha256.c
    nftmc_totp.c
    nftmc_tls.c
    nftmc_http_client.c
    nftmc_exec.c
    nftmc_dpi_policy.c
)

target_include_directories(nftmc_shared PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${MARIADB_INCLUDE_DIRS}
)

target_link_libraries(nftmc_shared PUBLIC
    ${MARIADB_LIBRARIES}
    OpenSSL::SSL
    OpenSSL::Crypto
    pthread
    m
)

target_compile_options(nftmc_shared PRIVATE
    -Wall -Wextra -Wpedantic
)
