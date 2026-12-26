/* SPDX-License-Identifier: MIT */
/* Unit tests for cluster endpoint validation, proxy targets and RBAC. */
#include <stdio.h>
#include <string.h>
#include "breaker.h"
#include "cluster.h"
#include "rbac.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    /* URL parsing used by the outbound HTTP client and terminal relay. */
    char host[256], path[512], uerr[128];
    int port = 0, tls = 0;
    check(nftmc_url_parse("https://node1.example.com:8443/api/v1/health?x=1",
                          host, sizeof(host), &port, &tls, path, sizeof(path),
                          uerr, sizeof(uerr)) == 0 &&
          tls == 1 && port == 8443 && strcmp(host, "node1.example.com") == 0 &&
          strcmp(path, "/api/v1/health?x=1") == 0, "url parse https with path");
    check(nftmc_url_parse("http://127.0.0.1", host, sizeof(host), &port, &tls,
                          path, sizeof(path), uerr, sizeof(uerr)) == 0 &&
          tls == 0 && port == 80 && strcmp(path, "/") == 0, "url parse default port");
    check(nftmc_url_parse("https://[2001:db8::1]:443/x", host, sizeof(host), &port, &tls,
                          path, sizeof(path), uerr, sizeof(uerr)) == 0 &&
          strcmp(host, "2001:db8::1") == 0, "url parse IPv6");
    check(nftmc_url_parse("https://user@host/", host, sizeof(host), &port, &tls,
                          path, sizeof(path), uerr, sizeof(uerr)) != 0, "url reject userinfo");
    check(nftmc_url_parse("ftp://host/", host, sizeof(host), &port, &tls,
                          path, sizeof(path), uerr, sizeof(uerr)) != 0, "url reject scheme");
    check(nftmc_url_parse("https://host:0/", host, sizeof(host), &port, &tls,
                          path, sizeof(path), uerr, sizeof(uerr)) != 0, "url reject port 0");
    check(nftmc_url_parse("https://host/#frag", host, sizeof(host), &port, &tls,
                          path, sizeof(path), uerr, sizeof(uerr)) != 0, "url reject fragment");

    /* Endpoint validation */
    check(cluster_endpoint_valid("https://node1.example.com") == 1, "endpoint valid host");
    check(cluster_endpoint_valid("https://node1.example.com:8443") == 1, "endpoint valid port");
    check(cluster_endpoint_valid("https://[2001:db8::1]:443") == 1, "endpoint valid IPv6");
    check(cluster_endpoint_valid("http://node1.example.com") == 0, "endpoint requires TLS");
    check(cluster_endpoint_valid("https://node1.example.com/api") == 0, "endpoint rejects path");
    check(cluster_endpoint_valid("https://node1.example.com?x=1") == 0, "endpoint rejects query");
    check(cluster_endpoint_valid("https://user@node1.example.com") == 0, "endpoint rejects userinfo");
    check(cluster_endpoint_valid("https://node1.example.com:0") == 0, "endpoint rejects port 0");
    check(cluster_endpoint_valid("https://node1.example.com:70000") == 0, "endpoint rejects port overflow");
    check(cluster_endpoint_valid("https://node1.example.com/") == 1, "endpoint accepts trailing slash");
    check(cluster_endpoint_valid("https://node1.example.com/#frag") == 0, "endpoint rejects fragment");
    check(cluster_endpoint_valid("https://node1.example.com\n") == 0, "endpoint rejects newline");
    check(cluster_endpoint_valid(" https://node1.example.com") == 0, "endpoint rejects leading space");
    check(cluster_endpoint_valid("") == 0, "endpoint rejects empty");
    check(cluster_endpoint_valid(NULL) == 0, "endpoint rejects NULL");

    /* Fingerprints */
    check(cluster_fingerprint_valid("") == 1, "empty pin allowed");
    check(cluster_fingerprint_valid(
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:"
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99") == 1,
          "SHA-256 pin accepted");
    check(cluster_fingerprint_valid(
              "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:"
              "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99") == 1,
          "lowercase SHA-256 pin accepted");
    check(cluster_fingerprint_valid(
              "aa bb cc dd ee ff 00 11 22 33 44 55 66 77 88 99 "
              "aa bb cc dd ee ff 00 11 22 33 44 55 66 77 88 99") == 1,
          "space-separated SHA-256 pin accepted");
    check(cluster_fingerprint_valid(
              "aabbccddeeff00112233445566778899"
              "aabbccddeeff00112233445566778899") == 1,
          "bare 64-hex SHA-256 pin accepted");
    check(cluster_fingerprint_valid(
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:"
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88") == 0,
          "63-nibble pin rejected");
    check(cluster_fingerprint_valid(
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:"
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:00") == 0,
          "65-nibble pin rejected");
    check(cluster_fingerprint_valid(
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:"
              "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:9Z") == 0,
          "non-hex nibble rejected");
    check(cluster_fingerprint_valid("AA:BB") == 0, "short pin rejected");
    check(cluster_fingerprint_valid("ZZ") == 0, "non-hex pin rejected");
    check(cluster_fingerprint_valid(NULL) == 0, "NULL pin rejected");

    /* Proxy suffix allowlist */
    check(cluster_proxy_suffix_valid("firewall/tables") == 1, "allow firewall");
    check(cluster_proxy_suffix_valid("network/interfaces") == 1, "allow network");
    check(cluster_proxy_suffix_valid("system/services") == 1, "allow system");
    check(cluster_proxy_suffix_valid("diagnostics/ping") == 1, "allow diagnostics");
    check(cluster_proxy_suffix_valid("users/1") == 1, "allow users");
    check(cluster_proxy_suffix_valid("audit/export") == 1, "allow audit");
    check(cluster_proxy_suffix_valid("metrics/summary") == 1, "allow metrics");
    check(cluster_proxy_suffix_valid("firewall") == 1, "allow bare module");
    check(cluster_proxy_suffix_valid("/network/interfaces") == 1, "allow leading slash");
    check(cluster_proxy_suffix_valid("diagnostics/ping?host=x") == 0, "reject '?' in suffix");
    check(cluster_proxy_suffix_valid("firewall/tables;id") == 0, "reject shell metacharacters");
    check(cluster_proxy_suffix_valid("Firewall/tables") == 0, "module match is case-sensitive");
    check(cluster_proxy_suffix_valid("firewall\\tables") == 0, "block backslash");
    check(cluster_proxy_suffix_valid("//firewall") == 0, "block leading double slash");
    check(cluster_proxy_suffix_valid("/") == 0, "reject slash-only suffix");
    check(cluster_proxy_suffix_valid("auth/login") == 0, "block auth");
    check(cluster_proxy_suffix_valid("cluster/servers") == 0, "block nested cluster");
    check(cluster_proxy_suffix_valid("../etc/passwd") == 0, "block traversal");
    check(cluster_proxy_suffix_valid("%2e%2e/auth") == 0, "block encoded traversal");
    check(cluster_proxy_suffix_valid("firewall/%2f..%2fauth") == 0, "block encoded slash traversal");
    check(cluster_proxy_suffix_valid("firewall/../auth") == 0, "block embedded traversal");
    check(cluster_proxy_suffix_valid("firewall/..") == 0, "block bare parent segment");
    check(cluster_proxy_suffix_valid("firewall//tables") == 0, "block double slash");
    check(cluster_proxy_suffix_valid("firewall/tables\n") == 0, "reject newline in suffix");
    check(cluster_proxy_suffix_valid("") == 0, "reject empty suffix");
    check(cluster_proxy_suffix_valid(NULL) == 0, "reject NULL suffix");

    /* Proxy target construction */
    char target[512];
    check(cluster_proxy_target("https://node1.example.com", "firewall/tables",
                               "limit=2", target, sizeof(target)) == 0 &&
          strcmp(target, "https://node1.example.com/api/v1/firewall/tables?limit=2") == 0,
          "proxy target with query");
    check(cluster_proxy_target("https://node1.example.com/", "/network/interfaces",
                               NULL, target, sizeof(target)) == 0 &&
          strcmp(target, "https://node1.example.com/api/v1/network/interfaces") == 0,
          "proxy target trims endpoint slash");
    check(cluster_proxy_target("https://node1.example.com///", "firewall/tables",
                               "", target, sizeof(target)) == 0 &&
          strcmp(target, "https://node1.example.com/api/v1/firewall/tables") == 0,
          "proxy target trims slashes and skips empty query");
    check(cluster_proxy_target("https://node1.example.com", "firewall/tables",
                               NULL, target, 20) != 0, "proxy target detects small buffer");
    check(cluster_proxy_target("https://node1.example.com", "/", NULL,
                               target, sizeof(target)) != 0,
          "proxy target rejects empty suffix");
    check(cluster_proxy_target(NULL, "firewall/tables", NULL,
                               target, sizeof(target)) != 0,
          "proxy target rejects NULL endpoint");
    check(cluster_proxy_target("https://node1.example.com", NULL, NULL,
                               target, sizeof(target)) != 0,
          "proxy target rejects NULL suffix");
    check(cluster_proxy_target("https://node1.example.com", "firewall/tables", NULL,
                               NULL, sizeof(target)) != 0,
          "proxy target rejects NULL output");
    check(cluster_proxy_target("https://node1.example.com", "firewall/tables", NULL,
                               target, 0) != 0,
          "proxy target rejects zero capacity");

    /* Field validation */
    char err[160];
    check(cluster_validate_fields("node1", "https://node1.example.com", "", "secondary", 100,
                                  err, sizeof(err)) == 0, "valid fields");
    check(cluster_validate_fields("bad name", "https://node1.example.com", "", "secondary", 100,
                                  err, sizeof(err)) != 0, "invalid name rejected");
    check(cluster_validate_fields("node1", "https://node1.example.com", "", "boss", 100,
                                  err, sizeof(err)) != 0, "invalid role rejected");
    check(cluster_validate_fields("node1", "https://node1.example.com", "", "secondary", 5000,
                                  err, sizeof(err)) != 0, "invalid priority rejected");

    /* RBAC delegation through the proxy */
    check(rbac_allowed("viewer", "GET",
                       "/api/v1/cluster/servers/1/proxy/firewall/tables") == 1,
          "viewer may read proxied firewall");
    check(rbac_allowed("viewer", "POST",
                       "/api/v1/cluster/servers/1/proxy/firewall/tables") == 0,
          "viewer cannot mutate proxied firewall");
    check(rbac_allowed("operator", "POST",
                       "/api/v1/cluster/servers/1/proxy/firewall/apply") == 1,
          "operator may apply proxied firewall");
    check(rbac_allowed("operator", "POST",
                       "/api/v1/cluster/servers/1/proxy/users") == 0,
          "operator cannot create users on a node");
    check(rbac_allowed("admin", "POST",
                       "/api/v1/cluster/servers/1/proxy/users") == 1,
          "admin may create users on a node");
    check(rbac_allowed("viewer", "GET", "/api/v1/cluster/servers") == 1,
          "viewer may list servers");
    check(rbac_allowed("operator", "POST", "/api/v1/cluster/servers") == 0,
          "operator cannot add servers");
    check(rbac_allowed("admin", "POST", "/api/v1/cluster/servers") == 1,
          "admin may add servers");
    check(rbac_allowed("operator", "GET",
                       "/api/v1/cluster/servers/1/terminal") == 0,
          "operator cannot open a remote terminal");
    check(rbac_allowed("admin", "GET",
                       "/api/v1/cluster/servers/1/terminal") == 1,
          "admin may open a remote terminal");

    /* Per-node circuit breaker state machine */
    breaker_table_t br;
    breaker_table_init(&br, 3, 30, 2);
    time_t now = 1000;
    check(breaker_acquire(&br, 7, now) == BREAKER_OK, "breaker starts closed");
    check(breaker_acquire(&br, 7, now) == BREAKER_OK, "breaker allows up to in-flight cap");
    check(breaker_acquire(&br, 7, now) == BREAKER_BUSY, "breaker rejects over in-flight cap");
    breaker_release(&br, 7, now, 1);
    breaker_release(&br, 7, now, 1);
    for (int i = 0; i < 3; i++) {
        check(breaker_acquire(&br, 7, now) == BREAKER_OK, "breaker allows while under threshold");
        breaker_release(&br, 7, now, 0);
    }
    check(breaker_acquire(&br, 7, now) == BREAKER_OPEN, "breaker opens after failures");
    check(breaker_acquire(&br, 7, now + 31) == BREAKER_OK, "breaker half-opens after cooldown");
    check(breaker_acquire(&br, 7, now + 31) == BREAKER_OPEN, "half-open allows one probe");
    breaker_release(&br, 7, now + 31, 1);
    check(breaker_acquire(&br, 7, now + 31) == BREAKER_OK, "success closes the breaker");
    breaker_release(&br, 7, now + 31, 1);
    check(breaker_acquire(&br, 8, now) == BREAKER_OK, "breaker state is per server");
    breaker_release(&br, 8, now, 1);

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
