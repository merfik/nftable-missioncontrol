/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "nftmc_config.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

struct config {
    char **keys;
    char **values;
    int count;
    int capacity;
};

static char *strtrim(char *s) {
    while (isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) s[--len] = '\0';
    return s;
}

config_t *config_load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    config_t *cfg = calloc(1, sizeof(config_t));
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char *p = strtrim(line);
        if (!*p || *p == '#' || *p == ';') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = strtrim(p);
        char *val = strtrim(eq + 1);
        if (cfg->count == cfg->capacity) {
            cfg->capacity = cfg->capacity ? cfg->capacity * 2 : 16;
            cfg->keys = realloc(cfg->keys, cfg->capacity * sizeof(char*));
            cfg->values = realloc(cfg->values, cfg->capacity * sizeof(char*));
        }
        cfg->keys[cfg->count] = strdup(key);
        cfg->values[cfg->count] = strdup(val);
        cfg->count++;
    }
    fclose(f);
    return cfg;
}

void config_free(config_t *cfg) {
    if (!cfg) return;
    for (int i = 0; i < cfg->count; i++) {
        free(cfg->keys[i]);
        free(cfg->values[i]);
    }
    free(cfg->keys);
    free(cfg->values);
    free(cfg);
}

const char *config_get_string(config_t *cfg, const char *key, const char *def) {
    if (!cfg) return def;
    for (int i = 0; i < cfg->count; i++)
        if (strcmp(cfg->keys[i], key) == 0) return cfg->values[i];
    return def;
}

int config_get_int(config_t *cfg, const char *key, int def) {
    const char *v = config_get_string(cfg, key, NULL);
    return v ? atoi(v) : def;
}

int config_get_bool(config_t *cfg, const char *key, int def) {
    const char *v = config_get_string(cfg, key, NULL);
    if (!v) return def;
    return (strcmp(v, "true") == 0 || strcmp(v, "1") == 0 || strcmp(v, "yes") == 0);
}
