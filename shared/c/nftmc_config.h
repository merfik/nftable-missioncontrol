/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_CONFIG_H
#define NFTMC_CONFIG_H

typedef struct config config_t;

config_t *config_load(const char *path);
void config_free(config_t *cfg);
const char *config_get_string(config_t *cfg, const char *key, const char *def);
int config_get_int(config_t *cfg, const char *key, int def);
int config_get_bool(config_t *cfg, const char *key, int def);

#endif
