/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_JSON_H
#define NFTMC_JSON_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    JSON_NULL,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} json_type_t;

typedef struct json_value json_value_t;

struct json_value {
    json_type_t type;
    union {
        int boolean;
        double number;
        char *string;
        struct {
            json_value_t **items;
            size_t count;
            size_t capacity;
        } array;
        struct {
            char **keys;
            json_value_t **values;
            size_t count;
            size_t capacity;
        } object;
    } data;
};

json_value_t *json_parse(const char *input, size_t len, char **error);
json_value_t *json_parse_file(const char *path, char **error);
json_value_t *json_clone(const json_value_t *v);
void json_free(json_value_t *v);

json_value_t *json_null(void);
json_value_t *json_bool(int b);
json_value_t *json_number(double n);
json_value_t *json_string(const char *s);
json_value_t *json_array(void);
json_value_t *json_object(void);

int json_array_push(json_value_t *arr, json_value_t *val);
int json_object_set(json_value_t *obj, const char *key, json_value_t *val);
json_value_t *json_object_get(json_value_t *obj, const char *key);
json_value_t *json_array_get(json_value_t *arr, size_t idx);

char *json_stringify(const json_value_t *v, int pretty);
int json_stringify_to_file(const json_value_t *v, const char *path, int pretty);

const char *json_type_name(json_type_t t);

json_value_t *json_object_get_required(json_value_t *obj, const char *key, char **error);
const char *json_get_string(json_value_t *obj, const char *key, const char *def);
int json_get_bool(json_value_t *obj, const char *key, int def);
double json_get_number(json_value_t *obj, const char *key, double def);
json_value_t *json_get_object(json_value_t *obj, const char *key);
json_value_t *json_get_array(json_value_t *obj, const char *key);

#endif
