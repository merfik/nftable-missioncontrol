/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "nftmc_json.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <math.h>

static json_value_t *json_alloc(json_type_t type) {
    json_value_t *v = calloc(1, sizeof(json_value_t));
    if (!v) return NULL;
    v->type = type;
    return v;
}

json_value_t *json_null(void) { return json_alloc(JSON_NULL); }
json_value_t *json_bool(int b) { json_value_t *v = json_alloc(JSON_BOOL); if (v) v->data.boolean = b; return v; }
/* JSON has no inf/nan literals: clamp non-finite input so output stays valid. */
json_value_t *json_number(double n) {
    json_value_t *v = json_alloc(JSON_NUMBER);
    if (!v) return NULL;
    v->data.number = isfinite(n) ? n : 0.0;
    return v;
}
json_value_t *json_string(const char *s) { json_value_t *v = json_alloc(JSON_STRING); v->data.string = strdup(s); return v; }
json_value_t *json_array(void) { return json_alloc(JSON_ARRAY); }
json_value_t *json_object(void) { return json_alloc(JSON_OBJECT); }

void json_free(json_value_t *v) {
    if (!v) return;
    switch (v->type) {
        case JSON_STRING: free(v->data.string); break;
        case JSON_ARRAY:
            for (size_t i = 0; i < v->data.array.count; i++) json_free(v->data.array.items[i]);
            free(v->data.array.items); break;
        case JSON_OBJECT:
            for (size_t i = 0; i < v->data.object.count; i++) {
                free(v->data.object.keys[i]);
                json_free(v->data.object.values[i]);
            }
            free(v->data.object.keys);
            free(v->data.object.values); break;
        default: break;
    }
    free(v);
}

int json_array_push(json_value_t *arr, json_value_t *val) {
    if (!arr || arr->type != JSON_ARRAY) return -1;
    if (arr->data.array.count == arr->data.array.capacity) {
        size_t cap = arr->data.array.capacity ? arr->data.array.capacity * 2 : 4;
        json_value_t **items = realloc(arr->data.array.items, cap * sizeof(json_value_t*));
        if (!items) return -1;
        arr->data.array.items = items;
        arr->data.array.capacity = cap;
    }
    arr->data.array.items[arr->data.array.count++] = val;
    return 0;
}

int json_object_set(json_value_t *obj, const char *key, json_value_t *val) {
    if (!obj || obj->type != JSON_OBJECT) return -1;
    for (size_t i = 0; i < obj->data.object.count; i++) {
        if (strcmp(obj->data.object.keys[i], key) == 0) {
            json_free(obj->data.object.values[i]);
            obj->data.object.values[i] = val;
            return 0;
        }
    }
    if (obj->data.object.count == obj->data.object.capacity) {
        size_t cap = obj->data.object.capacity ? obj->data.object.capacity * 2 : 4;
        char **keys = realloc(obj->data.object.keys, cap * sizeof(char*));
        json_value_t **vals = realloc(obj->data.object.values, cap * sizeof(json_value_t*));
        if (!keys || !vals) {
            /* Keep the old arrays intact; release only genuinely new blocks
               (an in-place realloc that returns the old pointer is still in
               use by the struct and must not be freed). */
            if (keys && keys != obj->data.object.keys) free(keys);
            if (vals && vals != obj->data.object.values) free(vals);
            return -1;
        }
        obj->data.object.keys = keys;
        obj->data.object.values = vals;
        obj->data.object.capacity = cap;
    }
    char *key_copy = strdup(key);
    if (!key_copy) return -1;
    obj->data.object.keys[obj->data.object.count] = key_copy;
    obj->data.object.values[obj->data.object.count] = val;
    obj->data.object.count++;
    return 0;
}

json_value_t *json_object_get(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT) return NULL;
    for (size_t i = 0; i < obj->data.object.count; i++)
        if (strcmp(obj->data.object.keys[i], key) == 0) return obj->data.object.values[i];
    return NULL;
}

json_value_t *json_array_get(json_value_t *arr, size_t idx) {
    if (!arr || arr->type != JSON_ARRAY || idx >= arr->data.array.count) return NULL;
    return arr->data.array.items[idx];
}

static json_value_t *json_clone_depth(const json_value_t *v, int depth) {
    if (!v || depth > 64) return NULL;
    switch (v->type) {
        case JSON_NULL: return json_null();
        case JSON_BOOL: return json_bool(v->data.boolean);
        case JSON_NUMBER: return json_number(v->data.number);
        case JSON_STRING: return json_string(v->data.string);
        case JSON_ARRAY: {
            json_value_t *out = json_array();
            if (!out) return NULL;
            for (size_t i = 0; i < v->data.array.count; i++) {
                json_value_t *item = json_clone_depth(v->data.array.items[i], depth + 1);
                if (!item || json_array_push(out, item) != 0) {
                    json_free(item);
                    json_free(out);
                    return NULL;
                }
            }
            return out;
        }
        case JSON_OBJECT: {
            json_value_t *out = json_object();
            if (!out) return NULL;
            for (size_t i = 0; i < v->data.object.count; i++) {
                json_value_t *val = json_clone_depth(v->data.object.values[i], depth + 1);
                if (!val || json_object_set(out, v->data.object.keys[i], val) != 0) {
                    json_free(val);
                    json_free(out);
                    return NULL;
                }
            }
            return out;
        }
    }
    return NULL;
}

json_value_t *json_clone(const json_value_t *v) {
    return json_clone_depth(v, 0);
}

const char *json_type_name(json_type_t t) {
    static const char *names[] = {"null","bool","number","string","array","object"};
    return names[t];
}

static void skip_ws(const char **p) { while (isspace(**p)) (*p)++; }

static json_value_t *parse_value(const char **p, char **error, int depth);

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t utf8_encode(unsigned cp, char *out) {
    if (cp < 0x80) { out[0] = (char)cp; return 1; }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

static json_value_t *parse_string(const char **p, char **error) {
    (*p)++;
    const char *start = *p;
    while (**p && **p != '"') {
        if (**p == '\\') { (*p)++; if (**p) (*p)++; }
        else (*p)++;
    }
    if (**p != '"') { *error = strdup("Unterminated string"); return NULL; }
    const char *end = *p;

    char *str = malloc((size_t)(end - start) + 1);
    if (!str) { *error = strdup("Out of memory"); return NULL; }
    char *dst = str;
    const char *src = start;
    while (src < end) {
        if (*src != '\\') { *dst++ = *src++; continue; }
        src++;
        if (src >= end) break;
        switch (*src) {
            case '"': *dst++ = '"'; src++; break;
            case '\\': *dst++ = '\\'; src++; break;
            case '/': *dst++ = '/'; src++; break;
            case 'b': *dst++ = '\b'; src++; break;
            case 'f': *dst++ = '\f'; src++; break;
            case 'n': *dst++ = '\n'; src++; break;
            case 'r': *dst++ = '\r'; src++; break;
            case 't': *dst++ = '\t'; src++; break;
            case 'u': {
                if (end - src < 5) { free(str); *error = strdup("Invalid unicode escape"); return NULL; }
                unsigned cp = 0;
                for (int i = 1; i <= 4; i++) {
                    int h = hex_val(src[i]);
                    if (h < 0) { free(str); *error = strdup("Invalid unicode escape"); return NULL; }
                    cp = cp * 16 + (unsigned)h;
                }
                src += 5;
                if (cp >= 0xD800 && cp <= 0xDBFF && end - src >= 6 &&
                    src[0] == '\\' && src[1] == 'u') {
                    unsigned lo = 0;
                    int ok = 1;
                    for (int i = 2; i < 6; i++) {
                        int h = hex_val(src[i]);
                        if (h < 0) { ok = 0; break; }
                        lo = lo * 16 + (unsigned)h;
                    }
                    if (ok && lo >= 0xDC00 && lo <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        src += 6;
                    }
                }
                dst += utf8_encode(cp, dst);
                break;
            }
            default:
                free(str);
                *error = strdup("Invalid escape");
                return NULL;
        }
    }
    *dst = '\0';
    (*p)++;
    json_value_t *v = json_string(str);
    free(str);
    return v;
}

/*
 * RFC 8259 number grammar:
 *   number = [ minus ] int [ frac ] [ exp ]
 *   int = zero / ( digit1-9 *DIGIT )
 * Rejects strtod's extra acceptances (-inf, nan, 0x1p2, 01, 1.e2, +1, .5).
 */
static int json_number_span(const char *s, const char **end_out) {
    const char *p = s;
    if (*p == '-') p++;
    if (*p == '0') {
        p++;
    } else if (*p >= '1' && *p <= '9') {
        while (*p >= '0' && *p <= '9') p++;
    } else {
        return 0;
    }
    if (*p == '.') {
        p++;
        if (*p < '0' || *p > '9') return 0;
        while (*p >= '0' && *p <= '9') p++;
    }
    if (*p == 'e' || *p == 'E') {
        p++;
        if (*p == '-' || *p == '+') p++;
        if (*p < '0' || *p > '9') return 0;
        while (*p >= '0' && *p <= '9') p++;
    }
    if (end_out) *end_out = p;
    return 1;
}

static json_value_t *parse_number(const char **p, char **error) {
    const char *end = NULL;
    if (!json_number_span(*p, &end)) {
        *error = strdup("Invalid number");
        return NULL;
    }
    char *conv_end = NULL;
    double val = strtod(*p, &conv_end);
    if (conv_end != end) {
        /* strtod consumed a different span than the grammar allowed. */
        *error = strdup("Invalid number");
        return NULL;
    }
    *p = end;
    return json_number(val);
}

/* Bounded nesting: a 1 MB body of "[[[..." must not exhaust a worker stack. */
#define JSON_MAX_DEPTH 64

static json_value_t *parse_array(const char **p, char **error, int depth) {
    if (depth >= JSON_MAX_DEPTH) { *error = strdup("JSON nesting too deep"); return NULL; }
    (*p)++;
    json_value_t *arr = json_array();
    skip_ws(p);
    if (**p == ']') { (*p)++; return arr; }
    while (1) {
        skip_ws(p);
        json_value_t *val = parse_value(p, error, depth + 1);
        if (!val) { json_free(arr); return NULL; }
        json_array_push(arr, val);
        skip_ws(p);
        if (**p == ']') { (*p)++; break; }
        if (**p != ',') { *error = strdup("Expected ',' or ']'"); json_free(arr); return NULL; }
        (*p)++;
    }
    return arr;
}

static json_value_t *parse_object(const char **p, char **error, int depth) {
    if (depth >= JSON_MAX_DEPTH) { *error = strdup("JSON nesting too deep"); return NULL; }
    (*p)++;
    json_value_t *obj = json_object();
    skip_ws(p);
    if (**p == '}') { (*p)++; return obj; }
    while (1) {
        skip_ws(p);
        if (**p != '"') { *error = strdup("Expected string key"); json_free(obj); return NULL; }
        json_value_t *key_val = parse_string(p, error);
        if (!key_val) { json_free(obj); return NULL; }
        const char *key = key_val->data.string;
        skip_ws(p);
        if (**p != ':') { *error = strdup("Expected ':'"); free(key_val->data.string); free(key_val); json_free(obj); return NULL; }
        (*p)++;
        json_value_t *val = parse_value(p, error, depth + 1);
        if (!val) { free(key_val->data.string); free(key_val); json_free(obj); return NULL; }
        json_object_set(obj, key, val);
        free(key_val->data.string);
        free(key_val);
        skip_ws(p);
        if (**p == '}') { (*p)++; break; }
        if (**p != ',') { *error = strdup("Expected ',' or '}'"); json_free(obj); return NULL; }
        (*p)++;
    }
    return obj;
}

static json_value_t *parse_value(const char **p, char **error, int depth) {
    skip_ws(p);
    switch (**p) {
        case 'n': if (strncmp(*p, "null", 4) == 0) { *p += 4; return json_null(); } break;
        case 't': if (strncmp(*p, "true", 4) == 0) { *p += 4; return json_bool(1); } break;
        case 'f': if (strncmp(*p, "false", 5) == 0) { *p += 5; return json_bool(0); } break;
        case '"': return parse_string(p, error);
        case '[': return parse_array(p, error, depth);
        case '{': return parse_object(p, error, depth);
        case '-': case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9':
            return parse_number(p, error);
    }
    *error = strdup("Invalid JSON");
    return NULL;
}

json_value_t *json_parse(const char *input, size_t len, char **error) {
    /*
     * The recursive-descent parser works on a NUL-terminated string, so the
     * caller's buffer must hold a NUL within len+1 bytes. Enforce the
     * contract instead of reading past `len`.
     */
    if (!input || memchr(input, '\0', len + 1) == NULL) {
        if (error) *error = strdup("Input is not NUL-terminated");
        return NULL;
    }
    const char *p = input;
    json_value_t *v = parse_value(&p, error, 0);
    if (v) {
        skip_ws(&p);
        if (p - input < (ptrdiff_t)len) { json_free(v); *error = strdup("Trailing garbage"); return NULL; }
    }
    return v;
}

json_value_t *json_parse_file(const char *path, char **error) {
    FILE *f = fopen(path, "r");
    if (!f) { *error = strdup("Cannot open file"); return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); *error = strdup("Cannot seek file"); return NULL; }
    long len = ftell(f);
    if (len < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        *error = strdup("Cannot size file");
        return NULL;
    }
    char *buf = malloc((size_t)len + 1);
    if (!buf) { fclose(f); *error = strdup("Out of memory"); return NULL; }
    size_t read_len = fread(buf, 1, (size_t)len, f);
    fclose(f);
    buf[read_len] = '\0';
    json_value_t *v = json_parse(buf, read_len, error);
    free(buf);
    return v;
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} sbuf_t;

static void sbuf_ensure(sbuf_t *b, size_t extra) {
    if (b->len + extra + 1 > b->cap) {
        size_t ncap = b->cap ? b->cap : 64;
        while (ncap < b->len + extra + 1) ncap *= 2;
        b->data = realloc(b->data, ncap);
        b->cap = ncap;
    }
}

static void sbuf_putc(sbuf_t *b, char c) {
    sbuf_ensure(b, 1);
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
}

static void sbuf_puts(sbuf_t *b, const char *s) {
    size_t n = strlen(s);
    sbuf_ensure(b, n);
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void sbuf_indent(sbuf_t *b, int n) {
    for (int i = 0; i < n; i++) sbuf_puts(b, "  ");
}

static void stringify_value(const json_value_t *v, sbuf_t *b, int pretty, int depth) {
    switch (v->type) {
        case JSON_NULL:
            sbuf_puts(b, "null");
            break;
        case JSON_BOOL:
            sbuf_puts(b, v->data.boolean ? "true" : "false");
            break;
        case JSON_NUMBER: {
            char num[64];
            double d = v->data.number;
            /* Integers serialize as plain decimal digits: the shortest
               round-trip %g loop below emits exponential notation for values
               like 200 ("2e+02") because %g switches at the precision boundary. */
            if (isfinite(d) &&
                d >= -9223372036854775808.0 && d < 9223372036854775808.0) {
                long long ll = (long long)d;
                if ((double)ll == d) {
                    snprintf(num, sizeof(num), "%lld", ll);
                    sbuf_puts(b, num);
                    break;
                }
            }
            /* Shortest representation that round-trips; non-integers and
               out-of-range magnitudes keep full precision. */
            int prec;
            for (prec = 1; prec <= 17; prec++) {
                snprintf(num, sizeof(num), "%.*g", prec, d);
                if (strtod(num, NULL) == d) break;
            }
            sbuf_puts(b, num);
            break;
        }
        case JSON_STRING: {
            sbuf_putc(b, '"');
            for (const char *s = v->data.string; s && *s; s++) {
                switch (*s) {
                    case '"': sbuf_puts(b, "\\\""); break;
                    case '\\': sbuf_puts(b, "\\\\"); break;
                    case '\b': sbuf_puts(b, "\\b"); break;
                    case '\f': sbuf_puts(b, "\\f"); break;
                    case '\n': sbuf_puts(b, "\\n"); break;
                    case '\r': sbuf_puts(b, "\\r"); break;
                    case '\t': sbuf_puts(b, "\\t"); break;
                    default: sbuf_putc(b, *s); break;
                }
            }
            sbuf_putc(b, '"');
            break;
        }
        case JSON_ARRAY: {
            sbuf_putc(b, '[');
            if (pretty) sbuf_putc(b, '\n');
            for (size_t i = 0; i < v->data.array.count; i++) {
                if (pretty) sbuf_indent(b, depth + 1);
                stringify_value(v->data.array.items[i], b, pretty, depth + 1);
                if (i + 1 < v->data.array.count) sbuf_putc(b, ',');
                if (pretty) sbuf_putc(b, '\n');
            }
            if (pretty) sbuf_indent(b, depth);
            sbuf_putc(b, ']');
            break;
        }
        case JSON_OBJECT: {
            sbuf_putc(b, '{');
            if (pretty) sbuf_putc(b, '\n');
            for (size_t i = 0; i < v->data.object.count; i++) {
                if (pretty) sbuf_indent(b, depth + 1);
                sbuf_putc(b, '"');
                sbuf_puts(b, v->data.object.keys[i]);
                sbuf_puts(b, "\":");
                if (pretty) sbuf_putc(b, ' ');
                stringify_value(v->data.object.values[i], b, pretty, depth + 1);
                if (i + 1 < v->data.object.count) sbuf_putc(b, ',');
                if (pretty) sbuf_putc(b, '\n');
            }
            if (pretty) sbuf_indent(b, depth);
            sbuf_putc(b, '}');
            break;
        }
    }
}

char *json_stringify(const json_value_t *v, int pretty) {
    sbuf_t b = {0};
    if (!v) return strdup("null");
    stringify_value(v, &b, pretty, 0);
    if (!b.data) b.data = strdup("");
    return b.data;
}

int json_stringify_to_file(const json_value_t *v, const char *path, int pretty) {
    char *s = json_stringify(v, pretty);
    FILE *f = fopen(path, "w");
    if (!f) { free(s); return -1; }
    fputs(s, f);
    fclose(f);
    free(s);
    return 0;
}

json_value_t *json_object_get_required(json_value_t *obj, const char *key, char **error) {
    json_value_t *v = json_object_get(obj, key);
    if (!v) { *error = strdup("Missing required field"); return NULL; }
    return v;
}

const char *json_get_string(json_value_t *obj, const char *key, const char *def) {
    json_value_t *v = json_object_get(obj, key);
    return (v && v->type == JSON_STRING) ? v->data.string : def;
}

int json_get_bool(json_value_t *obj, const char *key, int def) {
    json_value_t *v = json_object_get(obj, key);
    return (v && v->type == JSON_BOOL) ? v->data.boolean : def;
}

double json_get_number(json_value_t *obj, const char *key, double def) {
    json_value_t *v = json_object_get(obj, key);
    if (v && v->type == JSON_NUMBER) return v->data.number;
    /* DB query helpers stringify numeric columns; accept exact numeric strings. */
    if (v && v->type == JSON_STRING && v->data.string && v->data.string[0]) {
        char *end = NULL;
        double n = strtod(v->data.string, &end);
        if (end && end != v->data.string && *end == '\0') return n;
    }
    return def;
}

json_value_t *json_get_object(json_value_t *obj, const char *key) {
    json_value_t *v = json_object_get(obj, key);
    return (v && v->type == JSON_OBJECT) ? v : NULL;
}

json_value_t *json_get_array(json_value_t *obj, const char *key) {
    json_value_t *v = json_object_get(obj, key);
    return (v && v->type == JSON_ARRAY) ? v : NULL;
}
