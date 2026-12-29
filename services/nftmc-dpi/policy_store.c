/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "policy_store.h"
#include "nftmc_dpi_policy.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Bound policy artifact size so a corrupt/oversized file cannot trigger a
 * huge allocation at startup (control socket requests are capped at 1 MiB). */
#define POLICY_STORE_MAX_BYTES (16u * 1024u * 1024u)

/*
 * Policy store implementation — see policy_store.h. The mutex guards the
 * document/checksum/generation triple; installs clone the incoming document
 * so callers keep ownership of theirs.
 */

static json_value_t *empty_doc(void) {
    json_value_t *doc = json_object();
    if (!doc) return NULL;
    json_object_set(doc, "version", json_number(1));
    json_object_set(doc, "tenant_id", json_number(1));
    json_object_set(doc, "count", json_number(0));
    json_object_set(doc, "rules", json_array());
    return doc;
}

void policy_store_init(policy_store_t *ps, const char *path) {
    if (!ps) return;
    memset(ps, 0, sizeof(*ps));
    snprintf(ps->path, sizeof(ps->path), "%s", path ? path : "");
    pthread_mutex_init(&ps->lock, NULL);
    ps->doc = empty_doc();
}

void policy_store_free(policy_store_t *ps) {
    if (!ps) return;
    json_free(ps->doc);
    ps->doc = NULL;
    pthread_mutex_destroy(&ps->lock);
}

/* Install `doc` (ownership transferred). Caller holds the lock. */
static int install_locked(policy_store_t *ps, json_value_t *doc) {
    char sha[65] = "";
    if (dpi_policy_checksum(doc, sha, sizeof(sha)) != 0) {
        json_free(doc);
        return -1;
    }
    json_free(ps->doc);
    ps->doc = doc;
    snprintf(ps->checksum, sizeof(ps->checksum), "%s", sha);
    ps->generation++;
    return 0;
}

static int read_whole_file(const char *path, char **text_out, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    struct stat st;
    if (fstat(fileno(f), &st) != 0) {
        int e = errno ? errno : EIO; fclose(f); errno = e; return -1;
    }
    /* Use fstat, NOT fseek/ftell: lseek(SEEK_END) on directories can return
       huge offsets (LONG_MAX on ext4/overlayfs -> SIZE_MAX+1 malloc under
       ASan) and size 0 on some filesystems. Policy files are regular files. */
    if (!S_ISREG(st.st_mode)) {
        fclose(f);
        errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        return -1;
    }
    if (st.st_size < 0 || (unsigned long long)st.st_size > POLICY_STORE_MAX_BYTES) {
        fclose(f);
        errno = EFBIG;
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1);
    if (!buf) { fclose(f); errno = ENOMEM; return -1; }
    size_t n = fread(buf, 1, sz, f);
    if (ferror(f)) {
        int e = errno ? errno : EIO;
        free(buf); fclose(f); errno = e; return -1;
    }
    fclose(f);
    buf[n] = '\0';
    *text_out = buf;
    if (len_out) *len_out = n;
    return 0;
}

int policy_store_load(policy_store_t *ps, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!ps || !ps->path[0]) {
        if (err && errcap) snprintf(err, errcap, "no policy path configured");
        return -1;
    }
    char *text = NULL;
    size_t len = 0;
    if (read_whole_file(ps->path, &text, &len) != 0) {
        int e = errno;
        if (err && errcap) {
            if (e == ENOENT) snprintf(err, errcap, "no artifact at %s", ps->path);
            else snprintf(err, errcap, "cannot read artifact at %s: %s",
                          ps->path, strerror(e));
        }
        return -1;
    }
    int rc = policy_store_apply_text(ps, text, len, err, errcap);
    free(text);
    return rc;
}

int policy_store_apply_text(policy_store_t *ps, const char *json_text, size_t len,
                            char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!ps || !json_text) return -1;
    char *perr = NULL;
    json_value_t *doc = json_parse(json_text, len, &perr);
    free(perr);
    if (!doc || doc->type != JSON_OBJECT) {
        if (err && errcap) snprintf(err, errcap, "policy is not a JSON object");
        json_free(doc);
        return -1;
    }
    int rc = policy_store_apply_doc(ps, doc, err, errcap);
    json_free(doc);
    return rc;
}

int policy_store_apply_doc(policy_store_t *ps, const json_value_t *doc,
                           char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!ps || !doc) return -1;
    if (dpi_policy_validate_schema(doc, err, errcap) != 0) return -1;
    if (dpi_policy_verify(doc, err, errcap) != 0) return -1;

    pthread_mutex_lock(&ps->lock);
    int rc = install_locked(ps, json_clone(doc));
    pthread_mutex_unlock(&ps->lock);
    return rc;
}

int policy_store_snapshot(policy_store_t *ps, json_value_t **doc_out,
                          char *checksum_out, unsigned long long *gen_out) {
    if (doc_out) *doc_out = NULL;
    if (!ps) return -1;
    pthread_mutex_lock(&ps->lock);
    if (doc_out) *doc_out = ps->doc ? json_clone(ps->doc) : NULL;
    if (checksum_out) snprintf(checksum_out, 65, "%s", ps->checksum);
    if (gen_out) *gen_out = ps->generation;
    pthread_mutex_unlock(&ps->lock);
    return 0;
}
