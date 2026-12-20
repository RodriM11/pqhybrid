/* SPDX-License-Identifier: Apache-2.0 */

/* Reader of the .rsp vector files (docs/DESIGN.md, section 15.3): `key = value` lines, records
 * separated by blank lines, `#` comment lines. Values are kept as text. */

#ifndef PQH_TEST_RSP_H
#define PQH_TEST_RSP_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PQH_RSP_MAX_FIELDS 16

typedef struct {
    char *data; /* whole file, modified in place */
    char *pos;
    size_t n;
    char *keys[PQH_RSP_MAX_FIELDS];
    char *values[PQH_RSP_MAX_FIELDS];
} PQH_RSP;

/**
 * Loads a .rsp file into memory.
 *
 * @param[out] r reader to set up; to be closed with pqh_rsp_close()
 * @param path file to read
 * @return 1 on success, 0 if the file cannot be read.
 */
static inline int pqh_rsp_open(PQH_RSP *r, const char *path) {
    FILE *f = fopen(path, "rb");
    long size;

    memset(r, 0, sizeof(*r));
    if (f == NULL) {
        return 0;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 0;
    }
    r->data = malloc((size_t)size + 1);
    if (r->data == NULL || fread(r->data, 1, (size_t)size, f) != (size_t)size) {
        free(r->data);
        r->data = NULL;
        fclose(f);
        return 0;
    }
    fclose(f);
    r->data[size] = '\0';
    r->pos = r->data;
    return 1;
}

/**
 * Frees the file contents; the fields of the current record become invalid.
 *
 * @param r an opened reader
 */
static inline void pqh_rsp_close(PQH_RSP *r) {
    free(r->data);
    r->data = NULL;
}

/**
 * Strips leading and trailing blanks in place.
 *
 * @param s NUL-terminated string, modified
 * @return The first non-blank character of s.
 */
static inline char *pqh_rsp_trim(char *s) {
    char *end;
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r')) {
        *--end = '\0';
    }
    return s;
}

/**
 * Reads the next record: the following `key = value` lines up to a blank line.
 *
 * @param r an opened reader
 * @return The record's number of fields, 0 at the end of the file, or -1 for a malformed line or a
 *         record with more than PQH_RSP_MAX_FIELDS fields.
 */
static inline int pqh_rsp_next(PQH_RSP *r) {
    r->n = 0;
    while (*r->pos != '\0') {
        char *line = r->pos, *nl = strchr(line, '\n'), *eq;
        if (nl != NULL) {
            *nl = '\0';
            r->pos = nl + 1;
        } else {
            r->pos = line + strlen(line);
        }
        line = pqh_rsp_trim(line);
        if (line[0] == '#') {
            continue;
        }
        if (line[0] == '\0') {
            if (r->n > 0) {
                return (int)r->n;
            }
            continue;
        }
        eq = strchr(line, '=');
        if (eq == NULL || r->n == PQH_RSP_MAX_FIELDS) {
            return -1;
        }
        *eq = '\0';
        r->keys[r->n] = pqh_rsp_trim(line);
        r->values[r->n] = pqh_rsp_trim(eq + 1);
        r->n++;
    }
    return (int)r->n;
}

/**
 * Value of a field of the current record.
 *
 * @param r reader positioned on a record
 * @param key field name
 * @return The value, or NULL if the record has no such field.
 */
static inline const char *pqh_rsp_get(const PQH_RSP *r, const char *key) {
    for (size_t i = 0; i < r->n; i++) {
        if (strcmp(r->keys[i], key) == 0) {
            return r->values[i];
        }
    }
    return NULL;
}

#endif /* PQH_TEST_RSP_H */
