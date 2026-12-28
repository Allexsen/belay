/*
 *  One entry as one canonical NDJSON line (manifest format v1).
 */
#include "serialize.h"
#include "schema/entry.h"

#include "belay/error.h"
#include "belay/json.h"

#include <stdbool.h>
#include <string.h>

/* What is written so far: every write leaves room for a NUL. */
struct out { char *p; size_t w, cap; };

static int put(struct out *o, const char *s, size_t n) {
    if (n >= o->cap - o->w) {
        belay_err_set(BELAY_ERR_RANGE, 0, "manifest: entry exceeds %zu bytes", o->cap);
        return -1;
    }
    memcpy(o->p + o->w, s, n);
    o->w += n;
    return 0;
}

/* `"key":` and what opens the value. */
static int put_key(struct out *o, const char *key, const char *then) {
    return put(o, "\"", 1) == -1 || put(o, key, strlen(key)) == -1 || put(o, "\":", 2) == -1 ? -1 : put(o, then, strlen(then));
}

static int put_u64(struct out *o, const char *key, uint64_t v, bool minus) {
    char d[21];
    size_t at = sizeof d;
    do d[--at] = (char)('0' + v % 10); while ((v /= 10) != 0);
    if (minus) d[--at] = '-';
    return put_key(o, key, "") == -1 ? -1 : put(o, d + at, sizeof d - at);
}

static int put_i64(struct out *o, const char *key, int64_t v) {
    return put_u64(o, key, v < 0 ? 0 - (uint64_t)v : (uint64_t)v, v < 0);
}

static int put_quoted(struct out *o, const char *key, const char *text) {
    return put_key(o, key, "\"") == -1 || put(o, text, strlen(text)) == -1 ? -1 : put(o, "\"", 1);
}

/* `len` raw bytes as a JSON string value under `key`, or as base64
 * under `key_b64` when they are not valid UTF-8. */
static int put_bytes(struct out *o, const char *key, const char *key_b64, const char *bytes, size_t len) {
    const bool utf8 = belay_utf8_valid(bytes, len);
    if (put_key(o, utf8 ? key : key_b64, "\"") == -1) return -1;
    if (utf8) {
        size_t plain = 0;               /* nothing to escape in most */
        while (plain < len && (unsigned char)bytes[plain] >= 0x20 && bytes[plain] != '"' && bytes[plain] != '\\') plain++;
        if (put(o, bytes, plain) == -1 || (plain < len && belay_json_escape(o->p + o->w, o->cap - o->w, bytes + plain, len - plain) == -1))
            return -1;
        if (plain < len) o->w += strlen(o->p + o->w);
    } else {
        if (belay_base64_encode(o->p + o->w, o->cap - o->w, bytes, len) == -1) return -1;
        o->w += strlen(o->p + o->w);
    }
    return put(o, "\"", 1);
}

/* One field, key included. Fields are encoded in the schema's order
 * (entry.c); byte strings use their base64 spelling when not UTF-8. */
static int put_field(const struct belay_entry *e, enum entry_field f, struct out *o) {
    const char *k = ENTRY_FIELDS[f].name, *alt = ENTRY_FIELDS[f].alt;
    switch (f) {
    case F_PATH:   return put_bytes(o, k, alt, e->path, e->path_len);
    case F_LINK_TARGET: return put_bytes(o, k, alt, e->link_target, e->link_target_len);
    case F_TYPE:   return put_quoted(o, k, ENTRY_TYPES[e->type].name);
    case F_MODE:   return put_u64(o, k, e->mode, false);
    case F_UID:    return put_u64(o, k, e->uid, false);
    case F_GID:    return put_u64(o, k, e->gid, false);
    case F_SIZE:   return put_u64(o, k, e->size, false);
    case F_MTIME:  return put_i64(o, k, e->mtime_ns);
    case F_CTIME:  return put_i64(o, k, e->ctime_ns);
    case F_INO:    return put_u64(o, k, e->ino, false);
    case F_DEV:    return put_u64(o, k, e->dev, false);
    case F_NLINK:  return put_u64(o, k, e->nlink, false);
    case F_IFLAGS: return put_u64(o, k, e->iflags, false);
    case F_RDEV:   return put_u64(o, k, e->rdev, false);
    case F_CAPS:   return put_quoted(o, k, e->caps_hex);
    case F_XATTRS:
        return put_key(o, k, "[") == -1 || put(o, e->xattrs, strlen(e->xattrs)) == -1 ? -1 : put(o, "]", 1);
    case F_XATTRS_SHA256: return put_quoted(o, k, e->xattrs_sha256_hex);
    case F_SHA256: return put_quoted(o, k, e->sha256_hex);
    case F_STORED: return put_quoted(o, k, e->stored_hex);
    case F_XATTRS_UNKNOWN: case F_UNVERIFIED: case F_UNSTABLE: case F_TARGET_OUTSIDE:
    case F_MOUNT: case F_UNREADABLE: case F_RACED: case F_WRITER_OPEN:
    case F_NOT_READ: case F_PARTIAL: case F_META: case F_SEALED:
        return put_key(o, k, "true");                           /* the flags */
    case F_COUNT:
        break;
    }
    belay_err_set(BELAY_ERR_INTERNAL, 0, "manifest: internal error: no encoder for field %d", (int)f);
    return -1;
}

int entry_put_field(const struct belay_entry *e, enum entry_field f, char *buf, size_t cap, size_t *w) {
    struct out o = { buf, *w, cap };
    if (put_field(e, f, &o) == -1) return -1;
    buf[o.w] = '\0';
    *w = o.w;
    return 0;
}

int entry_serialize(const struct belay_entry *e, char *buf, size_t cap, size_t *len) {
    const uint32_t present = entry_present(e);
    struct out o = { buf, 0, cap };
    if (put(&o, "{", 1) == -1) return -1;
    for (int f = 0; f < F_COUNT; f++) {
        if (!(present & FBIT(f))) continue;
        if (f > 0 && put(&o, ",", 1) == -1) return -1;
        if (put_field(e, (enum entry_field)f, &o) == -1) return -1;
    }
    if (put(&o, "}\n", 2) == -1) return -1;
    buf[o.w] = '\0';
    *len = o.w;
    return 0;
}
