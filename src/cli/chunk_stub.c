/* Not built yet: every call fails (the tests come first). */
#include "chunk.h"
#include "belay/error.h"

size_t chunk_zbound(size_t n) {
    (void)n;
    return 0;
}

void chunk_hdr_put(uint8_t out[CHUNK_HDR_LEN], const struct chunk_hdr *h) {
    (void)out;
    (void)h;
}

int chunk_hdr_get(const uint8_t in[CHUNK_HDR_LEN], const char *what, struct chunk_hdr *h) {
    (void)in;
    (void)what;
    (void)h;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

uint32_t chunk_crc32(const void *p, size_t n) {
    (void)p;
    (void)n;
    return 0;
}

void chunk_name(enum chunk_kind kind, const void *payload, size_t len, uint8_t out[CHUNK_NAME_LEN]) {
    (void)kind;
    (void)payload;
    (void)len;
    (void)out;
}

void chunk_hex(const uint8_t name[CHUNK_NAME_LEN], char out[65]) {
    (void)name;
    (void)out;
}

int chunk_unhex(const char *hex, uint8_t name[CHUNK_NAME_LEN]) {
    (void)hex;
    (void)name;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_object_build(enum chunk_kind kind, const void *payload, size_t len, uint32_t nitems, uint8_t **out, size_t *out_len) {
    (void)kind;
    (void)payload;
    (void)len;
    (void)nitems;
    (void)out;
    (void)out_len;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_deflate(const void *in, size_t len, uint8_t **out, size_t *out_len) {
    (void)in;
    (void)len;
    (void)out;
    (void)out_len;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

void chunk_estate_init(struct chunk_estate *st) {
    (void)st;
}

int chunk_items_begin(struct chunk_items *it, const uint8_t *frame, size_t len) {
    (void)it;
    (void)frame;
    (void)len;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_items_next(struct chunk_items *it, struct chunk_item *item, struct belay_entry *e) {
    (void)it;
    (void)item;
    (void)e;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_store_open(int dir_fd, const char *dir, bool write, struct chunk_store **out) {
    (void)dir_fd;
    (void)dir;
    (void)write;
    (void)out;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

void chunk_store_close(struct chunk_store *s) {
    (void)s;
}

const struct chunk_store_stats *chunk_store_stats(const struct chunk_store *s) {
    (void)s;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return NULL;
}

int chunk_store_put(struct chunk_store *s, enum chunk_kind kind, const void *payload, size_t len, uint32_t nitems, uint8_t name[CHUNK_NAME_LEN]) {
    (void)s;
    (void)kind;
    (void)payload;
    (void)len;
    (void)nitems;
    (void)name;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_store_get(struct chunk_store *s, const uint8_t name[CHUNK_NAME_LEN], struct chunk_obj *o) {
    (void)s;
    (void)name;
    (void)o;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

void chunk_obj_free(struct chunk_obj *o) {
    (void)o;
}

int chunk_store_sync(struct chunk_store *s) {
    (void)s;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_root_parse(const char *rec, size_t len, const char *what, struct chunk_root *r) {
    (void)rec;
    (void)len;
    (void)what;
    (void)r;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_root_format(struct chunk_root *r, const char *header, size_t header_len, const char *trailer, size_t trailer_len) {
    (void)r;
    (void)header;
    (void)header_len;
    (void)trailer;
    (void)trailer_len;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

void chunk_root_sha256(const struct chunk_root *r, char hex[65]) {
    (void)r;
    (void)hex;
}

int chunk_root_load(int dir_fd, const char *name, const char *what, const char *want_sha256, struct chunk_root *r) {
    (void)dir_fd;
    (void)name;
    (void)what;
    (void)want_sha256;
    (void)r;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_root_publish(int dir_fd, const char *name, const char *what, const struct chunk_root *r) {
    (void)dir_fd;
    (void)name;
    (void)what;
    (void)r;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

void chunk_root_free(struct chunk_root *r) {
    (void)r;
}

struct chunk_enc *chunk_enc_new(struct chunk_store *s) {
    (void)s;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return NULL;
}

int chunk_enc_line(struct chunk_enc *e, const char *line, size_t len) {
    (void)e;
    (void)line;
    (void)len;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_enc_finish(struct chunk_enc *e, struct chunk_root *out) {
    (void)e;
    (void)out;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

const struct chunk_enc_stats *chunk_enc_stats(const struct chunk_enc *e) {
    (void)e;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return NULL;
}

void chunk_enc_free(struct chunk_enc *e) {
    (void)e;
}

int chunk_encode_file(struct chunk_store *s, FILE *in, struct chunk_root *out) {
    (void)s;
    (void)in;
    (void)out;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

struct chunk_reader *chunk_reader_open(struct chunk_store *s, const struct chunk_root *r) {
    (void)s;
    (void)r;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return NULL;
}

int chunk_reader_next(struct chunk_reader *rd, const char **line, size_t *len) {
    (void)rd;
    (void)line;
    (void)len;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

size_t chunk_reader_peak(const struct chunk_reader *rd) {
    (void)rd;
    return 0;
}

void chunk_reader_free(struct chunk_reader *rd) {
    (void)rd;
}

int chunk_root_check(struct chunk_store *s, const struct chunk_root *r) {
    (void)s;
    (void)r;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}

int chunk_root_write(struct chunk_store *s, const struct chunk_root *r, FILE *out) {
    (void)s;
    (void)r;
    (void)out;
    belay_err_set(BELAY_ERR_UNSUPPORTED, 0, "chunk manifests: not built");
    return -1;
}
