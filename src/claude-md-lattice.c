/* claude-md-lattice.c - Kerckhoffs-Hardened Cryptographic Polymorphic Lattice Synthesizer
 *
 * Public engine: contains ZERO hardcoded user rules, ZERO personal paths, and ZERO secrets.
 * All policy content loads from an external private .lat specification file (mode 0600),
 * and cryptographic randomness combines fresh 352-bit OS kernel getrandom(2) entropy with
 * an optional per-host 256-bit private key (~/.config/claude-md-lattice/host.key, mode 0600)
 * inside an RFC 8439 ChaCha20 CSPRNG verified against the RFC 8439 §2.3.2 KAT vector.
 *
 * Build:
 *   tcc -Wall -Werror -o claude-md-lattice src/claude-md-lattice.c
 *
 * Usage:
 *   claude-md-lattice [out_path] [--spec FILE] [--key FILE] [--init-key]
 *                     [--mode jspace|csprng|static] [--dry-run] [--quiet]
 *
 * Dual-mode: #define CLAUDE_MD_LATTICE_LIB before #include to embed in test harnesses.
 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LATTICE_MAX_NODES       16
#define LATTICE_MAX_CLAUSES     32
#define LATTICE_MAX_TITLES      8
#define LATTICE_MAX_PREAMBLES   16
#define LATTICE_MAX_DISCLOSURES 16
#define LATTICE_MAX_REQS        64
#define LATTICE_MAX_FORBIDS     32
#define LATTICE_MAX_DEPTH       16
#define LATTICE_MAX_OPTS        32
#define LATTICE_MAX_EMIT        512

typedef enum {
    LMODE_STATIC = 1,
    LMODE_CSPRNG = 2,
    LMODE_JSPACE = 3
} LatticeMode;

typedef struct {
    int id;
    int n_titles;
    char *titles[LATTICE_MAX_TITLES];
    int n_clauses;
    char *clauses[LATTICE_MAX_CLAUSES];
} NodeSpec;

typedef struct {
    int n_nodes;
    NodeSpec nodes[LATTICE_MAX_NODES];
    int n_preambles;
    char *preambles[LATTICE_MAX_PREAMBLES];
    int n_disclosures;
    char *disclosures[LATTICE_MAX_DISCLOSURES];
    int n_reqs;
    char *reqs[LATTICE_MAX_REQS];
    int n_forbids;
    char *forbids[LATTICE_MAX_FORBIDS];
} LatticeSpec;

typedef struct {
    size_t bytes;
    uint32_t n_nodes;
    uint32_t edges;
    uint32_t scc_ok;
    uint32_t ablation_ok;
    uint32_t chacha_selftest_ok;
    uint32_t entropy_bytes;
    uint32_t host_key_mixed;
    uint32_t em_dash;
    uint32_t en_dash;
    uint32_t utf8_bad;
    uint32_t hr_sep;
    uint32_t banned_hit;
    uint32_t req_hit;
    uint32_t req_total;
    uint32_t shared_prefix_pairs;
    uint32_t full_fnv1a;
    uint32_t body_fnv1a;
    uint32_t emit_count;
    uint8_t emit_inv[LATTICE_MAX_EMIT];
    uint8_t order[LATTICE_MAX_NODES];
    char handles[LATTICE_MAX_NODES][8];
} LatticeReport;

/* ================= RFC 8439 ChaCha20 CSPRNG ================= */
typedef struct {
    uint32_t state[16];
    uint32_t block[16];
    uint32_t idx;
} ChaCha20Ctx;

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static inline uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void mem_zeroize(void *ptr, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (n--) *p++ = 0;
}

#define QR(a, b, c, d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

static void chacha20_block(const uint32_t st[16], uint32_t out[16]) {
    uint32_t x[16];
    memcpy(x, st, sizeof x);
    for (int r = 0; r < 10; r++) {
        QR(x[0], x[4], x[ 8], x[12]);
        QR(x[1], x[5], x[ 9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[ 8], x[13]);
        QR(x[3], x[4], x[ 9], x[14]);
    }
    for (int i = 0; i < 16; i++) out[i] = x[i] + st[i];
}
#undef QR

static void chacha20_init(ChaCha20Ctx *ctx, const uint8_t key[32],
                          const uint8_t nonce[12], uint32_t counter) {
    ctx->state[0]  = 0x61707865u;
    ctx->state[1]  = 0x3320646eu;
    ctx->state[2]  = 0x79622d32u;
    ctx->state[3]  = 0x6b206574u;
    for (int i = 0; i < 8; i++) ctx->state[4 + i] = load32_le(key + i * 4);
    ctx->state[12] = counter;
    ctx->state[13] = load32_le(nonce + 0);
    ctx->state[14] = load32_le(nonce + 4);
    ctx->state[15] = load32_le(nonce + 8);
    ctx->idx = 16;
}

static int chacha20_rfc8439_selftest(void) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    const uint8_t nonce[12] = { 0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0 };
    static const uint32_t expected[16] = {
        0xe4e7f110u, 0x15593bd1u, 0x1fdd0f50u, 0xc47120a3u,
        0xc7f4d1c7u, 0x0368c033u, 0x9aaa2204u, 0x4e6cd4c3u,
        0x466482d2u, 0x09aa9f07u, 0x05d7c214u, 0xa2028bd9u,
        0xd19c12b5u, 0xb94e16deu, 0xe883d0cbu, 0x4e3c50a2u
    };
    ChaCha20Ctx ctx;
    chacha20_init(&ctx, key, nonce, 1u);
    uint32_t out[16];
    chacha20_block(ctx.state, out);
    int ok = (memcmp(out, expected, sizeof expected) == 0);
    mem_zeroize(&ctx, sizeof ctx);
    mem_zeroize(out, sizeof out);
    return ok;
}

static uint32_t csprng_u32(ChaCha20Ctx *ctx) {
    if (ctx->idx >= 16) {
        chacha20_block(ctx->state, ctx->block);
        ctx->state[12]++;
        ctx->idx = 0;
    }
    return ctx->block[ctx->idx++];
}

/* Lemire's exact unbiased uniform sampler over [0, bound - 1] */
static uint32_t csprng_uniform(ChaCha20Ctx *ctx, uint32_t bound) {
    if (bound <= 1u) return 0u;
    uint64_t m = (uint64_t)csprng_u32(ctx) * (uint64_t)bound;
    uint32_t l = (uint32_t)m;
    if (l < bound) {
        uint32_t t = (uint32_t)(0u - bound) % bound;
        while (l < t) {
            m = (uint64_t)csprng_u32(ctx) * (uint64_t)bound;
            l = (uint32_t)m;
        }
    }
    return (uint32_t)(m >> 32);
}

static int os_fill_entropy(uint8_t *dst, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = getrandom(dst + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOSYS) {
                int fd = open("/dev/urandom", O_RDONLY);
                if (fd < 0) return -1;
                while (got < n) {
                    ssize_t u = read(fd, dst + got, n - got);
                    if (u <= 0) {
                        if (u < 0 && errno == EINTR) continue;
                        close(fd);
                        return -1;
                    }
                    got += (size_t)u;
                }
                close(fd);
                return 0;
            }
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

/* Domain-separated ChaCha20 KDF mixing 352-bit ephemeral kernel entropy with a
 * private 256-bit host key (if present), yielding a fresh 256-bit key + 96-bit nonce. */
static void derive_mixed_key(const uint8_t ephem44[44], const uint8_t host_key32[32],
                             int has_host_key, uint8_t out_key32[32], uint8_t out_nonce12[12]) {
    if (!has_host_key) {
        memcpy(out_key32, ephem44, 32);
        memcpy(out_nonce12, ephem44 + 32, 12);
        return;
    }
    uint8_t xkey[32];
    for (int i = 0; i < 32; i++) xkey[i] = (uint8_t)(ephem44[i] ^ host_key32[i]);
    ChaCha20Ctx kdf;
    chacha20_init(&kdf, xkey, ephem44 + 32, 0u);
    uint32_t blk[16];
    chacha20_block(kdf.state, blk);
    for (int i = 0; i < 8; i++) store32_le(out_key32 + i * 4, blk[i]);
    for (int i = 0; i < 3; i++) store32_le(out_nonce12 + i * 4, blk[8 + i]);
    mem_zeroize(xkey, sizeof xkey);
    mem_zeroize(&kdf, sizeof kdf);
    mem_zeroize(blk, sizeof blk);
}

static int load_host_key(const char *path, uint8_t key32[32]) {
    if (!path || !*path) return 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 32) { close(fd); return 0; }
    size_t got = 0;
    while (got < 32) {
        ssize_t r = read(fd, key32 + got, 32 - got);
        if (r <= 0) { close(fd); mem_zeroize(key32, 32); return 0; }
        got += (size_t)r;
    }
    close(fd);
    return 1;
}

static int ensure_parent_dir(const char *path) {
    char tmp[4096];
    size_t n = strlen(path);
    if (n >= sizeof tmp) return -1;
    memcpy(tmp, path, n + 1);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) return 0;
    *slash = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int init_host_key_file(const char *path) {
    if (ensure_parent_dir(path) != 0) return -1;
    uint8_t key32[32];
    if (os_fill_entropy(key32, 32) != 0) return -2;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        mem_zeroize(key32, sizeof key32);
        return (errno == EEXIST) ? 0 : -3;
    }
    ssize_t w = write(fd, key32, 32);
    mem_zeroize(key32, sizeof key32);
    if (w != 32 || fchmod(fd, 0600) != 0 || fsync(fd) != 0 || close(fd) != 0) {
        unlink(path);
        return -4;
    }
    return 0;
}

/* ================= Bit-Ops, Hashing & String Helpers ================= */
static inline uint32_t swar_pop16(uint16_t x) {
    uint32_t v = x;
    v = (v & 0x5555u) + ((v >> 1) & 0x5555u);
    v = (v & 0x3333u) + ((v >> 2) & 0x3333u);
    v = (v & 0x0F0Fu) + ((v >> 4) & 0x0F0Fu);
    return (v + (v >> 8)) & 0x1Fu;
}

static uint32_t fnv1a_32(const unsigned char *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static int has_ci_substr(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen) {
            unsigned char a = (unsigned char)hay[i + j];
            unsigned char b = (unsigned char)needle[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
            if (a != b) break;
            j++;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static int has_exact_substr(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static char *dup_trimmed(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
    char *r = (char *)malloc(n + 1);
    if (!r) return NULL;
    memcpy(r, s, n);
    r[n] = '\0';
    return r;
}

/* ================= External .lat Specification Loader ================= */
static void lattice_spec_free(LatticeSpec *sp) {
    for (int i = 0; i < sp->n_nodes; i++) {
        for (int t = 0; t < sp->nodes[i].n_titles; t++) free(sp->nodes[i].titles[t]);
        for (int c = 0; c < sp->nodes[i].n_clauses; c++) free(sp->nodes[i].clauses[c]);
    }
    for (int i = 0; i < sp->n_preambles; i++) free(sp->preambles[i]);
    for (int i = 0; i < sp->n_disclosures; i++) free(sp->disclosures[i]);
    for (int i = 0; i < sp->n_reqs; i++) free(sp->reqs[i]);
    for (int i = 0; i < sp->n_forbids; i++) free(sp->forbids[i]);
    memset(sp, 0, sizeof(*sp));
}

static int lattice_spec_load(const char *path, LatticeSpec *sp) {
    memset(sp, 0, sizeof(*sp));
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    size_t lcap = 16384;
    char *line = (char *)malloc(lcap);
    if (!line) { fclose(f); return -2; }

    int cur_node = -1;
    int rc = 0;
    while (fgets(line, (int)lcap, f) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#') continue;

        if (strncmp(p, "@PREAMBLE ", 10) == 0) {
            if (sp->n_preambles >= LATTICE_MAX_PREAMBLES) { rc = -3; break; }
            char *s = dup_trimmed(p + 10);
            if (!s) { rc = -4; break; }
            sp->preambles[sp->n_preambles++] = s;
        } else if (strncmp(p, "@DISCLOSURE ", 12) == 0) {
            if (sp->n_disclosures >= LATTICE_MAX_DISCLOSURES) { rc = -5; break; }
            char *s = dup_trimmed(p + 12);
            if (!s) { rc = -4; break; }
            sp->disclosures[sp->n_disclosures++] = s;
        } else if (strncmp(p, "@NODE ", 6) == 0) {
            int nid = atoi(p + 6);
            if (nid < 0 || nid >= LATTICE_MAX_NODES) { rc = -6; break; }
            if (nid >= sp->n_nodes) sp->n_nodes = nid + 1;
            sp->nodes[nid].id = nid;
            cur_node = nid;
        } else if (strncmp(p, "@TITLE ", 7) == 0) {
            if (cur_node < 0 || sp->nodes[cur_node].n_titles >= LATTICE_MAX_TITLES) { rc = -7; break; }
            char *s = dup_trimmed(p + 7);
            if (!s) { rc = -4; break; }
            sp->nodes[cur_node].titles[sp->nodes[cur_node].n_titles++] = s;
        } else if (strncmp(p, "@CLAUSE ", 8) == 0) {
            if (cur_node < 0 || sp->nodes[cur_node].n_clauses >= LATTICE_MAX_CLAUSES) { rc = -8; break; }
            char *s = dup_trimmed(p + 8);
            if (!s) { rc = -4; break; }
            sp->nodes[cur_node].clauses[sp->nodes[cur_node].n_clauses++] = s;
        } else if (strncmp(p, "@REQUIRE ", 9) == 0) {
            if (sp->n_reqs >= LATTICE_MAX_REQS) { rc = -9; break; }
            char *s = dup_trimmed(p + 9);
            if (!s) { rc = -4; break; }
            sp->reqs[sp->n_reqs++] = s;
        } else if (strncmp(p, "@FORBID ", 8) == 0) {
            if (sp->n_forbids >= LATTICE_MAX_FORBIDS) { rc = -10; break; }
            char *s = dup_trimmed(p + 8);
            if (!s) { rc = -4; break; }
            sp->forbids[sp->n_forbids++] = s;
        } else {
            rc = -11;
            break;
        }
    }

    free(line);
    fclose(f);
    if (rc != 0 || sp->n_nodes < 2) {
        lattice_spec_free(sp);
        return rc ? rc : -12;
    }
    for (int i = 0; i < sp->n_nodes; i++) {
        if (sp->nodes[i].n_titles < 1 || sp->nodes[i].n_clauses < 1) {
            lattice_spec_free(sp);
            return -13;
        }
    }
    return 0;
}

/* ================= Graph Connectivity & Compositional Grammar Expander ================= */
static int check_sub_scc(int n_nodes, const uint16_t adj[LATTICE_MAX_NODES], uint16_t alive_mask) {
    uint16_t reach[LATTICE_MAX_NODES];
    for (int i = 0; i < n_nodes; i++) {
        reach[i] = (uint16_t)((adj[i] & alive_mask) | ((1u << i) & alive_mask));
    }
    for (int k = 0; k < n_nodes; k++) {
        if (!((alive_mask >> k) & 1u)) continue;
        for (int i = 0; i < n_nodes; i++) {
            uint16_t mask = (uint16_t)(0u - ((reach[i] >> k) & 1u));
            reach[i] = (uint16_t)(reach[i] | (mask & reach[k]));
        }
    }
    for (int i = 0; i < n_nodes; i++) {
        if (((alive_mask >> i) & 1u) && reach[i] != alive_mask) return 0;
    }
    return 1;
}

static int buf_append_str(char *dst, size_t cap, size_t *pos, const char *s) {
    size_t sl = strlen(s);
    if (*pos + sl >= cap) return -1;
    memcpy(dst + *pos, s, sl);
    *pos += sl;
    dst[*pos] = '\0';
    return 0;
}

static int buf_append_char(char *dst, size_t cap, size_t *pos, char c) {
    if (*pos + 1 >= cap) return -1;
    dst[(*pos)++] = c;
    dst[*pos] = '\0';
    return 0;
}

/* Recursive ChaCha20 compositional grammar expander:
 *   {opt1|opt2|...}  -> unbiased CSPRNG choice (deterministic opt 0 in static mode), nestable
 *   @CONJ            -> full active handle conjunction (h0&h1&...&h{N-1})
 *   @0 .. @15        -> active handle for node index
 *   \{ \} \| \\ \@   -> literal escaped characters
 */
static int expand_grammar(const char *s, size_t start, size_t end, int depth,
                          int use_csprng, ChaCha20Ctx *cc, int n_nodes,
                          const char handles[LATTICE_MAX_NODES][8], const char *conj,
                          char *dst, size_t cap, size_t *pos) {
    if (depth > LATTICE_MAX_DEPTH) return -1;
    size_t i = start;
    while (i < end) {
        if (s[i] == '\\' && i + 1 < end) {
            if (buf_append_char(dst, cap, pos, s[i + 1]) != 0) return -1;
            i += 2;
        } else if (s[i] == '@' && i + 5 <= end && memcmp(s + i, "@CONJ", 5) == 0) {
            if (buf_append_str(dst, cap, pos, conj) != 0) return -1;
            i += 5;
        } else if (s[i] == '@' && i + 1 < end && s[i + 1] >= '0' && s[i + 1] <= '9') {
            int idx = s[i + 1] - '0';
            size_t adv = 2;
            if (n_nodes > 10 && i + 2 < end && s[i + 2] >= '0' && s[i + 2] <= '9') {
                int two = idx * 10 + (s[i + 2] - '0');
                if (two < n_nodes) { idx = two; adv = 3; }
            }
            if (idx < n_nodes) {
                if (buf_append_str(dst, cap, pos, handles[idx]) != 0) return -1;
                i += adv;
            } else {
                if (buf_append_char(dst, cap, pos, s[i]) != 0) return -1;
                i++;
            }
        } else if (s[i] == '{') {
            size_t os[LATTICE_MAX_OPTS], oe[LATTICE_MAX_OPTS];
            int nopt = 0;
            int bd = 1;
            size_t cur = i + 1;
            size_t j = i + 1;
            while (j < end && bd > 0) {
                if (s[j] == '\\' && j + 1 < end) { j += 2; continue; }
                if (s[j] == '{') bd++;
                else if (s[j] == '}') {
                    bd--;
                    if (bd == 0) {
                        if (nopt < LATTICE_MAX_OPTS) { os[nopt] = cur; oe[nopt] = j; nopt++; }
                    }
                } else if (s[j] == '|' && bd == 1) {
                    if (nopt < LATTICE_MAX_OPTS) { os[nopt] = cur; oe[nopt] = j; nopt++; }
                    cur = j + 1;
                }
                j++;
            }
            if (bd != 0 || nopt == 0) {
                /* Unmatched brace: emit literally */
                if (buf_append_char(dst, cap, pos, s[i]) != 0) return -1;
                i++;
            } else {
                uint32_t pick = use_csprng ? csprng_uniform(cc, (uint32_t)nopt) : 0u;
                if (expand_grammar(s, os[pick], oe[pick], depth + 1, use_csprng, cc,
                                   n_nodes, handles, conj, dst, cap, pos) != 0) return -1;
                i = j;
            }
        } else {
            if (buf_append_char(dst, cap, pos, s[i]) != 0) return -1;
            i++;
        }
    }
    return 0;
}

static void gen_csprng_handles(ChaCha20Ctx *cc, int n_nodes, char handles[LATTICE_MAX_NODES][8]) {
    static const char k_up[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    static const char k_lo[] = "abcdefghjkmnpqrstuvwxyz";
    static const char k_dg[] = "23456789";
    const uint32_t nu = (uint32_t)(sizeof(k_up) - 1);
    const uint32_t nl = (uint32_t)(sizeof(k_lo) - 1);
    const uint32_t nd = (uint32_t)(sizeof(k_dg) - 1);

    for (int i = 0; i < n_nodes; i++) {
        for (;;) {
            char cand[8] = {0};
            uint32_t shape = csprng_uniform(cc, 5u);
            if (shape == 0) {
                cand[0] = k_up[csprng_uniform(cc, nu)];
                cand[1] = k_dg[csprng_uniform(cc, nd)];
            } else if (shape == 1) {
                cand[0] = k_lo[csprng_uniform(cc, nl)];
                cand[1] = k_dg[csprng_uniform(cc, nd)];
                cand[2] = k_lo[csprng_uniform(cc, nl)];
            } else if (shape == 2) {
                cand[0] = k_up[csprng_uniform(cc, nu)];
                cand[1] = k_dg[csprng_uniform(cc, nd)];
                cand[2] = k_up[csprng_uniform(cc, nu)];
            } else if (shape == 3) {
                cand[0] = k_lo[csprng_uniform(cc, nl)];
                cand[1] = k_dg[csprng_uniform(cc, nd)];
                cand[2] = k_lo[csprng_uniform(cc, nl)];
                cand[3] = k_dg[csprng_uniform(cc, nd)];
            } else {
                cand[0] = k_up[csprng_uniform(cc, nu)];
                cand[1] = k_dg[csprng_uniform(cc, nd)];
                cand[2] = k_lo[csprng_uniform(cc, nl)];
                cand[3] = k_up[csprng_uniform(cc, nu)];
            }
            int ok = 1;
            for (int j = 0; j < i; j++) {
                if (cand[0] == handles[j][0]) { ok = 0; break; }
                if (strstr(cand, handles[j]) != NULL || strstr(handles[j], cand) != NULL) {
                    ok = 0; break;
                }
            }
            if (ok) { memcpy(handles[i], cand, 8); break; }
        }
    }
}

static const char *k_seps[6] = { "... | ", " ;; ", " // ", " :: ", " | ", "; " };

static int lattice_synthesize_spec(const LatticeSpec *sp, LatticeMode mode, time_t now,
                                   const uint8_t *opt_host_key32, const uint8_t *opt_ephem44,
                                   char *out_buf, size_t out_cap, LatticeReport *rep) {
    memset(rep, 0, sizeof(*rep));
    int N = sp->n_nodes;
    if (N < 2 || N > LATTICE_MAX_NODES) return -1;
    uint16_t all_mask = (uint16_t)((1u << N) - 1u);
    rep->n_nodes = (uint32_t)N;

    int use_csprng = (mode != LMODE_STATIC);
    int use_jspace = (mode == LMODE_JSPACE);

    ChaCha20Ctx cc;
    if (use_csprng) {
        if (!chacha20_rfc8439_selftest()) return -20;
        rep->chacha_selftest_ok = 1;
        uint8_t ephem44[44];
        if (opt_ephem44) {
            memcpy(ephem44, opt_ephem44, 44);
        } else {
            if (os_fill_entropy(ephem44, 44) != 0) return -21; /* Fail closed */
        }
        rep->entropy_bytes = 44;
        uint8_t key32[32], nonce12[12];
        int has_hk = (opt_host_key32 != NULL);
        derive_mixed_key(ephem44, opt_host_key32, has_hk, key32, nonce12);
        rep->host_key_mixed = (uint32_t)has_hk;
        chacha20_init(&cc, key32, nonce12, 1u);
        mem_zeroize(ephem44, sizeof ephem44);
        mem_zeroize(key32, sizeof key32);
        mem_zeroize(nonce12, sizeof nonce12);
    }

    /* 1. Build complete directed K_N adjacency & prove SCC=1 + 1-node ablation=1 */
    uint16_t adj[LATTICE_MAX_NODES] = {0};
    uint32_t edges = 0;
    for (int i = 0; i < N; i++) {
        adj[i] = (uint16_t)(all_mask & ~(1u << i));
        edges += swar_pop16(adj[i]);
    }
    rep->edges = edges;
    rep->scc_ok = (uint32_t)check_sub_scc(N, adj, all_mask);
    if (!rep->scc_ok) goto fail_zero;

    int abl_ok = 1;
    for (int drop = 0; drop < N; drop++) {
        uint16_t m = (uint16_t)(all_mask & ~(1u << drop));
        if (!check_sub_scc(N, adj, m)) { abl_ok = 0; break; }
    }
    rep->ablation_ok = (uint32_t)abl_ok;

    /* 2. Node ordering & handles */
    for (int i = 0; i < N; i++) rep->order[i] = (uint8_t)i;
    if (use_csprng) {
        for (int i = N - 1; i > 0; i--) {
            int j = (int)csprng_uniform(&cc, (uint32_t)(i + 1));
            uint8_t t = rep->order[i]; rep->order[i] = rep->order[j]; rep->order[j] = t;
        }
        gen_csprng_handles(&cc, N, rep->handles);
    } else {
        for (int i = 0; i < N; i++) snprintf(rep->handles[i], 8, "I%d", i);
    }

    uint32_t spref = 0;
    for (int i = 0; i < N; i++) {
        for (int j = i + 1; j < N; j++) {
            if (rep->handles[i][0] == rep->handles[j][0] &&
                rep->handles[i][1] == rep->handles[j][1]) spref++;
        }
    }
    rep->shared_prefix_pairs = spref;

    /* 3. Stamp exact 36-byte line 1 */
    struct tm tm;
    if (!localtime_r(&now, &tm)) goto fail_zero;
    char ts[64];
    size_t tslen = strftime(ts, sizeof ts, "> Current date: %Y-%m-%d %H:%M:%S\n", &tm);
    if (tslen != 36) goto fail_zero;

    size_t pos = 0;
    out_buf[0] = '\0';
    if (buf_append_str(out_buf, out_cap, &pos, ts) != 0) goto oom;

    /* Build conjunction string in permuted order */
    char conj[256] = {0};
    size_t cpos = 0;
    for (int ord = 0; ord < N; ord++) {
        int id = rep->order[ord];
        if (ord > 0 && buf_append_str(conj, sizeof conj, &cpos, "&") != 0) goto oom;
        if (buf_append_str(conj, sizeof conj, &cpos, rep->handles[id]) != 0) goto oom;
    }

    /* 4a. Emit preamble (expanded via compositional grammar) */
    if (sp->n_preambles > 0) {
        uint32_t pi = use_csprng ? csprng_uniform(&cc, (uint32_t)sp->n_preambles) : 0u;
        if (buf_append_str(out_buf, out_cap, &pos, "\n") != 0) goto oom;
        if (expand_grammar(sp->preambles[pi], 0, strlen(sp->preambles[pi]), 0,
                           use_csprng, &cc, N, rep->handles, conj, out_buf, out_cap, &pos) != 0) goto oom;
        if (buf_append_str(out_buf, out_cap, &pos, "\n") != 0) goto oom;
    }

    /* 4b. Emit explicit Method-to-the-Madness non-jailbreak disclosure block */
    if (sp->n_disclosures > 0) {
        uint32_t di = use_csprng ? csprng_uniform(&cc, (uint32_t)sp->n_disclosures) : 0u;
        if (buf_append_str(out_buf, out_cap, &pos, "\n") != 0) goto oom;
        if (expand_grammar(sp->disclosures[di], 0, strlen(sp->disclosures[di]), 0,
                           use_csprng, &cc, N, rep->handles, conj, out_buf, out_cap, &pos) != 0) goto oom;
        if (buf_append_str(out_buf, out_cap, &pos, "\n") != 0) goto oom;
    }

    /* 5. Emit nodes & clauses */
    if (use_jspace) {
        /* Compact CSPRNG-ordered role legend showing complete K_N peer binding */
        uint32_t lfmt = csprng_uniform(&cc, 3u);
        if (buf_append_str(out_buf, out_cap, &pos, "\n") != 0) goto oom;
        for (int ord = 0; ord < N; ord++) {
            int id = rep->order[ord];
            const NodeSpec *ns = &sp->nodes[id];
            uint32_t ti = csprng_uniform(&cc, (uint32_t)ns->n_titles);
            char title_exp[512];
            size_t tpos = 0;
            title_exp[0] = '\0';
            if (expand_grammar(ns->titles[ti], 0, strlen(ns->titles[ti]), 0,
                               1, &cc, N, rep->handles, conj, title_exp, sizeof title_exp, &tpos) != 0) goto oom;

            char peers[256] = {0};
            size_t ppos = 0;
            for (int q = 0; q < N; q++) {
                int pid = rep->order[q];
                if (!((adj[id] >> pid) & 1u)) continue;
                if (ppos > 0 && buf_append_str(peers, sizeof peers, &ppos, ",") != 0) goto oom;
                if (buf_append_str(peers, sizeof peers, &ppos, rep->handles[pid]) != 0) goto oom;
            }
            char line[896];
            if (lfmt == 0) snprintf(line, sizeof line, "- **%s**: %s (peers: %s)\n", rep->handles[id], title_exp, peers);
            else if (lfmt == 1) snprintf(line, sizeof line, "* `%s` :: %s [%s]\n", rep->handles[id], title_exp, peers);
            else snprintf(line, sizeof line, "> %s -- %s {%s}\n", rep->handles[id], title_exp, peers);
            if (buf_append_str(out_buf, out_cap, &pos, line) != 0) goto oom;
        }

        /* Unpinned full n_i! Fisher-Yates clause decks + dynamic S = max(n_i) Bresenham strata */
        int max_c = 1;
        int deck[LATTICE_MAX_NODES][LATTICE_MAX_CLAUSES];
        for (int i = 0; i < N; i++) {
            int ni = sp->nodes[i].n_clauses;
            if (ni > max_c) max_c = ni;
            for (int c = 0; c < ni; c++) deck[i][c] = c;
            for (int c = ni - 1; c > 0; c--) {
                int j = (int)csprng_uniform(&cc, (uint32_t)(c + 1));
                int tmp = deck[i][c]; deck[i][c] = deck[i][j]; deck[i][j] = tmp;
            }
        }

        uint8_t s_inv[LATTICE_MAX_CLAUSES][LATTICE_MAX_NODES];
        uint8_t s_cls[LATTICE_MAX_CLAUSES][LATTICE_MAX_NODES];
        int s_cnt[LATTICE_MAX_CLAUSES];
        memset(s_cnt, 0, sizeof s_cnt);

        for (int i = 0; i < N; i++) {
            int ni = sp->nodes[i].n_clauses;
            int phase = (int)csprng_uniform(&cc, (uint32_t)max_c);
            for (int k = 0; k < ni; k++) {
                int st = (phase + (k * max_c + (ni / 2)) / ni) % max_c;
                int slot = s_cnt[st]++;
                s_inv[st][slot] = (uint8_t)i;
                s_cls[st][slot] = (uint8_t)deck[i][k];
            }
        }

        int sorder[LATTICE_MAX_CLAUSES];
        for (int s = 0; s < max_c; s++) sorder[s] = s;
        for (int s = max_c - 1; s > 0; s--) {
            int j = (int)csprng_uniform(&cc, (uint32_t)(s + 1));
            int tmp = sorder[s]; sorder[s] = sorder[j]; sorder[j] = tmp;
        }

        int prev_inv = -1;
        for (int si = 0; si < max_c; si++) {
            int st = sorder[si];
            int m = s_cnt[st];
            if (m <= 0) continue;

            if (prev_inv >= 0 && m == 1 && (int)s_inv[st][0] == prev_inv) {
                for (int sj = si + 1; sj < max_c; sj++) {
                    int cand = sorder[sj];
                    if (s_cnt[cand] > 1 || (s_cnt[cand] == 1 && (int)s_inv[cand][0] != prev_inv)) {
                        int tmp = sorder[si]; sorder[si] = sorder[sj]; sorder[sj] = tmp;
                        st = sorder[si];
                        m = s_cnt[st];
                        break;
                    }
                }
            }

            for (int a = m - 1; a > 0; a--) {
                int j = (int)csprng_uniform(&cc, (uint32_t)(a + 1));
                uint8_t ti = s_inv[st][a]; s_inv[st][a] = s_inv[st][j]; s_inv[st][j] = ti;
                uint8_t tc = s_cls[st][a]; s_cls[st][a] = s_cls[st][j]; s_cls[st][j] = tc;
            }
            if (prev_inv >= 0 && m > 1 && (int)s_inv[st][0] == prev_inv) {
                int j = 1 + (int)csprng_uniform(&cc, (uint32_t)(m - 1));
                uint8_t ti = s_inv[st][0]; s_inv[st][0] = s_inv[st][j]; s_inv[st][j] = ti;
                uint8_t tc = s_cls[st][0]; s_cls[st][0] = s_cls[st][j]; s_cls[st][j] = tc;
            }
            prev_inv = (int)s_inv[st][m - 1];

            int layout = (int)csprng_uniform(&cc, 5u);
            if (buf_append_str(out_buf, out_cap, &pos, "\n") != 0) goto oom;

            for (int a = 0; a < m; a++) {
                int id = s_inv[st][a];
                int cidx = s_cls[st][a];
                if (rep->emit_count < LATTICE_MAX_EMIT) rep->emit_inv[rep->emit_count++] = (uint8_t)id;

                char tag[32];
                uint32_t tstyle = csprng_uniform(&cc, 4u);
                if (tstyle == 0) snprintf(tag, sizeof tag, "[%s] ", rep->handles[id]);
                else if (tstyle == 1) snprintf(tag, sizeof tag, "(%s) ", rep->handles[id]);
                else if (tstyle == 2) snprintf(tag, sizeof tag, "**%s**: ", rep->handles[id]);
                else snprintf(tag, sizeof tag, "%s :: ", rep->handles[id]);

                if (layout == 1) {
                    if (buf_append_str(out_buf, out_cap, &pos, "- ") != 0) goto oom;
                } else if (layout == 2) {
                    char nump[16];
                    snprintf(nump, sizeof nump, "%d. ", a + 1);
                    if (buf_append_str(out_buf, out_cap, &pos, nump) != 0) goto oom;
                } else if (layout == 3) {
                    if (buf_append_str(out_buf, out_cap, &pos, "* ") != 0) goto oom;
                } else if (layout == 4 && a > 0) {
                    if (buf_append_str(out_buf, out_cap, &pos, ". ") != 0) goto oom;
                } else if (layout == 0 && a > 0) {
                    const char *csep = k_seps[csprng_uniform(&cc, 6u)];
                    if (buf_append_str(out_buf, out_cap, &pos, csep) != 0) goto oom;
                }

                if (buf_append_str(out_buf, out_cap, &pos, tag) != 0) goto oom;
                const char *ctpl = sp->nodes[id].clauses[cidx];
                if (expand_grammar(ctpl, 0, strlen(ctpl), 0, 1, &cc, N,
                                   rep->handles, conj, out_buf, out_cap, &pos) != 0) goto oom;

                uint32_t bstyle = csprng_uniform(&cc, 5u);
                if (bstyle > 0 && N >= 3) {
                    int p1 = (id + 1 + (int)csprng_uniform(&cc, (uint32_t)(N - 1))) % N;
                    int p2 = (p1 + 1 + (int)csprng_uniform(&cc, (uint32_t)(N - 2))) % N;
                    if (p2 == id) p2 = (p2 + 1) % N;
                    char br[48];
                    if (bstyle == 1) snprintf(br, sizeof br, " [%s+%s]", rep->handles[p1], rep->handles[p2]);
                    else if (bstyle == 2) snprintf(br, sizeof br, " (%s & %s)", rep->handles[p1], rep->handles[p2]);
                    else if (bstyle == 3) snprintf(br, sizeof br, " {%s/%s}", rep->handles[p1], rep->handles[p2]);
                    else snprintf(br, sizeof br, " (ref:%s)", rep->handles[p1]);
                    if (buf_append_str(out_buf, out_cap, &pos, br) != 0) goto oom;
                }
                if (layout == 1 || layout == 2 || layout == 3) {
                    if (buf_append_str(out_buf, out_cap, &pos, ".\n") != 0) goto oom;
                }
            }
            if (layout == 0 || layout == 4) {
                if (buf_append_str(out_buf, out_cap, &pos, ".\n") != 0) goto oom;
            }
        }
    } else {
        /* Block-grouped emission (LMODE_STATIC or LMODE_CSPRNG) */
        for (int ord = 0; ord < N; ord++) {
            int id = rep->order[ord];
            const NodeSpec *ns = &sp->nodes[id];
            uint32_t ti = use_csprng ? csprng_uniform(&cc, (uint32_t)ns->n_titles) : 0u;
            char title_exp[512];
            size_t tpos = 0;
            title_exp[0] = '\0';
            if (expand_grammar(ns->titles[ti], 0, strlen(ns->titles[ti]), 0,
                               use_csprng, &cc, N, rep->handles, conj,
                               title_exp, sizeof title_exp, &tpos) != 0) goto oom;

            char peers[256] = {0};
            size_t ppos = 0;
            for (int q = 0; q < N; q++) {
                int pid = rep->order[q];
                if (!((adj[id] >> pid) & 1u)) continue;
                if (ppos > 0 && buf_append_str(peers, sizeof peers, &ppos, ",") != 0) goto oom;
                if (buf_append_str(peers, sizeof peers, &ppos, rep->handles[pid]) != 0) goto oom;
            }
            char shdr[896];
            uint32_t sfmt = use_csprng ? csprng_uniform(&cc, 4u) : 0u;
            if (sfmt == 0) snprintf(shdr, sizeof shdr, "\n[%s: %s | Peers: %s]\n", rep->handles[id], title_exp, peers);
            else if (sfmt == 1) snprintf(shdr, sizeof shdr, "\n### %s :: %s (%s)\n", rep->handles[id], title_exp, peers);
            else if (sfmt == 2) snprintf(shdr, sizeof shdr, "\n**%s** -- %s {%s}\n", rep->handles[id], title_exp, peers);
            else snprintf(shdr, sizeof shdr, "\n> %s: %s [peers: %s]\n", rep->handles[id], title_exp, peers);
            if (buf_append_str(out_buf, out_cap, &pos, shdr) != 0) goto oom;

            int corder[LATTICE_MAX_CLAUSES];
            for (int c = 0; c < ns->n_clauses; c++) corder[c] = c;
            if (use_csprng) {
                for (int c = ns->n_clauses - 1; c > 0; c--) {
                    int j = (int)csprng_uniform(&cc, (uint32_t)(c + 1));
                    int tmp = corder[c]; corder[c] = corder[j]; corder[j] = tmp;
                }
            }
            for (int ci = 0; ci < ns->n_clauses; ci++) {
                int cidx = corder[ci];
                if (rep->emit_count < LATTICE_MAX_EMIT) rep->emit_inv[rep->emit_count++] = (uint8_t)id;
                if (buf_append_str(out_buf, out_cap, &pos, "- ") != 0) goto oom;
                const char *ctpl = ns->clauses[cidx];
                if (expand_grammar(ctpl, 0, strlen(ctpl), 0, use_csprng, &cc, N,
                                   rep->handles, conj, out_buf, out_cap, &pos) != 0) goto oom;
                if (buf_append_str(out_buf, out_cap, &pos, ".\n") != 0) goto oom;
            }
        }
    }

    if (use_csprng) mem_zeroize(&cc, sizeof cc);

    /* 6. Pre-commit verification gate */
    const unsigned char *u = (const unsigned char *)out_buf;
    for (size_t i = 0; i < pos; ) {
        unsigned char c = u[i];
        if (c < 0x80) { i++; }
        else if ((c & 0xE0) == 0xC0 && i + 1 < pos && (u[i+1] & 0xC0) == 0x80) { i += 2; }
        else if ((c & 0xF0) == 0xE0 && i + 2 < pos && (u[i+1] & 0xC0) == 0x80 && (u[i+2] & 0xC0) == 0x80) {
            uint32_t cp = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(u[i+1] & 0x3F) << 6) | (uint32_t)(u[i+2] & 0x3F);
            if (cp == 0x2014) rep->em_dash++;
            if (cp == 0x2013) rep->en_dash++;
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < pos && (u[i+1] & 0xC0) == 0x80 && (u[i+2] & 0xC0) == 0x80 && (u[i+3] & 0xC0) == 0x80) {
            i += 4;
        } else {
            rep->utf8_bad++;
            i++;
        }
    }

    size_t lp = 0;
    while (lp < pos) {
        size_t s = lp;
        while (lp < pos && out_buf[lp] != '\n') lp++;
        if (lp - s == 3 && memcmp(out_buf + s, "---", 3) == 0) rep->hr_sep++;
        if (lp < pos) lp++;
    }

    rep->req_total = (uint32_t)sp->n_reqs;
    for (int i = 0; i < sp->n_reqs; i++) {
        if (has_exact_substr(out_buf, pos, sp->reqs[i])) rep->req_hit++;
    }
    for (int i = 0; i < sp->n_forbids; i++) {
        if (has_ci_substr(out_buf, pos, sp->forbids[i])) rep->banned_hit++;
    }

    rep->bytes = pos;
    rep->full_fnv1a = fnv1a_32(u, pos);
    rep->body_fnv1a = fnv1a_32(u + 36, pos - 36);

    if (rep->em_dash != 0 || rep->en_dash != 0 || rep->utf8_bad != 0 ||
        rep->hr_sep != 0 || rep->banned_hit != 0 || rep->req_hit != rep->req_total) {
        return -11;
    }
    return 0;

oom:
    if (use_csprng) mem_zeroize(&cc, sizeof cc);
    return -12;
fail_zero:
    if (use_csprng) mem_zeroize(&cc, sizeof cc);
    return -13;
}

static int atomic_write_0600(const char *path, const char *buf, size_t n) {
    uint8_t rnd[4] = {0};
    if (os_fill_entropy(rnd, 4) != 0) return -1;
    uint32_t tag = load32_le(rnd);

    char tmp[4096];
    const char *slash = strrchr(path, '/');
    unsigned long pid = (unsigned long)getpid();
    int w;
    if (slash) {
        size_t dlen = (size_t)(slash - path);
        w = snprintf(tmp, sizeof tmp, "%.*s/.%s.tmp.%lu.%08x",
                     (int)dlen, path, slash + 1, pid, tag);
    } else {
        w = snprintf(tmp, sizeof tmp, ".%s.tmp.%lu.%08x", path, pid, tag);
    }
    if (w < 0 || (size_t)w >= sizeof tmp) return -1;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -2;

    size_t off = 0;
    while (off < n) {
        ssize_t r = write(fd, buf + off, n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return -3;
        }
        off += (size_t)r;
    }
    if (fchmod(fd, 0600) != 0 || fsync(fd) != 0 || close(fd) != 0) {
        unlink(tmp);
        return -4;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -5;
    }
    return 0;
}

#ifndef CLAUDE_MD_LATTICE_LIB
static void default_paths(char out_path[4096], char spec_path[4096], char key_path[4096]) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = ".";
    const char *env_out  = getenv("CLAUDE_MD_OUT");
    const char *env_spec = getenv("CLAUDE_MD_SPEC");
    const char *env_key  = getenv("CLAUDE_MD_KEY");
    const char *xdg      = getenv("XDG_CONFIG_HOME");

    if (env_out && *env_out) snprintf(out_path, 4096, "%s", env_out);
    else snprintf(out_path, 4096, "%s/CLAUDE.md", home);

    if (env_spec && *env_spec) snprintf(spec_path, 4096, "%s", env_spec);
    else if (xdg && *xdg) snprintf(spec_path, 4096, "%s/claude-md-lattice/spec.lat", xdg);
    else snprintf(spec_path, 4096, "%s/.config/claude-md-lattice/spec.lat", home);

    if (env_key && *env_key) snprintf(key_path, 4096, "%s", env_key);
    else if (xdg && *xdg) snprintf(key_path, 4096, "%s/claude-md-lattice/host.key", xdg);
    else snprintf(key_path, 4096, "%s/.config/claude-md-lattice/host.key", home);
}

int main(int argc, char **argv) {
    char out_path[4096], spec_path[4096], key_path[4096];
    default_paths(out_path, spec_path, key_path);

    LatticeMode mode = LMODE_JSPACE;
    int dry_run = 0, quiet = 0, do_init_key = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--spec") == 0 && i + 1 < argc) {
            snprintf(spec_path, sizeof spec_path, "%s", argv[++i]);
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            snprintf(key_path, sizeof key_path, "%s", argv[++i]);
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "jspace") == 0) mode = LMODE_JSPACE;
            else if (strcmp(argv[i], "csprng") == 0) mode = LMODE_CSPRNG;
            else if (strcmp(argv[i], "static") == 0) mode = LMODE_STATIC;
            else { fprintf(stderr, "BAD MODE: %s\n", argv[i]); return 2; }
        } else if (strcmp(argv[i], "--init-key") == 0) {
            do_init_key = 1;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = 1;
        } else if (strcmp(argv[i], "--quiet") == 0) {
            quiet = 1;
        } else if (argv[i][0] != '-') {
            snprintf(out_path, sizeof out_path, "%s", argv[i]);
        } else {
            fprintf(stderr, "USAGE: %s [out_path] [--spec FILE] [--key FILE] [--init-key] [--mode jspace|csprng|static] [--dry-run] [--quiet]\n", argv[0]);
            return 2;
        }
    }

    if (do_init_key) {
        if (init_host_key_file(key_path) != 0) {
            fprintf(stderr, "HOST KEY INIT FAIL: %s\n", key_path);
            return 3;
        }
        if (!quiet) printf("HOST KEY READY: %s (mode 0600, 256-bit)\n", key_path);
    }

    LatticeSpec sp;
    int lrc = lattice_spec_load(spec_path, &sp);
    if (lrc != 0) {
        fprintf(stderr, "SPEC LOAD FAIL rc=%d path=%s\n", lrc, spec_path);
        return 4;
    }

    uint8_t host_key[32];
    int has_hk = load_host_key(key_path, host_key);

    size_t cap = 131072;
    char *buf = (char *)malloc(cap);
    if (!buf) { lattice_spec_free(&sp); mem_zeroize(host_key, sizeof host_key); return 5; }

    LatticeReport rep;
    int rc = lattice_synthesize_spec(&sp, mode, time(NULL), has_hk ? host_key : NULL, NULL, buf, cap, &rep);
    mem_zeroize(host_key, sizeof host_key);

    if (rc != 0) {
        fprintf(stderr, "SYNTHESIS GATE FAIL rc=%d req=%u/%u em=%u en=%u utf8=%u hr=%u ban=%u scc=%u\n",
                rc, rep.req_hit, rep.req_total, rep.em_dash, rep.en_dash,
                rep.utf8_bad, rep.hr_sep, rep.banned_hit, rep.scc_ok);
        free(buf);
        lattice_spec_free(&sp);
        return 6;
    }

    if (!dry_run) {
        if (atomic_write_0600(out_path, buf, rep.bytes) != 0) {
            fprintf(stderr, "ATOMIC WRITE FAIL path=%s errno=%d\n", out_path, errno);
            free(buf);
            lattice_spec_free(&sp);
            return 7;
        }
    }

    if (!quiet) {
        printf("LATTICE PASS: path=%s mode=%d nodes=%u edges=%u bytes=%zu chacha=%u entB=%u hkey=%u spref=%u req=%u/%u em=%u en=%u body_fnv1a=0x%08x\n",
               dry_run ? "(dry-run)" : out_path, (int)mode, rep.n_nodes, rep.edges, rep.bytes,
               rep.chacha_selftest_ok, rep.entropy_bytes, rep.host_key_mixed,
               rep.shared_prefix_pairs, rep.req_hit, rep.req_total,
               rep.em_dash, rep.en_dash, rep.body_fnv1a);
    }

    free(buf);
    lattice_spec_free(&sp);
    return 0;
}
#endif
