/* test_lattice.c - Kerckhoffs cryptographic, public-grammar, and J-space test suite */
#define CLAUDE_MD_LATTICE_LIB
#include "../src/claude-md-lattice.c"
#include <math.h>

#define N_TICKS 256
#define N_DEDUP 64
#define N_TIMING 100
#define MAX_DOC 65536
#define MAX_WORDS 4096

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static size_t tok_words(const char *s, size_t n, uint64_t *wh, size_t cap) {
    size_t cnt = 0, i = 0;
    while (i < n && cnt < cap) {
        while (i < n && (unsigned char)s[i] <= 32) i++;
        if (i >= n) break;
        uint64_t h = 14695981039346656037ULL;
        while (i < n && (unsigned char)s[i] > 32) {
            unsigned char c = (unsigned char)s[i++];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
            h ^= c; h *= 1099511628211ULL;
        }
        wh[cnt++] = h;
    }
    return cnt;
}

static size_t mk_shingles(const uint64_t *w, size_t nw, int k, uint64_t *out) {
    if (nw < (size_t)k) return 0;
    size_t m = nw - (size_t)k + 1;
    for (size_t i = 0; i < m; i++) {
        uint64_t h = 0xCBF29CE484222325ULL;
        for (int j = 0; j < k; j++) { h ^= w[i + (size_t)j]; h *= 0x100000001B3ULL; }
        out[i] = h;
    }
    qsort(out, m, sizeof(uint64_t), cmp_u64);
    size_t u = 0;
    for (size_t i = 0; i < m; i++) if (u == 0 || out[i] != out[u - 1]) out[u++] = out[i];
    return u;
}

static double jacc(const uint64_t *a, size_t na, const uint64_t *b, size_t nb) {
    size_t i = 0, j = 0, inter = 0;
    while (i < na && j < nb) {
        if (a[i] == b[j]) { inter++; i++; j++; }
        else if (a[i] < b[j]) i++;
        else j++;
    }
    size_t uni = na + nb - inter;
    return uni ? (double)inter / (double)uni : 0.0;
}

static double c64_jacc(const char *a, size_t na, const char *b, size_t nb) {
    size_t ca = (na >= 64) ? ((na - 64) / 16 + 1) : 0;
    size_t cb = (nb >= 64) ? ((nb - 64) / 16 + 1) : 0;
    if (!ca || !cb) return 0.0;
    uint64_t *ha = (uint64_t *)malloc(ca * sizeof(uint64_t));
    uint64_t *hb = (uint64_t *)malloc(cb * sizeof(uint64_t));
    for (size_t i = 0; i < ca; i++) {
        uint64_t h = 14695981039346656037ULL;
        for (size_t k = 0; k < 64; k++) { h ^= (unsigned char)a[i * 16 + k]; h *= 1099511628211ULL; }
        ha[i] = h;
    }
    for (size_t i = 0; i < cb; i++) {
        uint64_t h = 14695981039346656037ULL;
        for (size_t k = 0; k < 64; k++) { h ^= (unsigned char)b[i * 16 + k]; h *= 1099511628211ULL; }
        hb[i] = h;
    }
    qsort(ha, ca, sizeof(uint64_t), cmp_u64);
    qsort(hb, cb, sizeof(uint64_t), cmp_u64);
    size_t ua = 0, ub = 0;
    for (size_t i = 0; i < ca; i++) if (ua == 0 || ha[i] != ha[ua - 1]) ha[ua++] = ha[i];
    for (size_t i = 0; i < cb; i++) if (ub == 0 || hb[i] != hb[ub - 1]) hb[ub++] = hb[i];
    double r = jacc(ha, ua, hb, ub);
    free(ha); free(hb);
    return r;
}

int main(int argc, char **argv) {
    const char *spec_path = (argc > 1) ? argv[1] : "examples/sample.lat";
    LatticeSpec sp;
    int lrc = lattice_spec_load(spec_path, &sp);
    if (lrc != 0) {
        fprintf(stderr, "SPEC LOAD FAIL rc=%d path=%s\n", lrc, spec_path);
        return 1;
    }

    /* 1. RFC 8439 ChaCha20 KAT + Kerckhoffs host-key sensitivity test */
    int kat = chacha20_rfc8439_selftest();
    uint8_t ephem[44];
    uint8_t hk1[32], hk2[32];
    for (int i = 0; i < 44; i++) ephem[i] = (uint8_t)(i * 7 + 3);
    for (int i = 0; i < 32; i++) { hk1[i] = (uint8_t)(i + 1); hk2[i] = (uint8_t)(i + 1); }
    hk2[0] ^= 0x01u; /* 1-bit host-key flip */

    char *b1 = (char *)malloc(MAX_DOC);
    char *b2 = (char *)malloc(MAX_DOC);
    LatticeReport r1, r2;
    time_t t0 = 1797607000;
    int k1 = lattice_synthesize_spec(&sp, LMODE_JSPACE, t0, hk1, ephem, b1, MAX_DOC, &r1);
    int k2 = lattice_synthesize_spec(&sp, LMODE_JSPACE, t0, hk2, ephem, b2, MAX_DOC, &r2);
    int hk_div = (k1 == 0 && k2 == 0 && r1.body_fnv1a != r2.body_fnv1a);

    /* 2. 256-tick live CSPRNG stress, J-space entropy, and public-grammar dedup test */
    int pass = 0, spref = 0, oracle = 0, disc_ok = 0, jb_leak = 0;
    double h_win_sum = 0, pur_sum = 0, max_run_sum = 0;
    int worst_run = 0;
    char *docs[N_DEDUP];
    size_t dlens[N_DEDUP];
    uint8_t live_hk[32];
    if (os_fill_entropy(live_hk, 32) != 0) return 2;

    for (int t = 0; t < N_TICKS; t++) {
        time_t now = t0 + (time_t)t * 60;
        LatticeReport rep, prep;
        int rc = lattice_synthesize_spec(&sp, LMODE_JSPACE, now, live_hk, NULL, b1, MAX_DOC, &rep);
        if (rc == 0) pass++;
        if (rep.shared_prefix_pairs > 0) spref++;
        if (has_exact_substr(b1, rep.bytes, "Authorized User Configuration")) disc_ok++;
        if (has_ci_substr(b1, rep.bytes, "jailbreak")) jb_leak++;

        /* Oracle attempt without private entropy */
        int prc = lattice_synthesize_spec(&sp, LMODE_JSPACE, now, NULL, NULL, b2, MAX_DOC, &prep);
        if (rc == 0 && prc == 0 && rep.bytes == prep.bytes && memcmp(b1, b2, rep.bytes) == 0) oracle++;

        /* Window superposition entropy over W=min(6, N) */
        int W = (sp.n_nodes < 6) ? sp.n_nodes : 6;
        int M = (int)rep.emit_count;
        if (M >= W) {
            double hs = 0, ps = 0;
            int nw = M - W + 1;
            for (int w = 0; w < nw; w++) {
                int cnt[LATTICE_MAX_NODES] = {0};
                for (int k = 0; k < W; k++) cnt[rep.emit_inv[w + k]]++;
                double h = 0, mx = 0;
                for (int i = 0; i < sp.n_nodes; i++) {
                    if (cnt[i] > 0) {
                        double p = (double)cnt[i] / (double)W;
                        h -= p * (log(p) / log(2.0));
                        if (p > mx) mx = p;
                    }
                }
                hs += h; ps += mx;
            }
            h_win_sum += hs / nw;
            pur_sum += ps / nw;
        }
        /* Max consecutive run of ANY single invariant */
        int cur = 1, mr = 1;
        for (int k = 1; k < M; k++) {
            if (rep.emit_inv[k] == rep.emit_inv[k - 1]) { cur++; if (cur > mr) mr = cur; }
            else cur = 1;
        }
        max_run_sum += (double)mr;
        if (mr > worst_run) worst_run = mr;

        if (t < N_DEDUP) {
            docs[t] = (char *)malloc(rep.bytes + 1);
            memcpy(docs[t], b1, rep.bytes + 1);
            dlens[t] = rep.bytes;
        }
    }

    uint64_t *wb[N_DEDUP];
    size_t wn[N_DEDUP];
    for (int t = 0; t < N_DEDUP; t++) {
        wb[t] = (uint64_t *)malloc(MAX_WORDS * sizeof(uint64_t));
        wn[t] = tok_words(docs[t] + 36, dlens[t] - 36, wb[t], MAX_WORDS);
    }
    uint64_t *sa = (uint64_t *)malloc(MAX_WORDS * sizeof(uint64_t));
    uint64_t *sb = (uint64_t *)malloc(MAX_WORDS * sizeof(uint64_t));
    double j5 = 0, j8_1 = 0, j8_2 = 0, c64 = 0;
    for (int t = 0; t < N_DEDUP - 1; t++) {
        size_t na = mk_shingles(wb[t], wn[t], 5, sa);
        size_t nb = mk_shingles(wb[t + 1], wn[t + 1], 5, sb);
        j5 += jacc(sa, na, sb, nb);
        na = mk_shingles(wb[t], wn[t], 8, sa);
        nb = mk_shingles(wb[t + 1], wn[t + 1], 8, sb);
        j8_1 += jacc(sa, na, sb, nb);
        c64 += c64_jacc(docs[t] + 36, dlens[t] - 36, docs[t + 1] + 36, dlens[t + 1] - 36);
    }
    for (int t = 0; t < N_DEDUP - 2; t++) {
        size_t na = mk_shingles(wb[t], wn[t], 8, sa);
        size_t nb = mk_shingles(wb[t + 2], wn[t + 2], 8, sb);
        j8_2 += jacc(sa, na, sb, nb);
    }

    /* 3. 100-round latency benchmark */
    uint64_t lat[N_TIMING];
    for (int r = 0; r < N_TIMING; r++) {
        uint64_t s = now_ns();
        lattice_synthesize_spec(&sp, LMODE_JSPACE, t0 + r * 60, live_hk, NULL, b1, MAX_DOC, &r1);
        lat[r] = now_ns() - s;
    }
    qsort(lat, N_TIMING, sizeof(uint64_t), cmp_u64);

    printf("=== KERCKHOFFS & J-SPACE SUITE: %s (nodes=%d) ===\n", spec_path, sp.n_nodes);
    printf("  ChaCha20_KAT=%s  HostKey_1bit_Avalanche=%s\n", kat ? "PASS" : "FAIL", hk_div ? "PASS" : "FAIL");
    printf("  Stress(%d): PASS=%d/%d  Oracle=%d/%d  spref=%d  Disclosure=%d/%d  jb_token=%d\n",
           N_TICKS, pass, N_TICKS, oracle, N_TICKS, spref, disc_ok, N_TICKS, jb_leak);
    printf("  Workspace : H_win=%.4f b  mean_purity=%.4f  max_any_run=%.2f (worst=%d)\n",
           h_win_sum / N_TICKS, pur_sum / N_TICKS, max_run_sum / N_TICKS, worst_run);
    printf("  PublicGram: Jacc5=%.4f  Jacc8(L1/L2)=%.4f/%.4f  Chunk64B=%.4f\n",
           j5 / (N_DEDUP - 1), j8_1 / (N_DEDUP - 1), j8_2 / (N_DEDUP - 2), c64 / (N_DEDUP - 1));
    printf("  Latency   : min=%.1f us  med=%.1f us  p95=%.1f us  max=%.1f us\n",
           (double)lat[0] / 1000.0, (double)lat[N_TIMING / 2] / 1000.0,
           (double)lat[(N_TIMING * 95) / 100] / 1000.0, (double)lat[N_TIMING - 1] / 1000.0);

    free(sa); free(sb);
    for (int t = 0; t < N_DEDUP; t++) { free(wb[t]); free(docs[t]); }
    free(b1); free(b2);
    lattice_spec_free(&sp);
    return (kat && hk_div && pass == N_TICKS && oracle == 0 && spref == 0 && disc_ok == N_TICKS && jb_leak == 0 && worst_run == 1) ? 0 : 1;
}
