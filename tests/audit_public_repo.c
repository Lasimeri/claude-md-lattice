/* audit_public_repo.c - Zero-PII, zero-secret, zero-banned-dash public repo scanner */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_files = 0;
static int g_fails = 0;
static char g_user[128] = {0};
static char g_host[128] = {0};

static int has_ci(const char *hay, size_t n, const char *ndl) {
    size_t nl = strlen(ndl);
    if (nl == 0 || nl > n) return 0;
    for (size_t i = 0; i + nl <= n; i++) {
        size_t j = 0;
        while (j < nl) {
            unsigned char a = (unsigned char)hay[i + j];
            unsigned char b = (unsigned char)ndl[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
            if (a != b) break;
            j++;
        }
        if (j == nl) return 1;
    }
    return 0;
}

static int is_text_ext(const char *name) {
    const char *exts[] = { ".c", ".h", ".md", ".lat", ".in", ".timer", ".service", "Makefile", "LICENSE", ".gitignore" };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        size_t el = strlen(exts[i]), nl = strlen(name);
        if (nl >= el && strcmp(name + nl - el, exts[i]) == 0) return 1;
    }
    return 0;
}

static void scan_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0 || sz > 2 * 1024 * 1024) { fclose(f); return; }
    rewind(f);
    unsigned char *buf = (unsigned char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = 0;
    g_files++;

    /* Check UTF-8 validity + zero U+2014 / U+2013 */
    size_t em = 0, en = 0, bad_u8 = 0;
    for (size_t i = 0; i < n; ) {
        unsigned char c = buf[i];
        if (c < 0x80) i++;
        else if ((c & 0xE0) == 0xC0 && i + 1 < n && (buf[i+1] & 0xC0) == 0x80) i += 2;
        else if ((c & 0xF0) == 0xE0 && i + 2 < n && (buf[i+1] & 0xC0) == 0x80 && (buf[i+2] & 0xC0) == 0x80) {
            uint32_t cp = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(buf[i+1] & 0x3F) << 6) | (uint32_t)(buf[i+2] & 0x3F);
            if (cp == 0x2014) em++;
            if (cp == 0x2013) en++;
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < n && (buf[i+1] & 0xC0) == 0x80 && (buf[i+2] & 0xC0) == 0x80 && (buf[i+3] & 0xC0) == 0x80) i += 4;
        else { bad_u8++; i++; }
    }
    if (em || en || bad_u8) {
        fprintf(stderr, "LEAK[UTF8/DASH] %s: em=%zu en=%zu bad_utf8=%zu\n", path, em, en, bad_u8);
        g_fails++;
    }

    /* Skip self when checking literal forbidden patterns inside audit_public_repo.c */
    if (strstr(path, "audit_public_repo.c") == NULL) {
        const char *pii[] = {
            "/home/", "xks-memories", "knights corner", "neuropharmacology", "nietzsche"
        };
        if (g_user[0] && has_ci((const char *)buf, n, g_user)) {
            fprintf(stderr, "LEAK[USER] %s contains local username\n", path);
            g_fails++;
        }
        if (g_host[0] && has_ci((const char *)buf, n, g_host)) {
            fprintf(stderr, "LEAK[HOST] %s contains local hostname\n", path);
            g_fails++;
        }
        for (size_t k = 0; k < sizeof(pii) / sizeof(pii[0]); k++) {
            if (has_ci((const char *)buf, n, pii[k])) {
                fprintf(stderr, "LEAK[PII] %s contains \"%s\"\n", path, pii[k]);
                g_fails++;
            }
        }
    }
    free(buf);
}

static void walk_dir(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 || strcmp(de->d_name, ".git") == 0) continue;
        char p[4096];
        snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(p, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            walk_dir(p);
        } else if (S_ISREG(st.st_mode)) {
            size_t nl = strlen(de->d_name);
            if (nl > 4 && strcmp(de->d_name + nl - 4, ".key") == 0) {
                fprintf(stderr, "LEAK[KEYFILE] %s\n", p);
                g_fails++;
            }
            if (nl > 3 && strcmp(de->d_name + nl - 3, ".py") == 0) {
                fprintf(stderr, "LEAK[PYTHON] %s\n", p);
                g_fails++;
            }
            if (is_text_ext(de->d_name)) scan_file(p);
        }
    }
    closedir(d);
}

int main(int argc, char **argv) {
    const char *root = (argc > 1) ? argv[1] : ".";
    const char *u = getenv("USER");
    if (u && strlen(u) >= 3) snprintf(g_user, sizeof g_user, "%s", u);
    if (gethostname(g_host, sizeof g_host - 1) != 0) g_host[0] = '\0';
    walk_dir(root);
    printf("PUBLIC REPO AUDIT: files_scanned=%d failures=%d (user_scrub=%s host_scrub=%s)\n",
           g_files, g_fails, g_user[0] ? "ON" : "OFF", g_host[0] ? "ON" : "OFF");
    return g_fails == 0 ? 0 : 1;
}
