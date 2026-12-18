/* claude-md-timestamp.c - Fail-safe 60-second orchestrator for CLAUDE.md
 *
 *   claude-md-timestamp [file]
 *
 * Primary path (when targeting default $HOME/CLAUDE.md and CLAUDE_MD_STATIC != 1):
 *   Invokes $CLAUDE_MD_BIN (or $HOME/bin/claude-md-lattice) --mode jspace --quiet
 *   to atomically regenerate CLAUDE.md with fresh kernel CSPRNG entropy, private host
 *   key mixing, 36-byte line-1 timestamp, and embedded pre-commit verification.
 *
 * Fail-safe fallback path (non-default target, CLAUDE_MD_STATIC=1, missing spec/binary,
 * or gate rejection):
 *   Executes a fixed-width 36-byte in-place line-1 timestamp update so CLAUDE.md is
 *   never left truncated, stale, or broken.
 *
 * Build:
 *   tcc -Wall -Werror -o claude-md-timestamp src/claude-md-timestamp.c
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PREFIX     "> Current date: "
#define OLD_PREFIX "> Last updated: "
#define PREFIX_LEN 16
#define STAMP_FMT  PREFIX "%Y-%m-%d %H:%M:%S"

static int run_lattice_regen(const char *bin_path, const char *target_path) {
	if (access(bin_path, X_OK) != 0) return -1;
	pid_t pid = fork();
	if (pid < 0) return -1;
	if (pid == 0) {
		char *const argv[] = {
			(char *)bin_path,
			(char *)target_path,
			(char *)"--mode",
			(char *)"jspace",
			(char *)"--quiet",
			NULL
		};
		execv(bin_path, argv);
		_exit(127);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0) return -1;
	return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int fallback_stamp_only(const char *path) {
	char line[64];
	time_t now = time(NULL);
	struct tm tm;
	if (!localtime_r(&now, &tm)) return 1;

	size_t len = strftime(line, sizeof line, STAMP_FMT, &tm);
	if (len == 0) return 1;

	FILE *f = fopen(path, "r+b");
	if (!f) return 0;

	char cur[sizeof line + 1];
	size_t got = fread(cur, 1, len + 1, f);

	int replaceable = got == len + 1
		&& cur[len] == '\n'
		&& (memcmp(cur, PREFIX, PREFIX_LEN) == 0 || memcmp(cur, OLD_PREFIX, PREFIX_LEN) == 0);

	if (replaceable) {
		if (memcmp(cur, line, len) == 0) { fclose(f); return 0; }
		if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 1; }
		if (fwrite(line, 1, len, f) != len) { fclose(f); return 1; }
		return fclose(f) == 0 ? 0 : 1;
	}

	if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 1; }
	long size = ftell(f);
	if (size < 0) { fclose(f); return 1; }
	rewind(f);

	char *body = (char *)malloc((size_t)size + 1);
	if (!body) { fclose(f); return 1; }
	size_t n = fread(body, 1, (size_t)size, f);
	body[n] = '\0';
	fclose(f);

	char *rest = body;
	int had_header = memcmp(body, PREFIX, PREFIX_LEN) == 0
		|| memcmp(body, OLD_PREFIX, PREFIX_LEN) == 0;
	if (had_header) {
		char *nl = (char *)memchr(body, '\n', n);
		rest = nl ? nl + 1 : body + n;
	}

	char tmp[4096];
	if ((size_t)snprintf(tmp, sizeof tmp, "%s.tmp", path) >= sizeof tmp) {
		free(body);
		return 1;
	}

	FILE *out = fopen(tmp, "wb");
	if (!out) { free(body); return 1; }

	int ok = fprintf(out, "%s\n", line) > 0;
	if (ok && !had_header) ok = fputc('\n', out) != EOF;
	if (ok) ok = fwrite(rest, 1, n - (size_t)(rest - body), out) == n - (size_t)(rest - body);

	free(body);
	if (fclose(out) != 0 || !ok) { unlink(tmp); return 1; }

	return rename(tmp, path) == 0 ? 0 : (unlink(tmp), 1);
}

int main(int argc, char **argv) {
	const char *home = getenv("HOME");
	if (!home || !*home) home = ".";

	char default_file[4096];
	char lattice_bin[4096];
	const char *env_out = getenv("CLAUDE_MD_OUT");
	const char *env_bin = getenv("CLAUDE_MD_BIN");

	if (env_out && *env_out) snprintf(default_file, sizeof default_file, "%s", env_out);
	else snprintf(default_file, sizeof default_file, "%s/CLAUDE.md", home);

	if (env_bin && *env_bin) snprintf(lattice_bin, sizeof lattice_bin, "%s", env_bin);
	else snprintf(lattice_bin, sizeof lattice_bin, "%s/bin/claude-md-lattice", home);

	const char *path = (argc > 1) ? argv[1] : default_file;
	const char *force_static = getenv("CLAUDE_MD_STATIC");
	int want_regen = (strcmp(path, default_file) == 0)
		&& !(force_static && force_static[0] == '1');

	if (want_regen && run_lattice_regen(lattice_bin, path) == 0) {
		return 0;
	}
	return fallback_stamp_only(path);
}
