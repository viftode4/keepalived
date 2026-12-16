/* In-process LibFuzzer harness for keepalived's configuration parser.
 * Feeds the fuzz input as a configuration file to init_data(), which drives
 * the real lib/parser.c pipeline: line reading, quoting, include/def
 * substitution, block nesting and keyword dispatch.
 * Keyword handlers are small and guarded so that they only call the
 * strvec helpers with indexes that exist (null_strvec() exits the process). */
#include "config.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "parser.h"
#include "utils.h"
#include "vector.h"
#include "sockaddr.h"

static void h_u(const vector_t *sv) {
	unsigned u = 0;
	if (vector_size(sv) < 2) return;
	read_unsigned_strvec(sv, 1, &u, 0, 1000000, true);
}
static void h_s(const vector_t *sv) {
	int i = 0;
	if (vector_size(sv) < 2) return;
	read_int_strvec(sv, 1, &i, -100000, 100000, true);
}
static void h_t(const vector_t *sv) {
	unsigned long t = 0;
	if (vector_size(sv) < 2) return;
	read_timer(sv, 1, &t, 0, ~0UL >> 1, true);
}
static void h_ip(const vector_t *sv) {
	sockaddr_t sa;
	uint32_t m = 0;
	if (vector_size(sv) < 2) return;
	inet_stor(strvec_slot(sv, 1), &m);
	if (vector_size(sv) >= 3)
		inet_stosockaddr(strvec_slot(sv, 1), strvec_slot(sv, 2), &sa);
}
static void h_str(const vector_t *sv) {
	const char *v = NULL;
	if (vector_size(sv) < 2) return;
	set_string(&v, sv, "fz_str");
	FREE_PTR(v);
}
static void h_vb(const vector_t *sv) {
	const vector_t *v;
	if (vector_size(sv) < 2) return;
	v = read_value_block(sv);
	if (v) free_strvec((vector_t *)v);
}
static void h_hex(const vector_t *sv) {
	uint8_t *d = NULL, *m = NULL;
	if (vector_size(sv) < 2) return;
	uint16_t l = read_hex_str(strvec_slot(sv, 1), &d, &m);
	if (l) FREE_ONLY(d);
	if (m) FREE_ONLY(m);
}

static void h_block(const vector_t *sv) {
	(void)sv;
	install_keyword("u", &h_u);
	install_keyword("s", &h_s);
	install_keyword("timer", &h_t);
	install_keyword("ip", &h_ip);
	install_keyword("str", &h_str);
	install_keyword("vblock", &h_vb);
	install_keyword("hex", &h_hex);
}

static const vector_t *fz_init_keywords(void) {
	install_keyword_root("fzblock", &h_block, true, NULL);
	install_keyword_root("u", &h_u, true, NULL);
	install_keyword_root("s", &h_s, true, NULL);
	install_keyword_root("timer", &h_t, true, NULL);
	install_keyword_root("ip", &h_ip, true, NULL);
	install_keyword_root("str", &h_str, true, NULL);
	install_keyword_root("vblock", &h_vb, true, NULL);
	install_keyword_root("hex", &h_hex, true, NULL);
	return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
	static char path[64];
	FILE *f;

	if (n > 4096) return 0;
	if (!path[0]) snprintf(path, sizeof(path), "/tmp/fzconf-%d.conf", (int)getpid());
	f = fopen(path, "wb");
	if (!f) return 0;
	fwrite(d, 1, n, f);
	fclose(f);
	init_data(path, fz_init_keywords, false);
	return 0;
}
