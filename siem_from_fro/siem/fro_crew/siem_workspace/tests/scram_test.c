/* scram_test.c — RFC 7677 known-answer test + negative cases.
 * gcc -Iserver/include tests/scram_test.c server/src/scram.c -lcrypto */
#include "scram.h"
#include <stdio.h>
static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)
#define SF "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
int main(void) {
    scram_ctx c; buf_t o = {0};
    CHECK(scram_start(&c, "user", "rOprNGfwEbeRWgbNEkqO", &o) == 0);
    CHECK(o.len == strlen("n,,n=user,r=rOprNGfwEbeRWgbNEkqO") && memcmp(o.p, "n,,n=user,r=rOprNGfwEbeRWgbNEkqO", o.len) == 0);
    buf_reset(&o);
    CHECK(scram_step(&c, "pencil", (const uint8_t *)SF, strlen(SF), &o) == 0);
    const char *want = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    CHECK(o.len == strlen(want) && memcmp(o.p, want, o.len) == 0);
    const char *v = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
    CHECK(scram_finish(&c, (const uint8_t *)v, strlen(v)) == 0);
    const char *bad = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95H4=";
    CHECK(scram_finish(&c, (const uint8_t *)bad, strlen(bad)) == -EACCES);
    CHECK(scram_finish(&c, (const uint8_t *)"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G5=", 46) == -EPROTO);
    CHECK(scram_finish(&c, (const uint8_t *)"e=other-error", 13) == -EACCES);
    CHECK(scram_finish(&c, (const uint8_t *)"v=AAAA", 6) == -EPROTO);
    scram_clear(&c);

    /* wrong password => client proof differs, server sig check would fail upstream; check nonce downgrade */
    buf_reset(&o);
    CHECK(scram_start(&c, "user", "rOprNGfwEbeRWgbNEkqO", &o) == 0);
    buf_reset(&o);
    const char *bn = "r=EVILNONCE%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    CHECK(scram_step(&c, "pencil", (const uint8_t *)bn, strlen(bn), &o) == -EPROTO);
    const char *lo = "r=rOprNGfwEbeRWgbNEkqOxyz,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=100";
    CHECK(scram_step(&c, "pencil", (const uint8_t *)lo, strlen(lo), &o) == -EPROTO);   /* iteration downgrade */
    const char *hi = "r=rOprNGfwEbeRWgbNEkqOxyz,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=999999999";
    CHECK(scram_step(&c, "pencil", (const uint8_t *)hi, strlen(hi), &o) == -EPROTO);
    const char *ext = "r=rOprNGfwEbeRWgbNEkqOxyz,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,x=1";
    CHECK(scram_step(&c, "pencil", (const uint8_t *)ext, strlen(ext), &o) == -EPROTO);
    CHECK(scram_step(&c, "p\xc3\xa9ncil", (const uint8_t *)SF, strlen(SF), &o) == -EINVAL);   /* non-ASCII */
    scram_clear(&c);
    buf_reset(&o);
    CHECK(scram_start(&c, "a=b,c", "nonce", &o) == 0);   /* escaping */
    CHECK(memcmp(o.p, "n,,n=a=3Db=2Cc,r=nonce", o.len) == 0 && o.len == 22);
    scram_clear(&c);
    buf_reset(&o);
    CHECK(scram_start(&c, "u", NULL, &o) == 0 && o.len == strlen("n,,n=u,r=") + 32);   /* random nonce */
    scram_clear(&c);
    buf_free(&o);
    if (fails) { fprintf(stderr, "scram_test: %d FAILED\n", fails); return 1; }
    puts("scram_test: all passed");
    return 0;
}
