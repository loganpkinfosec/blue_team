/* savedq_test.c — POST /api/queries body validation (savedq_parse), no Mongo needed. OWNER: crew-1. */
#include "savedq.h"
#include <stdio.h>
#include <string.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static savedq_def g_d;
/* NULL = accepted; otherwise the reason. JSON that does not parse returns "parse". */
static const char *v(const char *js) {
    static char why[96];
    json_doc *d = NULL;
    if (json_parse(js, strlen(js), &d) != 0) return "parse";
    const char *r = savedq_parse(json_root(d), &g_d);
    if (r) snprintf(why, sizeof why, "%s", r);
    json_free(d);
    return r ? why : NULL;
}

#define REL "\"range\":{\"type\":\"relative\",\"ms\":3600000}"
#define OK(extra) v("{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"x\"," REL extra "}")

int main(void) {
    char big[4200];
    /* accepted */
    CHECK(OK("") == NULL && g_d.relative && g_d.ms == 3600000);
    CHECK(v("{\"name\":\"n\",\"mode\":\"nosql\",\"q\":\"\",\"range\":{\"type\":\"absolute\",\"from\":1,\"to\":2}}") == NULL &&
          !g_d.relative && g_d.from == 1 && g_d.to == 2);
    CHECK(OK(",\"categories\":[\"network\",\"misc\"],\"webhooks\":[\"0123456789abcdef01234567\"]") == NULL &&
          g_d.ncats == 2 && g_d.nwh == 1 && g_d.wh[0][0] == 0x01 && g_d.wh[0][11] == 0x67);
    CHECK(OK(",\"categories\":[],\"webhooks\":[]") == NULL);
    /* sort (D27): optional desc|asc; absent leaves sort.n == 0 */
    CHECK(OK("") == NULL && g_d.sort.n == 0);
    CHECK(OK(",\"sort\":\"asc\"") == NULL && str_eq(g_d.sort, "asc"));
    CHECK(OK(",\"sort\":\"desc\"") == NULL && str_eq(g_d.sort, "desc"));
    CHECK(OK(",\"sort\":\"ASC\"") != NULL && strstr(OK(",\"sort\":\"up\""), "sort"));
    CHECK(OK(",\"sort\":\"\"") != NULL);
    CHECK(OK(",\"sort\":1") != NULL && OK(",\"sort\":null") != NULL);
    CHECK(v("{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"x\",\"range\":{\"type\":\"relative\",\"ms\":60000}}") == NULL);
    CHECK(v("{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"x\",\"range\":{\"type\":\"relative\",\"ms\":31536000000}}") == NULL);
    /* rejected: structure, unknown fields, missing fields */
    CHECK(v("[]") != NULL);
    CHECK(OK(",\"extra\":1") != NULL && strstr(v("{\"zz\":1}"), "unknown"));
    CHECK(v("{\"mode\":\"simple\",\"q\":\"x\"," REL "}") != NULL);              /* no name */
    CHECK(v("{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"x\"}") != NULL);        /* no range */
    CHECK(v("{\"name\":\"n\",\"mode\":\"simple\"," REL "}") != NULL);           /* no q */
    /* name / mode / q */
    CHECK(v("{\"name\":\"\",\"mode\":\"simple\",\"q\":\"x\"," REL "}") != NULL);
    memset(big, 'a', 129); big[129] = 0;
    char js[4400];
    snprintf(js, sizeof js, "{\"name\":\"%s\",\"mode\":\"simple\",\"q\":\"x\"," REL "}", big);
    CHECK(v(js) != NULL);
    big[128] = 0; snprintf(js, sizeof js, "{\"name\":\"%s\",\"mode\":\"simple\",\"q\":\"x\"," REL "}", big);
    CHECK(v(js) == NULL);
    CHECK(v("{\"name\":\"a\\u0000b\",\"mode\":\"simple\",\"q\":\"x\"," REL "}") != NULL);
    CHECK(v("{\"name\":\"n\",\"mode\":\"hex\",\"q\":\"x\"," REL "}") != NULL);
    CHECK(v("{\"name\":\"n\",\"mode\":\"simple\",\"q\":1," REL "}") != NULL);
    CHECK(v("{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"\\u0000\"," REL "}") != NULL);
    memset(big, 'q', 4097); big[4097] = 0;
    snprintf(js, sizeof js, "{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"%s\"," REL "}", big);
    CHECK(v(js) != NULL);
    big[4096] = 0; snprintf(js, sizeof js, "{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"%s\"," REL "}", big);
    CHECK(v(js) == NULL);
    /* categories / webhooks */
    CHECK(OK(",\"categories\":[\"web\"]") != NULL);
    CHECK(OK(",\"categories\":\"network\"") != NULL);
    CHECK(OK(",\"categories\":[\"misc\",\"misc\",\"misc\",\"misc\",\"misc\",\"misc\"]") != NULL);
    CHECK(OK(",\"webhooks\":[\"0123456789abcdef0123456\"]") != NULL);      /* 23 hex */
    CHECK(OK(",\"webhooks\":[\"0123456789abcdef0123456z\"]") != NULL);
    CHECK(OK(",\"webhooks\":[1]") != NULL);
    { char w[64 * 27 + 200]; size_t o = 0;
      o += (size_t)snprintf(w + o, sizeof w - o, ",\"webhooks\":[");
      for (int i = 0; i < 65; i++) o += (size_t)snprintf(w + o, sizeof w - o, "%s\"0123456789abcdef01234567\"", i ? "," : "");
      snprintf(w + o, sizeof w - o, "]");
      snprintf(js, sizeof js, "{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"x\"," REL "%s}", w);
      CHECK(v(js) != NULL);                                                    /* 65 > 64 */
      w[o - 27] = 0; strcat(w, "]");                                          /* drop the last one → 64 */
      snprintf(js, sizeof js, "{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"x\"," REL "%s}", w);
      CHECK(v(js) == NULL && g_d.nwh == 64); }
    /* range */
#define R(r) v("{\"name\":\"n\",\"mode\":\"simple\",\"q\":\"x\",\"range\":" r "}")
    CHECK(R("{\"type\":\"relative\",\"ms\":59999}") != NULL);
    CHECK(R("{\"type\":\"relative\",\"ms\":31536000001}") != NULL);
    CHECK(R("{\"type\":\"relative\",\"ms\":60000.5}") != NULL);
    CHECK(R("{\"type\":\"relative\",\"ms\":\"60000\"}") != NULL);
    CHECK(R("{\"type\":\"relative\"}") != NULL);
    CHECK(R("{\"type\":\"relative\",\"ms\":60000,\"from\":1}") != NULL);
    CHECK(R("{\"type\":\"relative\",\"ms\":60000,\"x\":1}") != NULL);
    CHECK(R("{\"type\":\"absolute\",\"from\":2,\"to\":2}") != NULL);
    CHECK(R("{\"type\":\"absolute\",\"from\":-1,\"to\":2}") != NULL);
    CHECK(R("{\"type\":\"absolute\",\"from\":1}") != NULL);
    CHECK(R("{\"type\":\"absolute\",\"from\":1,\"to\":1e300}") != NULL);
    CHECK(R("{\"type\":\"absolute\",\"from\":1,\"to\":2,\"ms\":60000}") != NULL);
    CHECK(R("{\"type\":\"sliding\",\"ms\":60000}") != NULL);
    CHECK(R("{\"ms\":60000}") != NULL);
    CHECK(R("\"last hour\"") != NULL);
    fprintf(stderr, "savedq_test: %d/%d ok\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
