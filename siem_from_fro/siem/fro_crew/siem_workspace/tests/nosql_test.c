/* nosql_test — allow/deny table for nosql_filter_build, depth limits, BSON round-trip via bson_to_json. */
#include "nosql.h"
#include <stdio.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

/* want == NULL: must pass and bson_to_json must equal `json_out` (when given). Else must fail with `want` in the reason. */
static void t(const char *in, const char *want, const char *json_out) {
    bson_t b; char err[128];
    int rc = nosql_filter_build(in, strlen(in), &b, err, sizeof err);
    if (want) {
        if (rc != -EINVAL || !strstr(err, want) || b.b.p) { fprintf(stderr, "FAIL deny %.80s => rc=%d err='%s' (want '%s')\n", in, rc, err, want); fails++; }
        return;
    }
    if (rc) { fprintf(stderr, "FAIL allow %.80s => rc=%d err='%s'\n", in, rc, err); fails++; return; }
    CHECK(bson_validate(bson_data(&b), bson_len(&b)) == 0);
    buf_t j = {0};
    CHECK(bson_to_json(&j, bson_data(&b), bson_len(&b)) == 0);
    buf_append_byte(&j, 0);
    if (json_out && strcmp((char *)j.p, json_out)) { fprintf(stderr, "FAIL roundtrip %s\n  got  %s\n  want %s\n", in, j.p, json_out); fails++; }
    buf_free(&j); bson_free(&b);
}

static void nested(char *buf, size_t cap, int levels) {   /* {"$and":[{"$and":[ ... {"category":"x"} ]}]} : 2 containers per level */
    buf[0] = 0;
    for (int i = 0; i < levels; i++) strncat(buf, "{\"$and\":[", cap - strlen(buf) - 1);
    strncat(buf, "{\"category\":\"x\"}", cap - strlen(buf) - 1);
    for (int i = 0; i < levels; i++) strncat(buf, "]}", cap - strlen(buf) - 1);
}

int main(void) {
    t("{}", NULL, "{}");
    t("{\"category\":\"network\"}", NULL, "{\"category\":\"network\"}");
    t("{\"body.user.name\":\"a\",\"size\":{\"$gte\":10,\"$lt\":2.5}}", NULL, "{\"body.user.name\":\"a\",\"size\":{\"$gte\":10,\"$lt\":2.5}}");
    t("{\"$or\":[{\"raw\":{\"$regex\":\"ab+\",\"$options\":\"i\"}},{\"src_ip\":{\"$in\":[\"1.2.3.4\",\"::1\"]}}]}", NULL,
      "{\"$or\":[{\"raw\":{\"$regex\":\"ab+\",\"$options\":\"i\"}},{\"src_ip\":{\"$in\":[\"1.2.3.4\",\"::1\"]}}]}");
    t("{\"$nor\":[{\"content_type\":{\"$ne\":\"text/plain\"}}],\"body.tags\":{\"$all\":[\"a\",\"b\"],\"$size\":2}}", NULL, NULL);
    t("{\"body.x\":{\"$not\":{\"$gt\":5}},\"body.y\":{\"$exists\":false},\"body.z\":{\"$nin\":[]}}", NULL, NULL);
    t("{\"body.items\":{\"$elemMatch\":{\"name\":\"x\",\"qty\":{\"$gt\":1}}}}", NULL, NULL);
    t("{\"body.items\":{\"$elemMatch\":{\"$gt\":1,\"$lt\":9}}}", NULL, NULL);
    t("{\"received_at\":{\"$gte\":{\"$date\":1700000000000}}}", NULL, "{\"received_at\":{\"$gte\":{\"$date\":1700000000000}}}");
    t("{\"webhook_id\":{\"$oid\":\"0123456789abcdef01234567\"}}", NULL, "{\"webhook_id\":{\"$oid\":\"0123456789abcdef01234567\"}}");
    t("{\"webhook_id\":{\"$in\":[{\"$oid\":\"0123456789abcdef01234567\"}]}}", NULL, NULL);
    t("{\"body\":{\"a\":{\"b\":[1,true,null,\"s\"]}}}", NULL, "{\"body\":{\"a\":{\"b\":[1,true,null,\"s\"]}}}");
    t("{\"raw\":\"a\\u0000b\"}", NULL, NULL);

    /* denied operators */
    t("{\"$where\":\"1\"}", "operator $where not allowed", NULL);
    t("{\"$expr\":{\"$eq\":[1,1]}}", "operator $expr not allowed", NULL);
    t("{\"body.a\":{\"$function\":{\"body\":\"x\"}}}", "operator $function not allowed", NULL);
    t("{\"$jsonSchema\":{}}", "operator $jsonSchema not allowed", NULL);
    t("{\"$text\":{\"$search\":\"x\"}}", "not allowed", NULL);
    t("{\"body.a\":{\"$bogus\":1}}", "operator $bogus not allowed", NULL);
    t("{\"body.a\":{\"$gt\":{\"$where\":\"1\"}}}", "operator $where not allowed", NULL);
    t("{\"body.a\":{\"$in\":[{\"$expr\":1}]}}", "operator $expr not allowed", NULL);
    t("{\"$and\":[{\"$where\":\"1\"}]}", "operator $where not allowed", NULL);
    t("{\"body.a\":{\"$elemMatch\":{\"$where\":\"1\"}}}", "operator $where not allowed", NULL);
    t("{\"body.a\":{\"$not\":{\"$where\":\"1\"}}}", "operator $where not allowed", NULL);
    t("{\"body.a\":{\"$gt\":1,\"x\":2}}", "mix", NULL);
    t("{\"$eq\":1}", "not valid here", NULL);
    t("{\"body.a\":{\"$and\":[{}]}}", "not valid here", NULL);
    t("{\"body.a\":{\"$options\":\"i\"}}", "$options needs $regex", NULL);
    t("{\"body.a\":{\"$regex\":\"a\",\"$options\":\"u\"}}", "$options", NULL);
    t("{\"body.a\":{\"$regex\":5}}", "$regex needs a string", NULL);
    t("{\"body.a\":{\"$exists\":1}}", "$exists", NULL);
    t("{\"body.a\":{\"$size\":-1}}", "$size", NULL);
    t("{\"body.a\":{\"$in\":1}}", "needs an array", NULL);
    t("{\"$and\":[]}", "logical operator", NULL);
    t("{\"$and\":{}}", "needs an array", NULL);
    t("{\"$and\":[1]}", "array of objects", NULL);

    /* paths */
    t("{\"password\":1}", "field 'password' not allowed", NULL);
    t("{\"rawx\":1}", "not allowed", NULL);
    t("{\"_id\":1}", "not allowed", NULL);
    t("{\"body.a$b\":1}", "'$' not allowed in field name", NULL);
    t("{\"body.$ne\":1}", "'$' not allowed in field name", NULL);
    t("{\"body..a\":1}", "invalid field path", NULL);
    t("{\"body.\":1}", "invalid field path", NULL);
    t("{\"\":1}", "invalid field name", NULL);
    t("{\"body\":{\"a$\":1}}", "'$' not allowed in field name", NULL);
    t("{\"body\":{\"$set\":1}}", "operator $set not allowed", NULL);
    t("{\"body.a\\u0000b\":1}", "invalid field name", NULL);
    t("{\"body.items\":{\"$elemMatch\":{\"a$b\":1}}}", "'$' not allowed in field name", NULL);

    /* $date / $oid misuse */
    t("{\"$date\":1}", "operator $date not allowed", NULL);
    t("{\"received_at\":{\"$date\":\"x\"}}", "$date must be", NULL);
    t("{\"received_at\":{\"$date\":1.5}}", "$date must be", NULL);
    t("{\"received_at\":{\"$date\":1,\"$gt\":1}}", "operator $date not allowed", NULL);
    t("{\"received_at\":{\"$gt\":{\"$date\":1,\"x\":2}}}", "not allowed", NULL);
    t("{\"webhook_id\":{\"$oid\":\"zz\"}}", "$oid must be", NULL);
    t("{\"webhook_id\":{\"$oid\":12}}", "$oid must be", NULL);
    t("{\"webhook_id\":{\"$oid\":\"0123456789abcdef0123456\"}}", "$oid must be", NULL);

    /* shape / depth */
    t("[]", "must be a JSON object", NULL);
    t("5", "must be a JSON object", NULL);
    t("\"x\"", "must be a JSON object", NULL);
    t("{\"a\":", "invalid JSON", NULL);
    t("", "invalid JSON", NULL);
    char buf[4096];
    nested(buf, sizeof buf, 15);  t(buf, NULL, NULL);   /* 1 + 15*2 = 31 containers + the leaf object = 32 */
    nested(buf, sizeof buf, 16);  t(buf, "nesting deeper than 32", NULL);   /* 34 */
    strcpy(buf, "{\"body\":"); for (int i = 0; i < 31; i++) strcat(buf, "{\"a\":"); strcat(buf, "1"); for (int i = 0; i < 31; i++) strcat(buf, "}");
    strcat(buf, "}");
    t(buf, NULL, NULL);   /* 32 containers */
    strcpy(buf, "{\"body\":"); for (int i = 0; i < 32; i++) strcat(buf, "{\"a\":"); strcat(buf, "1"); for (int i = 0; i < 32; i++) strcat(buf, "}");
    strcat(buf, "}");
    t(buf, "nesting deeper than 32", NULL);   /* 33 */
    strcpy(buf, "{\"body\":"); for (int i = 0; i < 70; i++) strcat(buf, "["); for (int i = 0; i < 70; i++) strcat(buf, "]");
    strcat(buf, "}");
    t(buf, "nesting deeper than 32", NULL);   /* beyond the JSON parser's own limit */

    /* oversize input and NULL err buffer */
    char *big = malloc(300 * 1024); memset(big, ' ', 300 * 1024); memcpy(big, "{}", 2);
    bson_t b; CHECK(nosql_filter_build(big, 300 * 1024, &b, NULL, 0) == -EINVAL); free(big);
    CHECK(nosql_filter_build("{\"$where\":1}", 12, &b, NULL, 0) == -EINVAL);

    if (fails) { fprintf(stderr, "nosql_test: %d FAILED\n", fails); return 1; }
    puts("nosql_test: ok");
    return 0;
}
