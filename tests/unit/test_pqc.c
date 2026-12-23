/* -*- mode: c; c-file-style:"stroustrup"; -*- */

/*
 * Copyright (c) 2026 Mastercard
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * test_pqc.c: token-free tests for the Post-Quantum parameter-set registry
 * and, when supported by OpenSSL, certificate import.
 */

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_harness.h"

#if defined(WITH_PQC)

#include "pkcs11lib.h"

#if defined(HAVE_PQC_OPENSSL)
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

static unsigned char expected_id[EVP_MAX_MD_SIZE];
static unsigned int expected_id_len;
static int matching_id;

static CK_RV capture_certificate(
    CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR attrs, CK_ULONG count,
    CK_OBJECT_HANDLE_PTR handle)
{
    CK_ULONG i;
    (void)session;
    matching_id = 0;
    for (i = 0; i < count; i++) {
	if (attrs[i].type == CKA_ID && attrs[i].ulValueLen == expected_id_len &&
	    attrs[i].pValue != NULL &&
	    memcmp(attrs[i].pValue, expected_id, expected_id_len) == 0) {
	    matching_id = 1;
	}
    }
    *handle = 1;
    return CKR_OK;
}

static void test_mldsa_certificate_id(void)
{
    const char *names[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
    size_t i;

    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
	EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, names[i]);
	X509 *cert = X509_new();
	X509_NAME *subject;
	unsigned char *pub = NULL;
	size_t pub_len = 0;
	pkcs11Context ctx = {0};
	int ok = 0;

	if (key && cert &&
	    EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
					   NULL, 0, &pub_len) == 1 &&
	    (pub = OPENSSL_malloc(pub_len)) != NULL &&
	    EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
					   pub, pub_len, &pub_len) == 1 &&
	    EVP_Digest(pub, pub_len, expected_id, &expected_id_len, EVP_sha1(), NULL) == 1 &&
	    X509_set_version(cert, 2) == 1 &&
	    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1 &&
	    X509_gmtime_adj(X509_getm_notBefore(cert), 0) != NULL &&
	    X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != NULL &&
	    (subject = X509_get_subject_name(cert)) != NULL &&
	    X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
				       (const unsigned char *)"test", -1, -1, 0) == 1 &&
	    X509_set_issuer_name(cert, subject) == 1 &&
	    X509_set_pubkey(cert, key) == 1 &&
	    X509_sign(cert, key, NULL) > 0) {
	    ctx.FunctionList.C_CreateObject = capture_certificate;
	    matching_id = 0;
	    ok = pkcs11_importcert(&ctx, NULL, cert, "test", 0) == 1 && matching_id;
	}
	TH_CHECK(ok, names[i]);
	OPENSSL_free(pub);
	X509_free(cert);
	EVP_PKEY_free(key);
    }
}
#endif

/* -k keyword <-> key type, both directions, case-insensitive, error paths. */
static void test_keytype_keyword(void)
{
    TH_CHECK(pkcs11_pqc_keytype_from_kw("mlkem")  == ml_kem,  "mlkem  -> ml_kem");
    TH_CHECK(pkcs11_pqc_keytype_from_kw("mldsa")  == ml_dsa,  "mldsa  -> ml_dsa");
    TH_CHECK(pkcs11_pqc_keytype_from_kw("slhdsa") == slh_dsa, "slhdsa -> slh_dsa");
    TH_CHECK(pkcs11_pqc_keytype_from_kw("MlDsa")  == ml_dsa,  "keyword match is case-insensitive");
    TH_CHECK(pkcs11_pqc_keytype_from_kw("rsa")    == unknown, "non-PQC keyword -> unknown");
    TH_CHECK(pkcs11_pqc_keytype_from_kw(NULL)     == unknown, "NULL keyword -> unknown");

    TH_CHECK(strcmp(pkcs11_pqc_keytype_kw(ml_kem),  "mlkem")  == 0, "ml_kem  -> mlkem");
    TH_CHECK(strcmp(pkcs11_pqc_keytype_kw(ml_dsa),  "mldsa")  == 0, "ml_dsa  -> mldsa");
    TH_CHECK(strcmp(pkcs11_pqc_keytype_kw(slh_dsa), "slhdsa") == 0, "slh_dsa -> slhdsa");
    TH_CHECK(pkcs11_pqc_keytype_kw(rsa) == NULL, "non-PQC key type -> NULL keyword");
}

/* Look up a parameter set by canonical name; verify every descriptor field. */
static void test_paramset_from_name(void)
{
    const pqc_paramset_t *ps = pkcs11_pqc_paramset_from_name("ml-dsa-65");
    TH_CHECK(ps != NULL, "ml-dsa-65 resolves");
    if (ps) {
        TH_CHECK(ps->keytype == ml_dsa,                       "ml-dsa-65 keytype is ml_dsa");
        TH_CHECK(ps->keygenmech == CKM_ML_DSA_KEY_PAIR_GEN,   "ml-dsa-65 keygen mech");
        TH_CHECK(ps->opmech == CKM_ML_DSA,                    "ml-dsa-65 op mech");
        TH_CHECK(strcmp(ps->cliname, "ml-dsa-65") == 0,       "ml-dsa-65 cliname");
        TH_CHECK(strcmp(ps->osslname, "ML-DSA-65") == 0,      "ml-dsa-65 OpenSSL fetch name");
        TH_CHECK(strcmp(ps->ckpname, "CKP_ML_DSA_65") == 0,   "ml-dsa-65 CKP symbol name");
    }

    /* case-insensitive */
    TH_CHECK(pkcs11_pqc_paramset_from_name("ML-DSA-65") == ps, "name match is case-insensitive");

    /* a KEM and an SLH-DSA variant also resolve */
    TH_CHECK(pkcs11_pqc_paramset_from_name("ml-kem-768") != NULL,        "ml-kem-768 resolves");
    TH_CHECK(pkcs11_pqc_paramset_from_name("slh-dsa-shake-256f") != NULL, "slh-dsa-shake-256f resolves");

    /* error paths */
    TH_CHECK(pkcs11_pqc_paramset_from_name("ml-dsa-99") == NULL, "unknown name -> NULL");
    TH_CHECK(pkcs11_pqc_paramset_from_name(NULL) == NULL,        "NULL name -> NULL");
}

/* paramset value accessor + reverse lookup by (keytype,value). */
static void test_paramset_value_roundtrip(void)
{
    const pqc_paramset_t *ps = pkcs11_pqc_paramset_from_name("ml-dsa-65");
    TH_CHECK(ps != NULL, "ml-dsa-65 resolves");
    if (ps) {
        CK_ULONG v = pkcs11_pqc_paramset_value(ps);
        TH_CHECK(v == CKP_ML_DSA_65, "paramset value is CKP_ML_DSA_65");
        TH_CHECK(pkcs11_pqc_paramset_from_value(ml_dsa, v) == ps,
                 "reverse lookup (ml_dsa, value) returns the same descriptor");
    }

    /* the reverse lookup is scoped by key type: the per-family CKP_* values
     * overlap numerically (CKP_ML_DSA_65 == CKP_ML_KEM_768 == 0x2), so the
     * keytype argument is what disambiguates them. */
    {
        const pqc_paramset_t *k44 = pkcs11_pqc_paramset_from_value(ml_dsa, CKP_ML_DSA_44);
        TH_CHECK(k44 && strcmp(k44->cliname, "ml-dsa-44") == 0,
                 "reverse lookup (ml_dsa, CKP_ML_DSA_44) -> ml-dsa-44");
        TH_CHECK(pkcs11_pqc_paramset_from_value(ml_kem, CKP_ML_KEM_768) != NULL,
                 "same numeric value under ml_kem resolves to a KEM set");
    }
    /* an out-of-range value */
    TH_CHECK(pkcs11_pqc_paramset_from_value(ml_dsa, 0x9999) == NULL,
             "unknown paramset value -> NULL");
    /* value of a NULL descriptor is 0 */
    TH_CHECK(pkcs11_pqc_paramset_value(NULL) == 0, "value(NULL) == 0");

    /* exercise the value accessor for each family (each reads a different union
     * member) and confirm the reverse lookup round-trips. */
    {
        const pqc_paramset_t *kem = pkcs11_pqc_paramset_from_name("ml-kem-768");
        const pqc_paramset_t *slh = pkcs11_pqc_paramset_from_name("slh-dsa-sha2-128s");
        TH_CHECK(kem && pkcs11_pqc_paramset_value(kem) == CKP_ML_KEM_768,
                 "ml-kem-768 value is CKP_ML_KEM_768");
        TH_CHECK(slh && pkcs11_pqc_paramset_value(slh) == CKP_SLH_DSA_SHA2_128S,
                 "slh-dsa-sha2-128s value is CKP_SLH_DSA_SHA2_128S");
        TH_CHECK(kem && pkcs11_pqc_paramset_from_value(ml_kem, CKP_ML_KEM_768) == kem,
                 "reverse lookup (ml_kem, value) round-trips");
        TH_CHECK(slh && pkcs11_pqc_paramset_from_value(slh_dsa, CKP_SLH_DSA_SHA2_128S) == slh,
                 "reverse lookup (slh_dsa, value) round-trips");
    }
}

/* default parameter set per algorithm. */
static void test_default_paramset(void)
{
    const pqc_paramset_t *k = pkcs11_pqc_default_paramset(ml_kem);
    const pqc_paramset_t *d = pkcs11_pqc_default_paramset(ml_dsa);
    const pqc_paramset_t *s = pkcs11_pqc_default_paramset(slh_dsa);

    TH_CHECK(k && strcmp(k->cliname, "ml-kem-768") == 0,        "ml_kem default is ml-kem-768");
    TH_CHECK(d && strcmp(d->cliname, "ml-dsa-65") == 0,         "ml_dsa default is ml-dsa-65");
    TH_CHECK(s && strcmp(s->cliname, "slh-dsa-sha2-128s") == 0, "slh_dsa default is slh-dsa-sha2-128s");
    TH_CHECK(pkcs11_pqc_default_paramset(rsa) == NULL,          "non-PQC default -> NULL");
}

/* CLI selector resolution: -b for ML-KEM/ML-DSA, -q for SLH-DSA. */
static void test_paramset_from_selector(void)
{
    const pqc_paramset_t *ps;

    /* ML-KEM / ML-DSA: numeric strength via kb (-b) */
    ps = pkcs11_pqc_paramset_from_selector(ml_kem, 768, NULL);
    TH_CHECK(ps && strcmp(ps->cliname, "ml-kem-768") == 0, "ml_kem kb=768 -> ml-kem-768");
    ps = pkcs11_pqc_paramset_from_selector(ml_dsa, 44, NULL);
    TH_CHECK(ps && strcmp(ps->cliname, "ml-dsa-44") == 0,  "ml_dsa kb=44 -> ml-dsa-44");
    TH_CHECK(pkcs11_pqc_paramset_from_selector(ml_dsa, 999, NULL) == NULL,
             "ml_dsa kb=999 (no such strength) -> NULL");

    /* ML-DSA: kb=0 with a full canonical name via qstr (-q) */
    ps = pkcs11_pqc_paramset_from_selector(ml_dsa, 0, "ml-dsa-87");
    TH_CHECK(ps && strcmp(ps->cliname, "ml-dsa-87") == 0, "ml_dsa qstr=ml-dsa-87 -> ml-dsa-87");
    /* qstr naming the wrong family is rejected */
    TH_CHECK(pkcs11_pqc_paramset_from_selector(ml_dsa, 0, "ml-kem-768") == NULL,
             "ml_dsa qstr naming a KEM -> NULL");
    /* kb=0, qstr=NULL falls back to the algorithm default */
    ps = pkcs11_pqc_paramset_from_selector(ml_dsa, 0, NULL);
    TH_CHECK(ps && strcmp(ps->cliname, "ml-dsa-65") == 0, "ml_dsa no selector -> default");

    /* SLH-DSA: variant suffix via qstr (-q) */
    ps = pkcs11_pqc_paramset_from_selector(slh_dsa, 0, "sha2-128s");
    TH_CHECK(ps && strcmp(ps->cliname, "slh-dsa-sha2-128s") == 0,
             "slh_dsa qstr=sha2-128s (suffix) -> slh-dsa-sha2-128s");
    /* the full canonical name is accepted too */
    ps = pkcs11_pqc_paramset_from_selector(slh_dsa, 0, "slh-dsa-shake-256f");
    TH_CHECK(ps && strcmp(ps->cliname, "slh-dsa-shake-256f") == 0,
             "slh_dsa qstr=full canonical name -> match");
    TH_CHECK(pkcs11_pqc_paramset_from_selector(slh_dsa, 0, "nope") == NULL,
             "slh_dsa qstr=bogus -> NULL");
    ps = pkcs11_pqc_paramset_from_selector(slh_dsa, 0, NULL);
    TH_CHECK(ps && strcmp(ps->cliname, "slh-dsa-sha2-128s") == 0,
             "slh_dsa no selector -> default");

    /* a non-PQC key type never resolves */
    TH_CHECK(pkcs11_pqc_paramset_from_selector(rsa, 2048, NULL) == NULL,
             "non-PQC keytype -> NULL");
}

/* the ec(prime256v1)-style listing display name. */
static void test_dispname(void)
{
    char buf[64];
    const pqc_paramset_t *ps;

    ps = pkcs11_pqc_paramset_from_name("ml-dsa-65");
    TH_CHECK(ps && pkcs11_pqc_paramset_dispname(ps, buf, sizeof buf) == buf, "dispname returns buf");
    TH_CHECK(ps && strcmp(buf, "mldsa(65)") == 0, "ml-dsa-65 -> mldsa(65)");

    ps = pkcs11_pqc_paramset_from_name("ml-kem-768");
    if (ps) { pkcs11_pqc_paramset_dispname(ps, buf, sizeof buf);
        TH_CHECK(strcmp(buf, "mlkem(768)") == 0, "ml-kem-768 -> mlkem(768)"); }

    ps = pkcs11_pqc_paramset_from_name("slh-dsa-sha2-128s");
    if (ps) { pkcs11_pqc_paramset_dispname(ps, buf, sizeof buf);
        TH_CHECK(strcmp(buf, "slhdsa(sha2-128s)") == 0, "slh-dsa-sha2-128s -> slhdsa(sha2-128s)"); }

    /* error paths: NULL descriptor / NULL buffer / zero length */
    TH_CHECK(pkcs11_pqc_paramset_dispname(NULL, buf, sizeof buf) == NULL, "dispname(NULL ps) -> NULL");
    ps = pkcs11_pqc_paramset_from_name("ml-dsa-65");
    TH_CHECK(pkcs11_pqc_paramset_dispname(ps, NULL, sizeof buf) == NULL, "dispname(NULL buf) -> NULL");
    TH_CHECK(pkcs11_pqc_paramset_dispname(ps, buf, 0) == NULL,           "dispname(buflen 0) -> NULL");
}

/* the usage/error paramset dump, captured through a temporary FILE. */
static void test_print_paramsets(void)
{
    FILE *fp = tmpfile();
    char content[4096];
    size_t n;

    TH_CHECK(fp != NULL, "tmpfile() available");
    if (!fp) { return; }

    pkcs11_pqc_print_paramsets(fp, ml_dsa);
    rewind(fp);
    n = fread(content, 1, sizeof content - 1, fp);
    content[n] = '\0';
    fclose(fp);

    TH_CHECK(strstr(content, "ml-dsa-44") != NULL, "ml_dsa dump lists ml-dsa-44");
    TH_CHECK(strstr(content, "ml-dsa-65") != NULL, "ml_dsa dump lists ml-dsa-65");
    TH_CHECK(strstr(content, "ml-dsa-87") != NULL, "ml_dsa dump lists ml-dsa-87");
    /* the dump is filtered by key type: no KEM entries under ml_dsa */
    TH_CHECK(strstr(content, "ml-kem") == NULL, "ml_dsa dump excludes ml-kem entries");
}

int main(void)
{
    TH_RUN(test_keytype_keyword);
    TH_RUN(test_paramset_from_name);
    TH_RUN(test_paramset_value_roundtrip);
    TH_RUN(test_default_paramset);
    TH_RUN(test_paramset_from_selector);
    TH_RUN(test_dispname);
    TH_RUN(test_print_paramsets);
#if defined(HAVE_PQC_OPENSSL)
    TH_RUN(test_mldsa_certificate_id);
#endif

    return TH_SUMMARY();
}

#else  /* !WITH_PQC */

int main(void)
{
    fprintf(stderr, "SKIP: built without PQC support (WITH_PQC undefined)\n");
    return 77;                  /* Automake protocol: 77 == skip */
}

#endif /* WITH_PQC */
