#include <fprint.h>
#include <drivers_api.h>
#include <glib.h>
#include <dlfcn.h>
#include <openssl/sha.h>
#include <string.h>

#include "syna_tables.h"
#include "syna_tls.h"
#include "syna_flash.h"
#include "syna_capture.h"

static void
test_tables_lookup(void)
{
  const SynaPidBlobs *b_b7 = syna_lookup_pid_blobs(0x06cb, 0x00b7);
  g_assert_nonnull(b_b7);
  g_assert_nonnull(b_b7->init_hardcoded);
  g_assert_cmpuint(b_b7->init_hardcoded_len, >, 100);
  g_assert_nonnull(b_b7->db_write_enable);

  const SynaPidBlobs *b_9a = syna_lookup_pid_blobs(0x06cb, 0x009a);
  g_assert_nonnull(b_9a);
  g_assert_true(b_b7->init_hardcoded == b_9a->init_hardcoded);

  const SynaPidBlobs *b_90 = syna_lookup_pid_blobs(0x138a, 0x0090);
  const SynaPidBlobs *b_97 = syna_lookup_pid_blobs(0x138a, 0x0097);
  const SynaPidBlobs *b_9d = syna_lookup_pid_blobs(0x138a, 0x009d);
  const SynaPidBlobs *b_ab = syna_lookup_pid_blobs(0x138a, 0x00ab);
  g_assert_nonnull(b_90);
  g_assert_nonnull(b_97);
  g_assert_nonnull(b_9d);
  g_assert_nonnull(b_ab);
  g_assert_true(b_ab->init_hardcoded == b_97->init_hardcoded);

  const SynaSensorTypeInfo *st = syna_lookup_sensor_type(0x0199);
  g_assert_nonnull(st);
  g_assert_cmpuint(st->lines_per_calibration_data, ==, 112);

  const SynaFlashIcInfo *fic = syna_lookup_flash_ic(0x0020, 0x0020, 524288U);
  g_assert_nonnull(fic);
  g_assert_cmpuint(fic->size, ==, 524288U);
}

static void
test_tls_prf_and_cert(void)
{
  static const uint8_t secret[16] = {
    0x9b,0xbe,0x43,0x6b,0xa9,0x40,0xf0,0x17,
    0xb1,0x76,0x52,0x84,0x9a,0x71,0xdb,0x35
  };
  static const uint8_t seed[] = "test label";
  uint8_t out1[48] = {0};
  uint8_t out2[48] = {0};

  syna_tls_prf(secret, sizeof(secret), seed, sizeof(seed) - 1, out1, sizeof(out1));
  syna_tls_prf(secret, sizeof(secret), seed, sizeof(seed) - 1, out2, sizeof(out2));
  g_assert_cmpmem(out1, sizeof(out1), out2, sizeof(out2));

  /* Not all zeros */
  gboolean nonzero = FALSE;
  for (size_t i = 0; i < sizeof(out1); i++)
    if (out1[i] != 0) nonzero = TRUE;
  g_assert_true(nonzero);

  /* Generated P-256 handshake cert must be 444-byte Validity proprietary ECDSA cert (magic 0x17) */
  uint8_t x[32], y[32];
  memset(x, 0x42, sizeof(x));
  memset(y, 0x24, sizeof(y));
  uint8_t *cert = NULL;
  size_t cert_len = 0;
  GError *err = NULL;
  gboolean ok = syna_tls_make_hs_cert(x, y, &cert, &cert_len, &err);
  g_assert_no_error(err);
  g_assert_true(ok);
  g_assert_nonnull(cert);
  g_assert_cmpuint(cert_len, ==, 444);
  g_assert_cmpuint(cert[0], ==, 0x17);
  g_free(cert);
}

static void
test_sid_and_finger_map(void)
{
  uint8_t sid[0x4c];
  size_t sid_len = 0;
  syna_make_uid_sid_bytes(1000u, sid, &sid_len);
  g_assert_cmpuint(sid_len, ==, 0x4c);
  uint32_t decoded = syna_extract_uid_from_sid_bytes(sid, sid_len);
  g_assert_cmpuint(decoded, ==, 1000u);

  for (int f = FP_FINGER_LEFT_THUMB; f <= FP_FINGER_RIGHT_LITTLE; f++) {
    uint16_t sub = syna_fp_finger_to_subtype((FpFinger)f);
    g_assert_cmpuint(sub, !=, 0);
    FpFinger back = syna_subtype_to_fp_finger(sub);
    g_assert_cmpint(back, ==, f);
  }
}

static void
test_tod_shared_module_load(void)
{
  void *h = dlopen(TOD_MODULE_PATH, RTLD_NOW);
  if (!h)
    g_error("dlopen(%s) failed: %s", TOD_MODULE_PATH, dlerror());

  GType (*get_type_fn)(void) = (GType (*)(void))dlsym(h, "fpi_tod_shared_driver_get_type");
  g_assert_nonnull(get_type_fn);

  GType t = get_type_fn();
  g_assert_true(t != G_TYPE_INVALID);
  g_assert_true(g_type_is_a(t, FP_TYPE_DEVICE));

  FpDeviceClass *cls = g_type_class_ref(t);
  g_assert_nonnull(cls);
  g_assert_cmpstr(cls->id, ==, "synaptics-hp");
  g_assert_nonnull(cls->probe);
  g_assert_nonnull(cls->open);
  g_assert_nonnull(cls->enroll);
  g_assert_nonnull(cls->verify);
  g_assert_nonnull(cls->identify);
  g_assert_nonnull(cls->list);
  g_assert_nonnull(cls->delete);
  g_type_class_unref(cls);
  dlclose(h);
}

static void
test_glow_command_payloads(void)
{
  /* Exact 125-byte payloads from python-validity's glow_start_scan/glow_end_scan. */
  static const uint8_t expected_start[125] = {
    0x39, 0x20, 0xbf, 0x02, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x99, 0x00, 0x20, 0x00, 0x00, 0x00,
    0x00, 0x99, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00,
    0x00, 0x00, 0x99, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  static const uint8_t expected_end[125] = {
    0x39, 0xf4, 0x01, 0x00, 0x00, 0xf4, 0x01, 0x00, 0x00, 0x01, 0xff, 0x00, 0x20, 0x00, 0x00, 0x00,
    0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf4, 0x01, 0x00,
    0x00, 0x00, 0xff, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  const uint8_t *cmd = NULL;
  size_t len = 0;

  syna_sensor_get_glow_start_cmd(&cmd, &len);
  g_assert_cmpuint(len, ==, 125);
  g_assert_cmpuint(cmd[72], ==, 0x20);
  g_assert_cmpmem(cmd, len, expected_start, sizeof(expected_start));

  syna_sensor_get_glow_end_cmd(&cmd, &len);
  g_assert_cmpuint(len, ==, 125);
  g_assert_cmpuint(cmd[72], ==, 0x20);
  g_assert_cmpmem(cmd, len, expected_end, sizeof(expected_end));
}

static void
test_clean_slate_validation(void)
{
  static const uint8_t img[16] = {
    0x04, 0x00, 0x02, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
    0x01, 0x02, 0x03, 0x04, 0x10, 0x20, 0x30, 0x40
  };
  uint8_t hdr[0x44] = { 0 };

  hdr[0] = 0x02;
  hdr[1] = 0x50;
  hdr[2] = (uint8_t)sizeof(img);
  hdr[3] = 0;
  SHA256(img, sizeof(img), hdr + 4);

  g_assert_true(syna_clean_slate_valid(hdr, sizeof(hdr), img, sizeof(img)));
  g_assert_false(syna_clean_slate_valid(hdr, 0x43, img, sizeof(img)));
  g_assert_false(syna_clean_slate_valid(NULL, sizeof(hdr), img, sizeof(img)));

  hdr[0] = 0x03;
  g_assert_false(syna_clean_slate_valid(hdr, sizeof(hdr), img, sizeof(img)));
  hdr[0] = 0x02;

  hdr[2]++;
  g_assert_false(syna_clean_slate_valid(hdr, sizeof(hdr), img, sizeof(img)));
  hdr[2]--;

  hdr[40] = 1;
  g_assert_false(syna_clean_slate_valid(hdr, sizeof(hdr), img, sizeof(img)));
  hdr[40] = 0;

  hdr[4] ^= 1;
  g_assert_false(syna_clean_slate_valid(hdr, sizeof(hdr), img, sizeof(img)));
  hdr[4] ^= 1;

  uint8_t bad_img[sizeof(img)];
  memcpy(bad_img, img, sizeof(bad_img));
  bad_img[7] ^= 1;
  g_assert_false(syna_clean_slate_valid(hdr, sizeof(hdr), bad_img, sizeof(bad_img)));
}

int
main(int argc, char **argv)
{
  g_test_init(&argc, &argv, NULL);
  g_test_add_func("/syna/tables_lookup", test_tables_lookup);
  g_test_add_func("/syna/tls_prf_and_cert", test_tls_prf_and_cert);
  g_test_add_func("/syna/sid_and_finger_map", test_sid_and_finger_map);
  g_test_add_func("/syna/clean_slate_validation", test_clean_slate_validation);
  g_test_add_func("/syna/glow_command_payloads", test_glow_command_payloads);
  g_test_add_func("/syna/tod_shared_module_load", test_tod_shared_module_load);
  return g_test_run();
}
