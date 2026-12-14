/**
 * @file test_notifd_encoding.c
 * @author Roman Janota <Roman.Janota@cesnet.cz>
 * @brief tests of the sysrepo-notifd notification encodings and segmentation
 *
 * @copyright
 * Copyright (c) 2026 CESNET, z.s.p.o.
 *
 * This source code is licensed under BSD 3-Clause License (the "License").
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://opensource.org/licenses/BSD-3-Clause
 */

#define _GNU_SOURCE

#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>
#include <libyang/libyang.h>

#include "sysrepo.h"
#include "tests/tcommon.h"
#include "tnotifd.h"

/** A purpose long enough to need several small segments, any reassembly error corrupts it */
#define LONG_PURPOSE \
        "segmentation-test-purpose-0123456789-0123456789-0123456789-0123456789" \
        "-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789" \
        "-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789"

/** max-segment-size forcing every notification to be split; the floor is the 16 byte header */
#define SMALL_SEGMENT_SIZE "128"

/**
 * @brief Test: a changed encoding applies to the following notifications.
 */
static void
test_encoding_modify(void **state)
{
    struct tnotifd_state *st = *state;
    struct lyd_node *notif;
    srudpn_msg_t *msg;

    setup_sub(st, 120, "stream-xpath-filter", NCC, "encoding", ENC_JSON, NULL);
    skip_notif(st, SUB_STARTED);

    set_node(st, "1", "/test:test-leaf");
    apply_changes(st);

    notif = expect_notif_msg(st, NCC, &msg);
    assert_int_equal(srudpn_msg_get_hdr(msg)->media_type, SRUDPN_MT_JSON);
    srudpn_msg_free(msg);
    lyd_free_all(notif);

    /* change the encoding to XML */
    set_node(st, ENC_XML, SUB_XP "/encoding", 120);
    apply_changes(st);

    skip_notif(st, SUB_MODIFIED);

    set_node(st, "2", "/test:test-leaf");
    apply_changes(st);

    notif = expect_notif_msg(st, NCC, &msg);
    assert_int_equal(srudpn_msg_get_hdr(msg)->media_type, SRUDPN_MT_XML);
    srudpn_msg_free(msg);
    lyd_free_all(notif);
}

#ifdef LY_HAVE_CBOR

/**
 * @brief Test: notifications are sent in CBOR, also segmented.
 */
static void
test_encoding_cbor(void **state)
{
    struct tnotifd_state *st = *state;
    struct lyd_node *notif;
    srudpn_msg_t *msg;

    add_recv_inst(st, TEST_RECV_INST, srudpn_get_port(st->udp),
            "enable-segmentation", "true", "max-segment-size", SMALL_SEGMENT_SIZE, NULL);
    add_sub(st, 115, "stream", "NETCONF", "transport", UDP_TRANSPORT,
            "encoding", ENC_CBOR, "purpose", LONG_PURPOSE, NULL);
    bind_sub_recv(st, 115, TEST_RECV, TEST_RECV_INST);
    apply_changes(st);

    notif = expect_notif_msg(st, SUB_STARTED, &msg);
    assert_int_equal(srudpn_msg_get_hdr(msg)->media_type, SRUDPN_MT_CBOR);
    assert_int_equal(srudpn_msg_get_hdr(msg)->segmented, 1);
    srudpn_msg_free(msg);
    assert_notif_leaf(notif, "encoding", ENC_CBOR);
    assert_notif_leaf(notif, "purpose", LONG_PURPOSE);
    lyd_free_all(notif);

    /* a stream notification */
    set_node(st, "1", "/test:test-leaf");
    apply_changes(st);

    notif = expect_notif_msg(st, NCC, &msg);
    assert_int_equal(srudpn_msg_get_hdr(msg)->media_type, SRUDPN_MT_CBOR);
    srudpn_msg_free(msg);
    lyd_free_all(notif);
}

/**
 * @brief Test: a yang-push update with its anydata contents is sent in CBOR.
 */
static void
test_encoding_cbor_yang_push(void **state)
{
    struct tnotifd_state *st = *state;
    struct lyd_node *notif;
    srudpn_msg_t *msg;
    char *printed;

    set_node(st, "7", "/test:test-leaf");
    apply_changes(st);

    setup_ds_sub(st, 116, "encoding", ENC_CBOR,
            "ietf-yang-push:datastore-xpath-filter", "/test:test-leaf",
            "ietf-yang-push:periodic/period", "50", NULL);
    skip_notif(st, SUB_STARTED);

    notif = expect_notif_msg(st, PUSH_UPDATE, &msg);
    assert_int_equal(srudpn_msg_get_hdr(msg)->media_type, SRUDPN_MT_CBOR);
    srudpn_msg_free(msg);
    assert_notif_leaf(notif, "id", "116");

    /* the datastore contents */
    assert_int_equal(lyd_print_mem(&printed, notif, LYD_XML, LYD_PRINT_SHRINK), LY_SUCCESS);
    assert_non_null(strstr(printed, "<test-leaf xmlns=\"urn:test\">7</test-leaf>"));
    free(printed);
    lyd_free_all(notif);
}

#else

/**
 * @brief Test: Configuring CBOR encoding must be rejected (not implemented).
 */
static void
test_encoding_cbor_unsupported(void **state)
{
    struct tnotifd_state *st = *state;
    sr_session_ctx_t *tmp_sess = NULL;

    /* a throwaway session, the edit of the failing apply is dropped with it */
    assert_int_equal(sr_session_start(st->conn, SR_DS_RUNNING, &tmp_sess), SR_ERR_OK);

    add_recv_inst_on(tmp_sess, TEST_RECV_INST, srudpn_get_port(st->udp), NULL);
    add_sub_on(tmp_sess, 112, "stream", "NETCONF", "transport", UDP_TRANSPORT,
            "encoding", "ietf-udp-notif-transport:encode-cbor", NULL);
    set_node_on(tmp_sess, TEST_RECV_INST,
            RECV_XP "/ietf-subscribed-notif-receivers:receiver-instance-ref", 112, TEST_RECV);

    /* CBOR is not implemented by the daemon, the apply must be rejected by its validation */
    assert_int_equal(sr_apply_changes(tmp_sess, 0), SR_ERR_UNSUPPORTED);

    sr_session_stop(tmp_sess);
}

#endif /* LY_HAVE_CBOR */

/**
 * @brief Test: without an encoding leaf, the highest-priority encoding with an enabled feature (XML) is used.
 */
static void
test_default_encoding(void **state)
{
    struct tnotifd_state *st = *state;
    struct lyd_node *notif;
    srudpn_msg_t *msg;

    setup_sub(st, 110, NULL);

    notif = expect_notif_msg(st, SUB_STARTED, &msg);

    /* the highest-priority encoding with an enabled feature */
    assert_int_equal(srudpn_msg_get_hdr(msg)->media_type, SRUDPN_MT_XML);
    srudpn_msg_free(msg);
    assert_notif_leaf(notif, "encoding", ENC_XML);

    lyd_free_all(notif);
}

/**
 * @brief Test: a notification larger than max-segment-size is segmented and reassembles correctly.
 */
static void
test_segmentation_reassembly(void **state)
{
    struct tnotifd_state *st = *state;
    struct lyd_node *notif;
    srudpn_msg_t *msg;

    add_recv_inst(st, TEST_RECV_INST, srudpn_get_port(st->udp),
            "enable-segmentation", "true", "max-segment-size", SMALL_SEGMENT_SIZE, NULL);
    add_sub(st, 130, "stream", "NETCONF", "transport", UDP_TRANSPORT,
            "encoding", ENC_XML, "purpose", LONG_PURPOSE, NULL);
    bind_sub_recv(st, 130, TEST_RECV, TEST_RECV_INST);
    apply_changes(st);

    notif = expect_notif_msg(st, SUB_STARTED, &msg);

    /* the segmentation option must be present and the message must have needed several segments */
    assert_int_equal(srudpn_msg_get_hdr(msg)->segmented, 1);
    assert_int_equal(srudpn_msg_get_hdr(msg)->header_len, SRUDPN_HDR_SIZE + SRUDPN_OPT_SEGMENTATION_SIZE);
    srudpn_msg_free(msg);

    /* the reassembled payload must be exactly what was sent */
    assert_notif_leaf(notif, "id", "130");
    assert_notif_leaf(notif, "purpose", LONG_PURPOSE);

    lyd_free_all(notif);
}

/**
 * @brief Test: a notification larger than max-segment-size is sent unsegmented when segmentation is off.
 */
static void
test_segmentation_disabled(void **state)
{
    struct tnotifd_state *st = *state;
    struct lyd_node *notif;
    srudpn_msg_t *msg;

    add_recv_inst(st, TEST_RECV_INST, srudpn_get_port(st->udp),
            "enable-segmentation", "false", "max-segment-size", SMALL_SEGMENT_SIZE, NULL);
    add_sub(st, 131, "stream", "NETCONF", "transport", UDP_TRANSPORT,
            "encoding", ENC_XML, "purpose", LONG_PURPOSE, NULL);
    bind_sub_recv(st, 131, TEST_RECV, TEST_RECV_INST);
    apply_changes(st);

    notif = expect_notif_msg(st, SUB_STARTED, &msg);

    /* one datagram without the segmentation option, larger than max-segment-size */
    assert_int_equal(srudpn_msg_get_hdr(msg)->segmented, 0);
    assert_true(srudpn_msg_get_hdr(msg)->message_len > atoi(SMALL_SEGMENT_SIZE));
    srudpn_msg_free(msg);

    assert_notif_leaf(notif, "purpose", LONG_PURPOSE);
    lyd_free_all(notif);
}

/**
 * @brief Enable or disable a feature.
 *
 * @param[in] st Test state.
 * @param[in] module Module of the feature.
 * @param[in] feature Feature to change.
 * @param[in] enable Whether to enable the feature.
 */
static void
set_feature(struct tnotifd_state *st, const char *module, const char *feature, int enable)
{
    /* a feature change needs the context write lock */
    sr_release_context(st->conn);
    if (enable) {
        assert_int_equal(sr_enable_module_feature(st->conn, module, feature), SR_ERR_OK);
    } else {
        assert_int_equal(sr_disable_module_feature(st->conn, module, feature), SR_ERR_OK);
    }
    st->ly_ctx = sr_acquire_context(st->conn);
}

/**
 * @brief Teardown: re-enable the encode-xml feature.
 */
static int
enable_encode_xml(void **state)
{
    set_feature(*state, "ietf-subscribed-notifications", "encode-xml", 1);
    return 0;
}

/**
 * @brief Teardown: re-enable all the encoding features.
 */
static int
enable_all_encodings(void **state)
{
    set_feature(*state, "ietf-subscribed-notifications", "encode-xml", 1);
    set_feature(*state, "ietf-subscribed-notifications", "encode-json", 1);
#ifdef LY_HAVE_CBOR
    set_feature(*state, "ietf-udp-notif-transport", "encode-cbor", 1);
#endif /* LY_HAVE_CBOR */
    return 0;
}

/**
 * @brief Test: without an encoding leaf and with encode-xml disabled, JSON is used.
 */
static void
test_default_encoding_xml_disabled(void **state)
{
    struct tnotifd_state *st = *state;
    struct lyd_node *notif;
    srudpn_msg_t *msg;

    set_feature(st, "ietf-subscribed-notifications", "encode-xml", 0);

    setup_sub(st, 111, NULL);

    notif = expect_notif_msg(st, SUB_STARTED, &msg);
    assert_int_equal(srudpn_msg_get_hdr(msg)->media_type, SRUDPN_MT_JSON);
    srudpn_msg_free(msg);
    assert_notif_leaf(notif, "encoding", ENC_JSON);
    lyd_free_all(notif);
}

/**
 * @brief Test: without an encoding leaf and with all the encoding features disabled, the subscription is rejected.
 */
static void
test_default_encoding_all_disabled(void **state)
{
    struct tnotifd_state *st = *state;

    set_feature(st, "ietf-subscribed-notifications", "encode-xml", 0);
    set_feature(st, "ietf-subscribed-notifications", "encode-json", 0);
#ifdef LY_HAVE_CBOR
    set_feature(st, "ietf-udp-notif-transport", "encode-cbor", 0);
#endif /* LY_HAVE_CBOR */

    stage_sub(st, 112, NULL);
    apply_rejected(st, SR_ERR_UNSUPPORTED);
}

/* MAIN */
int
main(void)
{
    const struct CMUnitTest tests[] = {
#ifdef LY_HAVE_CBOR
        cmocka_unit_test_setup(test_encoding_cbor, tnotifd_reset),
        cmocka_unit_test_setup(test_encoding_cbor_yang_push, tnotifd_reset),
#else
        cmocka_unit_test_setup(test_encoding_cbor_unsupported, tnotifd_reset),
#endif /* LY_HAVE_CBOR */
        cmocka_unit_test_setup(test_default_encoding, tnotifd_reset),
        cmocka_unit_test_setup_teardown(test_default_encoding_xml_disabled, tnotifd_reset, enable_encode_xml),
        cmocka_unit_test_setup_teardown(test_default_encoding_all_disabled, tnotifd_reset, enable_all_encodings),
        cmocka_unit_test_setup(test_encoding_modify, tnotifd_reset),
        cmocka_unit_test_setup(test_segmentation_reassembly, tnotifd_reset),
        cmocka_unit_test_setup(test_segmentation_disabled, tnotifd_reset),
    };

    setenv("CMOCKA_TEST_ABORT", "1", 1);
    test_init();
    return cmocka_run_group_tests(tests, tnotifd_setup, tnotifd_teardown);
}
