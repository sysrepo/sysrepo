/**
 * @file error_format.c
 * @author Michal Vasko <mvasko@cesnet.cz>
 * @brief Functions for simplified manipulation with callback errors.
 *
 * @copyright
 * Copyright (c) 2018 - 2026 Deutsche Telekom AG.
 * Copyright (c) 2018 - 2026 CESNET, z.s.p.o.
 *
 * This source code is licensed under BSD 3-Clause License (the "License").
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://opensource.org/licenses/BSD-3-Clause
 */

#define _GNU_SOURCE

#include "error_format.h"

#include <stdint.h>

#include "../sysrepo.h"
#include "common_types.h"
#include "config.h"
#include "log.h"

/**
 * @brief Set NETCONF callback error or add another if a NETCONF error has already been set.
 *
 * @param[in] session Implicit session provided in a callback.
 * @param[in] error_type NETCONF error type.
 * @param[in] error_tag NETCONF error tag.
 * @param[in] error_app_tag Optional NETCONF error app tag.
 * @param[in] error_path Optional NETCONF error path.
 * @param[in] error_message NETCONF error message.
 * @param[in] error_info_xml Optional NETCONF error-info element(s) as an XML string.
 * @return err_info, NULl on success.
 */
static sr_error_info_t *
_sr_session_set_netconf_error(sr_session_ctx_t *session, const char *error_type, const char *error_tag,
        const char *error_app_tag, const char *error_path, const char *error_message, const char *error_info_xml)
{
    sr_error_info_t *err_info = NULL;

    if (!session || !session->ev || !error_type || !error_tag || !error_message) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Invalid arguments for function \"%s\".", __func__);
        return err_info;
    }

    /* check error type */
    if (strcmp(error_type, "transport") && strcmp(error_type, "rpc") && strcmp(error_type, "protocol") &&
            strcmp(error_type, "application")) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Invalid error type \"%s\".", error_type);
        return err_info;
    }

    /* check error tag */
    if (strcmp(error_tag, "in-use") && strcmp(error_tag, "invalid-value") && strcmp(error_tag, "too-big") &&
            strcmp(error_tag, "missing-attribute") && strcmp(error_tag, "bad-attribute") &&
            strcmp(error_tag, "unknown-attribute") && strcmp(error_tag, "missing-element") &&
            strcmp(error_tag, "bad-element") && strcmp(error_tag, "unknown-element") &&
            strcmp(error_tag, "unknown-namespace") && strcmp(error_tag, "access-denied") &&
            strcmp(error_tag, "lock-denied") && strcmp(error_tag, "resource-denied") &&
            strcmp(error_tag, "rollback-failed") && strcmp(error_tag, "data-exists") &&
            strcmp(error_tag, "data-missing") && strcmp(error_tag, "operation-not-supported") &&
            strcmp(error_tag, "operation-failed") && strcmp(error_tag, "malformed-message")) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Invalid error tag \"%s\".", error_tag);
        return err_info;
    }

    /* create a new NETCONF error */
    sr_errinfo_add(&session->ev_err_info, SR_ERR_OPERATION_FAILED, "NETCONF", NULL, error_message, NULL);

    /* error-type */
    sr_session_push_error_data(session, strlen(error_type) + 1, error_type);

    /* error-tag */
    sr_session_push_error_data(session, strlen(error_tag) + 1, error_tag);

    /* error-app-tag */
    if (!error_app_tag) {
        error_app_tag = "";
    }
    sr_session_push_error_data(session, strlen(error_app_tag) + 1, error_app_tag);

    /* error-path */
    if (!error_path) {
        error_path = "";
    }
    sr_session_push_error_data(session, strlen(error_path) + 1, error_path);

    /* error-info XML */
    if (!error_info_xml) {
        error_info_xml = "";
    }
    sr_session_push_error_data(session, strlen(error_info_xml) + 1, error_info_xml);

    return NULL;
}

API int
sr_session_set_netconf_error(sr_session_ctx_t *session, const char *error_type, const char *error_tag,
        const char *error_app_tag, const char *error_path, const char *error_message, uint32_t error_info_count, ...)
{
    sr_error_info_t *err_info = NULL;
    va_list vargs;
    const char *elem, *val;
    uint32_t i, xml_len = 0, len;
    char *xml = NULL;
    int rc = SR_ERR_OK;

    /* create XML string from error-info */
    va_start(vargs, error_info_count);
    for (i = 0; i < error_info_count; ++i) {
        /* element, value */
        elem = va_arg(vargs, const char *);
        val = va_arg(vargs, const char *);

        /* calculate new length */
        len = xml_len + 1 + strlen(elem) + 1 + strlen(val) + 2 + strlen(elem) + 1;

        /* make space */
        xml = sr_realloc(xml, len + 1);
        SR_CHECK_MEM_GOTO(!xml, err_info, cleanup);

        /* add new element and value */
        sprintf(xml + xml_len, "<%s>%s</%s>", elem, val, elem);
        xml_len = len;
    }
    va_end(vargs);

    /* set the parameters */
    if ((err_info = _sr_session_set_netconf_error(session, error_type, error_tag, error_app_tag, error_path,
            error_message, xml))) {
        goto cleanup;
    }

cleanup:
    free(xml);
    if (err_info) {
        /* do not modify session errors */
        rc = err_info->err[0].err_code;
        sr_errinfo_free(&err_info);
    }
    return rc;
}

API int
sr_session_set_netconf_error2(sr_session_ctx_t *session, const char *error_type, const char *error_tag,
        const char *error_app_tag, const char *error_path, const char *error_message, uint32_t error_info_count,
        const char **error_info_elems, const char **error_info_values)
{
    sr_error_info_t *err_info = NULL;
    uint32_t i, xml_len = 0, len;
    char *xml = NULL;
    int rc = SR_ERR_OK;

    /* create XML string from error-info */
    for (i = 0; i < error_info_count; ++i) {
        /* calculate new length */
        len = xml_len + 1 + strlen(error_info_elems[i]) + 1 + strlen(error_info_values[i]) + 2 +
                strlen(error_info_elems[i]) + 1;

        /* make space */
        xml = sr_realloc(xml, len + 1);
        SR_CHECK_MEM_GOTO(!xml, err_info, cleanup);

        /* add new element and value */
        sprintf(xml + xml_len, "<%s>%s</%s>", error_info_elems[i], error_info_values[i], error_info_elems[i]);
        xml_len = len;
    }

    /* set the parameters */
    if ((err_info = _sr_session_set_netconf_error(session, error_type, error_tag, error_app_tag, error_path,
            error_message, xml))) {
        goto cleanup;
    }

cleanup:
    free(xml);
    if (err_info) {
        /* do not modify session errors */
        rc = err_info->err[0].err_code;
        sr_errinfo_free(&err_info);
    }
    return rc;
}

API int
sr_session_set_netconf_error3(sr_session_ctx_t *session, const char *error_type, const char *error_tag,
        const char *error_app_tag, const char *error_path, const char *error_message, const char *error_info_xml)
{
    sr_error_info_t *err_info = NULL;
    int rc = SR_ERR_OK;

    /* set the parameters */
    if ((err_info = _sr_session_set_netconf_error(session, error_type, error_tag, error_app_tag, error_path,
            error_message, error_info_xml))) {
        goto cleanup;
    }

cleanup:
    if (err_info) {
        /* do not modify session errors */
        rc = err_info->err[0].err_code;
        sr_errinfo_free(&err_info);
    }
    return rc;
}

/**
 * @brief Set NETCONF callback error or add another if a NETCONF error has already been set.
 *
 * @param[in] err_info Error info in a plugin.
 * @param[in] error_type NETCONF error type.
 * @param[in] error_tag NETCONF error tag.
 * @param[in] error_app_tag Optional NETCONF error app tag.
 * @param[in] error_path Optional NETCONF error path.
 * @param[in] error_message NETCONF error message.
 * @return err_info, NULl on success.
 */
static sr_error_info_t *
_srplg_errinfo_set_netconf_error(sr_error_info_t **err_info, const char *error_type, const char *error_tag,
        const char *error_app_tag, const char *error_path, const char *error_message)
{
    sr_error_info_t *err_info2 = NULL;

    if (!err_info || !error_type || !error_tag || !error_message) {
        sr_errinfo_new(&err_info2, SR_ERR_INVAL_ARG, "Invalid arguments for function \"%s\".", __func__);
        return err_info2;
    }

    /* check error type */
    if (strcmp(error_type, "transport") && strcmp(error_type, "rpc") && strcmp(error_type, "protocol") &&
            strcmp(error_type, "application")) {
        sr_errinfo_new(&err_info2, SR_ERR_INVAL_ARG, "Invalid error type \"%s\".", error_type);
        return err_info2;
    }

    /* check error tag */
    if (strcmp(error_tag, "in-use") && strcmp(error_tag, "invalid-value") && strcmp(error_tag, "too-big") &&
            strcmp(error_tag, "missing-attribute") && strcmp(error_tag, "bad-attribute") &&
            strcmp(error_tag, "unknown-attribute") && strcmp(error_tag, "missing-element") &&
            strcmp(error_tag, "bad-element") && strcmp(error_tag, "unknown-element") &&
            strcmp(error_tag, "unknown-namespace") && strcmp(error_tag, "access-denied") &&
            strcmp(error_tag, "lock-denied") && strcmp(error_tag, "resource-denied") &&
            strcmp(error_tag, "rollback-failed") && strcmp(error_tag, "data-exists") &&
            strcmp(error_tag, "data-missing") && strcmp(error_tag, "operation-not-supported") &&
            strcmp(error_tag, "operation-failed") && strcmp(error_tag, "malformed-message")) {
        sr_errinfo_new(&err_info2, SR_ERR_INVAL_ARG, "Invalid error tag \"%s\".", error_tag);
        return err_info2;
    }

    /* create a new NETCONF error */
    sr_errinfo_add(err_info, SR_ERR_OPERATION_FAILED, "NETCONF", NULL, error_message, NULL);

    /* error-type */
    srplg_errinfo_push_error_data(*err_info, strlen(error_type) + 1, error_type);

    /* error-tag */
    srplg_errinfo_push_error_data(*err_info, strlen(error_tag) + 1, error_tag);

    /* error-app-tag */
    if (!error_app_tag) {
        error_app_tag = "";
    }
    srplg_errinfo_push_error_data(*err_info, strlen(error_app_tag) + 1, error_app_tag);

    /* error-path */
    if (!error_path) {
        error_path = "";
    }
    srplg_errinfo_push_error_data(*err_info, strlen(error_path) + 1, error_path);

    return NULL;
}

API int
srplg_errinfo_set_netconf_error(sr_error_info_t **err_info, const char *error_type, const char *error_tag,
        const char *error_app_tag, const char *error_path, const char *error_message, uint32_t error_info_count, ...)
{
    sr_error_info_t *err_info2 = NULL;
    va_list vargs;
    const char *arg;
    uint32_t i;
    int rc = SR_ERR_OK;

    /* set all parameters except error info */
    err_info2 = _srplg_errinfo_set_netconf_error(err_info, error_type, error_tag, error_app_tag, error_path, error_message);
    if (err_info2) {
        goto cleanup;
    }

    /* error-info count */
    srplg_errinfo_push_error_data(*err_info, sizeof error_info_count, &error_info_count);

    /* error-info */
    va_start(vargs, error_info_count);
    for (i = 0; i < error_info_count; ++i) {
        /* element */
        arg = va_arg(vargs, const char *);
        srplg_errinfo_push_error_data(*err_info, strlen(arg) + 1, arg);

        /* value */
        arg = va_arg(vargs, const char *);
        srplg_errinfo_push_error_data(*err_info, strlen(arg) + 1, arg);
    }
    va_end(vargs);

cleanup:
    if (err_info2) {
        rc = err_info2->err[0].err_code;
        sr_errinfo_free(&err_info2);
    }
    return rc;
}

API int
srplg_errinfo_set_netconf_error2(sr_error_info_t **err_info, const char *error_type, const char *error_tag,
        const char *error_app_tag, const char *error_path, const char *error_message, uint32_t error_info_count,
        const char **error_info_elems, const char **error_info_values)
{
    sr_error_info_t *err_info2 = NULL;
    uint32_t i;
    int rc = SR_ERR_OK;

    /* set all parameters except error info */
    err_info2 = _srplg_errinfo_set_netconf_error(err_info, error_type, error_tag, error_app_tag, error_path, error_message);
    if (err_info2) {
        goto cleanup;
    }

    /* error-info count */
    srplg_errinfo_push_error_data(*err_info, sizeof error_info_count, &error_info_count);

    /* error-info */
    for (i = 0; i < error_info_count; ++i) {
        /* element */
        srplg_errinfo_push_error_data(*err_info, strlen(error_info_elems[i]) + 1, error_info_elems[i]);

        /* value */
        srplg_errinfo_push_error_data(*err_info, strlen(error_info_values[i]) + 1, error_info_values[i]);
    }

cleanup:
    if (err_info2) {
        rc = err_info2->err[0].err_code;
        sr_errinfo_free(&err_info2);
    }
    return rc;
}

API int
sr_err_get_netconf_error(const sr_error_info_err_t *err, const char **error_type, const char **error_tag,
        const char **error_app_tag, const char **error_path, const char **error_message,
        const char ***error_info_elements, const char ***error_info_values, uint32_t *error_info_count)
{
    sr_error_info_t *err_info = NULL;
    const char *xml;
    int rc = SR_ERR_OK;

    if (!err || !err->error_format || strcmp(err->error_format, "NETCONF") || !error_type || !error_tag ||
            !error_app_tag || !error_path || !error_message || !error_info_elements || !error_info_values ||
            !error_info_count) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Invalid arguments for function \"%s\".", __func__);
        sr_errinfo_free(&err_info);
        return SR_ERR_INVAL_ARG;
    }

    *error_info_elements = NULL;
    *error_info_values = NULL;
    *error_info_count = 0;

    /* get all the params and error-info as an XML string */
    if ((rc = sr_err_get_netconf_error2(err, error_type, error_tag, error_app_tag, error_path, error_message, &xml))) {
        return rc;
    }

    if (xml) {
        sr_errinfo_new(&err_info, SR_ERR_UNSUPPORTED, "Unable to return <error-info> elements, "
                "use sr_err_get_netconf_error2() instead.");
        goto cleanup;
    }

cleanup:
    if (err_info) {
        /* do not modify session errors */
        rc = err_info->err[0].err_code;
        sr_errinfo_free(&err_info);
    }
    return rc;
}

API int
sr_err_get_netconf_error2(const sr_error_info_err_t *err, const char **error_type, const char **error_tag,
        const char **error_app_tag, const char **error_path, const char **error_message, const char **error_info_xml)
{
    sr_error_info_t *err_info = NULL;
    uint32_t data_idx = 0;
    int rc = SR_ERR_OK;

    if (!err || !err->error_format || strcmp(err->error_format, "NETCONF") || !error_type || !error_tag ||
            !error_app_tag || !error_path || !error_message || !error_info_xml) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Invalid arguments for function \"%s\".", __func__);
        sr_errinfo_free(&err_info);
        return SR_ERR_INVAL_ARG;
    }

    *error_tag = NULL;
    *error_app_tag = NULL;
    *error_path = NULL;
    *error_message = NULL;
    *error_info_xml = NULL;

    /* error-message */
    *error_message = err->message;

    /* error-type */
    if (sr_get_error_data(err, data_idx++, NULL, (const void **)error_type)) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Missing NETCONF \"error-type\".");
        goto cleanup;
    }

    /* error-tag */
    if (sr_get_error_data(err, data_idx++, NULL, (const void **)error_tag)) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Missing NETCONF \"error-tag\".");
        goto cleanup;
    }

    /* error-app-tag */
    if (sr_get_error_data(err, data_idx++, NULL, (const void **)error_app_tag)) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Missing NETCONF \"error-app-tag\".");
        goto cleanup;
    }
    if (!(*error_app_tag)[0]) {
        *error_app_tag = NULL;
    }

    /* error-path */
    if (sr_get_error_data(err, data_idx++, NULL, (const void **)error_path)) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Missing NETCONF \"error-path\".");
        goto cleanup;
    }
    if (!(*error_path)[0]) {
        *error_path = NULL;
    }

    /* error-info XMLcount */
    if (sr_get_error_data(err, data_idx++, NULL, (const void **)error_info_xml)) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Missing NETCONF \"error-info\" XML.");
        goto cleanup;
    }
    if (!(*error_info_xml)[0]) {
        *error_info_xml = NULL;
    }

cleanup:
    if (err_info) {
        /* do not modify session errors */
        rc = err_info->err[0].err_code;
        sr_errinfo_free(&err_info);
    }
    return rc;
}

API int
sr_err_get_netconf_error_idx(const sr_error_info_err_t *err, uint32_t idx, const char **error_type, const char **error_tag,
        const char **error_app_tag, const char **error_path, const char **error_message,
        const char ***error_info_elements, const char ***error_info_values, uint32_t *error_info_count)
{
    sr_error_info_t *err_info = NULL;

    if (idx) {
        sr_errinfo_new(&err_info, SR_ERR_INVAL_ARG, "Invalid arguments for function \"%s\".", __func__);
        sr_errinfo_free(&err_info);
        return SR_ERR_INVAL_ARG;
    }

    return sr_err_get_netconf_error(err, error_type, error_tag, error_app_tag, error_path, error_message,
            error_info_elements, error_info_values, error_info_count);
}
