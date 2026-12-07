# Configure printed libyang context address.
#
# The following variables are used:
# PRINTED_CONTEXT_ADDRESS - "" (default) to compute the address at runtime, 0 to disable the printed context,
#                           any other value is a fixed page-aligned address used as is
#
# The following variables are set in the parent scope:
# SR_PRINTED_LYCTX_RUNTIME - Set if the address is computed at runtime, when the main SHM is created
# SR_PRINTED_LYCTX_ADDRESS - The fixed address, 0 if computed at runtime or if the printed context is disabled
#
# Behavior:
# 1. If PRINTED_CONTEXT_ADDRESS is 0, the printed context is disabled
# 2. If PRINTED_CONTEXT_ADDRESS is empty, the process creating the main SHM computes the address with
#    src/pctx_addr_calculator.c, so that it fits the page size and the virtual address space of the running
#    kernel, MAP_FIXED_NOREPLACE and sbrk() are required, the printed context is disabled otherwise
# 3. If PRINTED_CONTEXT_ADDRESS is set, this address is used, if MAP_FIXED_NOREPLACE is unavailable, MAP_FIXED
#    is used instead with potential undefined behavior, and a warning about ASLR is printed
#
# Author Roman Janota <janota@cesnet.cz>
# Copyright (c) 2025 CESNET, z.s.p.o.
#
# This source code is licensed under BSD 3-Clause License (the "License").
# You may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://opensource.org/licenses/BSD-3-Clause
#

function(SETUP_PRINTED_CONTEXT)
    # printed context disabled unless set otherwise
    set(SR_PRINTED_LYCTX_ADDRESS 0 PARENT_SCOPE)

    if("${PRINTED_CONTEXT_ADDRESS}" STREQUAL "0")
        # address is 0, printed context is disabled
        message(STATUS "Printed context: disabled")
    elseif("${PRINTED_CONTEXT_ADDRESS}" STREQUAL "")
        # no address provided, compute it at runtime
        if(NOT HAVE_MAP_FIXED_NOREPLACE)
            message(WARNING "MAP_FIXED_NOREPLACE is required to compute printed context address at runtime, but it is not available. "
                            "Provide page-aligned PRINTED_CONTEXT_ADDRESS to use printed context.")
            message(STATUS "Printed context: disabled")
            return()
        endif()
        if(NOT HAVE_SBRK)
            message(WARNING "sbrk() is required to compute printed context address at runtime, but it is not available. "
                            "Provide page-aligned PRINTED_CONTEXT_ADDRESS to use printed context.")
            message(STATUS "Printed context: disabled")
            return()
        endif()

        message(STATUS "Printed context: enabled (address computed at runtime)")
        set(SR_PRINTED_LYCTX_RUNTIME ON PARENT_SCOPE)
    else()
        # address provided, use it
        if(NOT "${PRINTED_CONTEXT_ADDRESS}" MATCHES "^(0[xX][0-9a-fA-F]+|[1-9][0-9]*)$")
            message(FATAL_ERROR "Invalid PRINTED_CONTEXT_ADDRESS \"${PRINTED_CONTEXT_ADDRESS}\", "
                                "expected empty, 0 or a page-aligned address.")
        endif()
        if(NOT HAVE_MAP_FIXED_NOREPLACE)
            # MAP_FIXED_NOREPLACE is not available, but printed context may still be used with MAP_FIXED
            message(WARNING "MAP_FIXED_NOREPLACE not available, but printed context enabled. "
                            "Consider disabling ASLR (Address Space Layout Randomization) to avoid overwriting existing memory mappings.")
        endif()

        message(STATUS "Printed context: enabled (using provided address ${PRINTED_CONTEXT_ADDRESS})")
        set(SR_PRINTED_LYCTX_ADDRESS ${PRINTED_CONTEXT_ADDRESS} PARENT_SCOPE)
    endif()
endfunction()
