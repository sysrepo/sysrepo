# Configure printed libyang context.
#
# The following variables are used:
# ENABLE_PRINTED_CONTEXT - Use the printed context, its address is computed at runtime when the main SHM is created
#
# The following variables are set in the parent scope:
# SR_PRINTED_LYCTX - Set if the printed context is used
#
# Behavior:
# 1. If ENABLE_PRINTED_CONTEXT is OFF, the printed context is disabled
# 2. Checks that MAP_FIXED_NOREPLACE and sbrk() are available on the system, disables the printed context otherwise
# 3. Sets SR_PRINTED_LYCTX for use in source code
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
    if(NOT ENABLE_PRINTED_CONTEXT)
        message(STATUS "Printed context: disabled")
        return()
    endif()

    # the address must not overwrite an existing mapping
    if(NOT HAVE_MAP_FIXED_NOREPLACE)
        message(WARNING "MAP_FIXED_NOREPLACE is required to map printed context, but it is not available.")
        message(STATUS "Printed context: disabled")
        return()
    endif()

    # the address is computed from the heap break
    if(NOT HAVE_SBRK)
        message(WARNING "sbrk() is required to compute printed context address, but it is not available.")
        message(STATUS "Printed context: disabled")
        return()
    endif()

    message(STATUS "Printed context: enabled (address computed at runtime)")
    set(SR_PRINTED_LYCTX ON PARENT_SCOPE)
endfunction()
