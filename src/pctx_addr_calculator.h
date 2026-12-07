/**
 * @file pctx_addr_calculator.h
 * @author Roman Janota <janota@cesnet.cz>
 * @brief Calculator for the memory address to map the printed libyang context to
 *
 * Copyright (c) 2025 CESNET, z.s.p.o.
 *
 * This source code is licensed under BSD 3-Clause License (the "License").
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://opensource.org/licenses/BSD-3-Clause
 */

#ifndef _PCTX_ADDR_CALCULATOR_H
#define _PCTX_ADDR_CALCULATOR_H

#include <stdint.h>

/**
 * @brief Calculates a page-aligned address approximately halfway between the stack and heap.
 *
 * Used when the main SHM is created, to get the address all the processes map the printed context to.
 *
 * @note Assumes that the stack grows downwards and the heap grows upwards and that
 * the heap is on a lower address than the stack in the process' virtual address space.
 *
 * @return The calculated address, 0 on failure with errno set.
 */
uintptr_t sr_pctx_addr_calculate(void);

#endif
