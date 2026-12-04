/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 Linutronix GmbH
 * Author Kurt Kanzenbach <kurt@linutronix.de>
 */

#ifndef PRINT_H
#define PRINT_H

void print_init(void);
void print_stats(void);
void print_final_stats(void);
void print_stop_signal(void);

extern volatile int print_stop;

#endif /* PRINT_H */
