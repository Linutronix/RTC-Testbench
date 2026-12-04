/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 Linutronix GmbH
 */

#ifndef TB_H
#define TB_H

#include <stdbool.h>

#include "stat.h"

struct thread_context;

struct tb_startup_mode {
	const char *binary_name;
	enum log_stat_options stat_mode;
	bool use_histogram;
	bool is_mirror;
};

void tb_startup(int argc, char *argv[], struct tb_startup_mode *mode);
void tb_stop_tx(void);
void tb_request_stop(void);
void tb_tx_record_effective(bool sent);
void tb_tx_cycle_end(const struct thread_context *ctx);
void tb_tx_thread_finished(void);
bool tb_is_rx_drain_active(void);
void tb_rx_cycle_end(const struct thread_context *ctx);

#endif /* TB_H */
