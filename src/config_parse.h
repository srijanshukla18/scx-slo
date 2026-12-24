/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SLO config file parsing and validation. Kept free of libbpf so the tests can
 * compile it.
 */
#ifndef __SCX_SLO_CONFIG_PARSE_H
#define __SCX_SLO_CONFIG_PARSE_H

#include <stdio.h>
#include <string.h>
#include "scx_slo.h"

#define MAX_LINE_LENGTH 256
#define MAX_CGROUP_PATH 512
#define CGROUP_FS_ROOT "/sys/fs/cgroup"

struct slo_config_entry {
	char cgroup_path[MAX_CGROUP_PATH];
	__u64 budget_ms;
	__u32 importance;
};

/*
 * Validate cgroup path for security - prevent path traversal attacks.
 * Returns 0 on success, -1 on failure.
 */
static inline int validate_cgroup_path(const char *path)
{
	if (!path || strlen(path) == 0) {
		fprintf(stderr, "Error: Empty cgroup path\n");
		return -1;
	}

	/* Path must start with / (absolute within cgroup hierarchy) */
	if (path[0] != '/') {
		fprintf(stderr, "Error: Cgroup path must be absolute (start with /): %s\n", path);
		return -1;
	}

	/* Check for path traversal attempts */
	if (strstr(path, "..") != NULL) {
		fprintf(stderr, "Error: Path traversal detected in cgroup path: %s\n", path);
		return -1;
	}

	/* Check path length */
	if (strlen(path) >= MAX_CGROUP_PATH - strlen(CGROUP_FS_ROOT) - 1) {
		fprintf(stderr, "Error: Cgroup path too long: %s\n", path);
		return -1;
	}

	/* Allow alphanumeric, /, -, _, ., @, : */
	for (const char *p = path; *p; p++) {
		char c = *p;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '/' || c == '-' ||
		      c == '_' || c == '.' || c == '@' || c == ':')) {
			fprintf(stderr, "Error: Invalid character '%c' in cgroup path: %s\n", c, path);
			return -1;
		}
	}

	return 0;
}

/* Validate SLO configuration entry */
static inline int validate_config_entry(const struct slo_config_entry *entry)
{
	/* Security: validate cgroup path first to prevent path traversal */
	if (validate_cgroup_path(entry->cgroup_path) != 0)
		return -1;

	if (entry->budget_ms < MIN_BUDGET_NS / 1000000 ||
	    entry->budget_ms > MAX_BUDGET_NS / 1000000) {
		fprintf(stderr, "Invalid budget %llu ms (must be %llu-%llu ms)\n",
			(unsigned long long)entry->budget_ms,
			(unsigned long long)(MIN_BUDGET_NS / 1000000),
			(unsigned long long)(MAX_BUDGET_NS / 1000000));
		return -1;
	}

	if (entry->importance < MIN_IMPORTANCE || entry->importance > MAX_IMPORTANCE) {
		fprintf(stderr, "Invalid importance %u (must be %u-%u)\n",
			entry->importance, MIN_IMPORTANCE, MAX_IMPORTANCE);
		return -1;
	}

	return 0;
}

/*
 * Parse "cgroup_path budget_ms importance".
 * Returns 0 if all three fields were read, -1 otherwise.
 */
static inline int parse_config_line(const char *line, struct slo_config_entry *entry)
{
	unsigned long long budget_ms;

	if (sscanf(line, "%511s %llu %u",
		   entry->cgroup_path, &budget_ms, &entry->importance) != 3)
		return -1;

	entry->budget_ms = budget_ms;
	return 0;
}

#endif /* __SCX_SLO_CONFIG_PARSE_H */
