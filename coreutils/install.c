/* vi: set sw=4 ts=4: */
/*
 * Copyright (C) 2003 by Glenn McGrath
 * Modified 2026-12-12: optional per-file atomic installation.
 * SELinux support: by Yuichi Nakamura <ynakam@hitachisoft.jp>
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
//config:config INSTALL
//config:	bool "install (12 kb)"
//config:	default y
//config:	help
//config:	Copy files and set attributes.
//config:
//config:config FEATURE_INSTALL_LONG_OPTIONS
//config:	bool "Enable long options"
//config:	default y
//config:	depends on INSTALL && LONG_OPTS
//config:
//config:config FEATURE_INSTALL_ATOMIC
//config:	bool "Enable --atomic file replacement"
//config:	default y
//config:	depends on FEATURE_INSTALL_LONG_OPTIONS && !SELINUX
//config:	help
//config:	Prepare regular files in the destination directory and rename
//config:	each into place after all requested operations succeed.
//config:	Requires a trusted directory. Does not implement SELinux labeling.

//applet:IF_INSTALL(APPLET(install, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_INSTALL) += install.o

/* -v, -b, -c are ignored */
//usage:#define install_trivial_usage
//usage:	IF_FEATURE_INSTALL_ATOMIC("[--atomic] ")
//usage:	"[-cdDsp] [-o USER] [-g GRP] [-m MODE] [-t DIR] [SOURCE]... DEST"
//usage:#define install_full_usage "\n\n"
//usage:       "Copy files and set attributes\n"
//usage:     "\n	-c	Just copy (default)"
//usage:     "\n	-d	Create directories"
//usage:     "\n	-D	Create leading target directories"
//usage:     "\n	-s	Strip symbol table"
//usage:     "\n	-p	Preserve date"
//usage:     "\n	-o USER	Set ownership"
//usage:     "\n	-g GRP	Set group ownership"
//usage:     "\n	-m MODE	Set permissions"
//usage:     "\n	-t DIR	Install to DIR"
//usage:	IF_FEATURE_INSTALL_ATOMIC(
//usage:     "\n	--atomic	Replace each regular file only after success"
//usage:	)
//usage:	IF_SELINUX(
//usage:     "\n	-Z	Set security context"
//usage:	)

#include "libbb.h"
#include "libcoreutils/coreutils.h"

#if ENABLE_FEATURE_INSTALL_LONG_OPTIONS
static const char install_longopts[] ALIGN1 =
	IF_FEATURE_VERBOSE(
	"verbose\0"             No_argument       "v"
	)
	"directory\0"           No_argument       "d"
	"preserve-timestamps\0" No_argument       "p"
	"strip\0"               No_argument       "s"
	"group\0"               Required_argument "g"
	"mode\0"                Required_argument "m"
	"owner\0"               Required_argument "o"
	"target-directory\0"	Required_argument "t"
	IF_FEATURE_INSTALL_ATOMIC(
	"atomic\0"              No_argument       "\xfe"
	)
/* autofs build insists of using -b --suffix=.orig */
/* TODO? (short option for --suffix is -S) */
# if ENABLE_SELINUX
	"context\0"             Required_argument "Z"
	"preserve_context\0"    No_argument       "\xff"
	"preserve-context\0"    No_argument       "\xff"
# endif
	;
# define GETOPT32 getopt32long
# define LONGOPTS install_longopts,
#else
# define GETOPT32 getopt32
# define LONGOPTS
#endif


#if ENABLE_SELINUX
static void setdefaultfilecon(const char *path)
{
	struct stat s;
	security_context_t scontext = NULL;

	if (!is_selinux_enabled()) {
		return;
	}
	if (lstat(path, &s) != 0) {
		return;
	}

	if (matchpathcon(path, s.st_mode, &scontext) < 0) {
		goto out;
	}
	if (strcmp(scontext, "<<none>>") == 0) {
		goto out;
	}

	if (lsetfilecon(path, scontext) < 0) {
		if (errno != ENOTSUP) {
			bb_perror_msg("warning: can't change context"
					" of %s to %s", path, scontext);
		}
	}

 out:
	freecon(scontext);
}

#endif

enum {
	OPT_c             = 1 << 0,
	OPT_v             = 1 << 1,
	OPT_b             = 1 << 2,
	OPT_MKDIR_LEADING = 1 << 3,
	OPT_DIRECTORY     = 1 << 4,
	OPT_PRESERVE_TIME = 1 << 5,
	OPT_STRIP         = 1 << 6,
	OPT_GROUP         = 1 << 7,
	OPT_MODE          = 1 << 8,
	OPT_OWNER         = 1 << 9,
	OPT_TARGET        = 1 << 10,
#if ENABLE_FEATURE_INSTALL_ATOMIC
	OPT_ATOMIC        = 1 << 11, /* first long-only option */
#elif ENABLE_SELINUX
	OPT_SET_SECURITY_CONTEXT = 1 << 11,
	OPT_PRESERVE_SECURITY_CONTEXT = 1 << 12,
#endif
};

#if ENABLE_FEATURE_INSTALL_ATOMIC
/*
 * The parent directory and strip executable must be trusted.  We do not
 * serialize competing writers.  No operation here writes through dest.
 */
static int check_target(const char *dest, const struct stat *src)
{
	struct stat st;

	if (lstat(dest, &st) < 0) {
		if (errno == ENOENT)
			return 0;
		bb_perror_msg("can't stat '%s'", dest);
		return -1;
	}
	if (src->st_dev == st.st_dev && src->st_ino == st.st_ino) {
		bb_error_msg("'%s' is the input file", dest);
		return -1;
	}
	if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
		bb_error_msg("'%s' must be a single-link regular file", dest);
		return -1;
	}
	return 0;
}

/* Return zero only after publishing the prepared file. */
static int atomic_install(const char *src, const char *dest, int opts,
		mode_t mode, uid_t uid, gid_t gid)
{
	struct stat st;
	char *dir, *tmp = NULL;
	const char *step = "inspect input";
	int in = -1, out = -1;
	int created = 0;
	int rc = -1;

	/* Reject special files before open, including FIFOs without a writer. */
	if (lstat(src, &st) < 0)
		goto error;
	if (!S_ISREG(st.st_mode))
		goto bad_source;
	in = open(src, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (in < 0 || fstat(in, &st) < 0)
		goto error;
	if (!S_ISREG(st.st_mode)) {
 bad_source:
		bb_error_msg("'%s' must be a regular file", src);
		goto done;
	}
	if (check_target(dest, &st) < 0)
		goto done;

	/* Use a fixed-length name, even for a NAME_MAX destination.
	 * Make sure a new destination cannot itself match the template. */
	dir = xstrdup(dest);
	tmp = concat_path_file(dirname(dir),
		is_prefixed_with(bb_basename(dest), ".bb-install-")
		? ".bb-tmp-XXXXXX" : ".bb-install-XXXXXX");
	free(dir);
	step = "create temporary file";
	out = mkstemp(tmp);
	if (out < 0)
		goto error;
	created = 1;
	if (bb_copyfd_eof(in, out) < 0)
		goto done; /* libbb reported the I/O error */
	step = "close input";
	if (close(in) < 0) {
		in = -1;
		goto error;
	}
	in = -1;

	if (opts & OPT_STRIP) {
		char *args[] = { (char *)"strip", (char *)"-p", (char *)"--", tmp, NULL };
		struct stat stripped;

		/* strip may replace the inode. Close first and reopen by name.
		 * A restrictive umask can remove even the owner's access. */
		step = "prepare strip";
		if (fchmod(out, 0600) < 0)
			goto error;
		if (close(out) < 0) {
			out = -1;
			goto error;
		}
		out = -1;
		if (spawn_and_wait(args) != 0) {
			bb_error_msg("strip failed for '%s'", src);
			goto done;
		}
		step = "reopen stripped file";
		out = open(tmp, O_RDWR | O_NOFOLLOW | O_NONBLOCK);
		if (out < 0 || fstat(out, &stripped) < 0)
			goto error;
		if (!S_ISREG(stripped.st_mode) || stripped.st_nlink != 1) {
			bb_error_msg("unexpected strip output for '%s'", src);
			goto done;
		}
	}
	if (opts & OPT_PRESERVE_TIME) {
		struct timespec ts[2] = { st.st_atim, st.st_mtim };

		step = "preserve timestamps";
		if (futimens(out, ts) < 0)
			goto error;
	}
	/* chown may clear set-id bits, so apply the final mode afterwards. */
	step = "set ownership";
	if ((opts & (OPT_OWNER | OPT_GROUP)) && fchown(out, uid, gid) < 0)
		goto error;
	step = "set permissions";
	if (fchmod(out, mode) < 0)
		goto error;
	step = "sync temporary file";
	if (fsync(out) < 0)
		goto error;
	step = "close temporary file";
	if (close(out) < 0) {
		out = -1;
		goto error;
	}
	out = -1;
	/* The only commit point. Never unlink dest or fall back to copy. */
	step = "rename temporary file";
	if (rename(tmp, dest) < 0)
		goto error;
	created = 0;
	rc = 0;
	if (ENABLE_FEATURE_VERBOSE && (opts & OPT_v))
		printf("'%s' -> '%s'\n", src, dest);
	goto done;

 error:
	bb_perror_msg("can't %s for '%s' -> '%s'", step, src, dest);
 done:
	if (in >= 0)
		close(in);
	if (out >= 0)
		close(out);
	if (created && unlink(tmp) < 0)
		bb_perror_msg("can't remove '%s'", tmp);
	free(tmp);
	return rc;
}
#endif

int install_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int install_main(int argc, char **argv)
{
	struct stat statbuf;
	mode_t mode;
	uid_t uid;
	gid_t gid;
	char *arg, *last;
	const char *gid_str;
	const char *uid_str;
	const char *mode_str;
	int mkdir_flags = FILEUTILS_RECUR;
	int copy_flags = FILEUTILS_DEREFERENCE | FILEUTILS_FORCE;
	int opts;
	int ret = EXIT_SUCCESS;
	int isdir;
#if ENABLE_SELINUX
	security_context_t scontext;
	bool use_default_selinux_context = 1;
#endif

	/* -c exists for backwards compatibility, it's needed */
	/* -b is ignored ("make a backup of each existing destination file") */
	opts = GETOPT32(argv, "^"
		"cvb" "Ddpsg:m:o:t:" IF_SELINUX("Z:")
		"\0"
		"t--d:d--t:s--d:d--s"
		IF_FEATURE_INSTALL_LONG_OPTIONS(IF_SELINUX(":Z--\xff:\xff--Z")),
		LONGOPTS
		&gid_str, &mode_str, &uid_str, &last
		IF_SELINUX(, &scontext)
	);
	argc -= optind;
	argv += optind;

	if (argc == 0)
		bb_show_usage();
#if ENABLE_FEATURE_INSTALL_ATOMIC
	if ((opts & OPT_ATOMIC) && (opts & OPT_DIRECTORY))
		bb_show_usage();
#endif

#if ENABLE_SELINUX
	if (opts & (OPT_PRESERVE_SECURITY_CONTEXT|OPT_SET_SECURITY_CONTEXT)) {
		selinux_or_die();
		use_default_selinux_context = 0;
		if (opts & OPT_PRESERVE_SECURITY_CONTEXT) {
			copy_flags |= FILEUTILS_PRESERVE_SECURITY_CONTEXT;
		}
		if (opts & OPT_SET_SECURITY_CONTEXT) {
			setfscreatecon_or_die(scontext);
			copy_flags |= FILEUTILS_SET_SECURITY_CONTEXT;
		}
	}
#endif

	if ((opts & OPT_v) && FILEUTILS_VERBOSE) {
		mkdir_flags |= FILEUTILS_VERBOSE;
		copy_flags |= FILEUTILS_VERBOSE;
	}

	/* preserve access and modification time, this is GNU behaviour,
	 * BSD only preserves modification time */
	if (opts & OPT_PRESERVE_TIME) {
		copy_flags |= FILEUTILS_PRESERVE_STATUS;
	}
	mode = 0755; /* GNU coreutils 6.10 compat */
	if (opts & OPT_MODE) {
		mode = bb_parse_mode(mode_str, mode);
#if ENABLE_FEATURE_INSTALL_ATOMIC
		if ((opts & OPT_ATOMIC) && mode == (mode_t)-1)
			bb_error_msg_and_die("invalid mode '%s'", mode_str);
#endif
	}
	uid = (opts & OPT_OWNER) ? get_ug_id(uid_str, xuname2uid) : getuid();
	gid = (opts & OPT_GROUP) ? get_ug_id(gid_str, xgroup2gid) : getgid();

	/* If -t DIR is in use, then isdir=true, last="DIR" */
	isdir = (opts & OPT_TARGET);
	if (!(opts & (OPT_TARGET|OPT_DIRECTORY))) {
		/* Neither -t DIR nor -d is in use */
		argc--;
		last = argv[argc];
		argv[argc] = NULL;
		/* Only ordinary install follows a link to a directory here. */
#if ENABLE_FEATURE_INSTALL_ATOMIC
		if (opts & OPT_ATOMIC) {
			isdir = lstat(last, &statbuf) == 0 && S_ISDIR(statbuf.st_mode);
			if (argc > 1 && !isdir)
				bb_error_msg_and_die("'%s' is not a directory", last);
		} else
#endif
			isdir = stat(last, &statbuf) < 0 ? 0 : S_ISDIR(statbuf.st_mode);
	}

	if (argc < 1)
		bb_show_usage();

	while ((arg = *argv++) != NULL) {
		char *dest;

		if (opts & OPT_DIRECTORY) {
			dest = arg;
			/* GNU coreutils 6.9 does not set uid:gid
			 * on intermediate created directories
			 * (only on last one) */
			if (bb_make_directory(dest, 0755, mkdir_flags)) {
				ret = EXIT_FAILURE;
				goto next;
			}
		} else {
			dest = last;
			if (opts & OPT_MKDIR_LEADING) {
				char *ddir = xstrdup(dest);
				/*
				 * -D -t DIR1/DIR2/F3 FILE: create DIR1/DIR2/F3, copy FILE there
				 * -D FILE DIR1/DIR2/F3: create DIR1/DIR2, copy FILE there as F3
				 */
				if (bb_make_directory((opts & OPT_TARGET) ? ddir : dirname(ddir),
						0755, mkdir_flags) != 0) {
#if ENABLE_FEATURE_INSTALL_ATOMIC
					if (opts & OPT_ATOMIC) {
						free(ddir);
						ret = EXIT_FAILURE;
						continue;
					}
#endif
					/* Ordinary install lets copy_file report the error. */
				}
				free(ddir);
			}
			if (isdir)
				dest = concat_path_file(last, bb_basename(arg));
#if ENABLE_FEATURE_INSTALL_ATOMIC
			if (opts & OPT_ATOMIC) {
				if (atomic_install(arg, dest, opts, mode, uid, gid) != 0)
					ret = EXIT_FAILURE;
				goto next;
			}
#endif
			if (copy_file(arg, dest, copy_flags) != 0) {
				/* copy is not made */
				ret = EXIT_FAILURE;
				goto next;
			}
			if (opts & OPT_STRIP) {
				char *args[4];
				args[0] = (char*)"strip";
				args[1] = (char*)"-p"; /* -p --preserve-dates */
				args[2] = dest;
				args[3] = NULL;
				if (spawn_and_wait(args)) {
					bb_simple_perror_msg("strip");
					ret = EXIT_FAILURE;
				}
			}
		}

		/* Set the user and group id */
		/* (must be before chmod, or else chown may clear suid/gid bits) */
		if ((opts & (OPT_OWNER|OPT_GROUP))
		 && lchown(dest, uid, gid) == -1
		) {
			bb_perror_msg("can't change %s of %s", "ownership", dest);
			ret = EXIT_FAILURE;
		}

		/* Set the file mode (always, not only with -m).
		 * GNU coreutils 6.10 is not affected by umask. */
		if (chmod(dest, mode) == -1) {
			bb_perror_msg("can't change %s of %s", "permissions", dest);
			ret = EXIT_FAILURE;
		}
#if ENABLE_SELINUX
		if (use_default_selinux_context)
			setdefaultfilecon(dest);
#endif
 next:
		if (ENABLE_FEATURE_CLEAN_UP && isdir)
			free(dest);
	}

	return ret;
}
