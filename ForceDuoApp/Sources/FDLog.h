// Logging policy. FD_VERBOSE = 1 is the developer build: readable logs, paths and method names.
// FD_VERBOSE = 0 (default) is the build handed to other people: readable lines are compiled out and
// only short codes remain, which a user can send back. The legend is kept outside the app.
#ifndef FD_VERBOSE
#define FD_VERBOSE 0
#endif
#if FD_VERBOSE
#define FDV(log, ...) [(log) appendFormat:__VA_ARGS__]
#define FDTEXT(verbose, code) (verbose)
#else
#define FDV(log, ...) do {} while (0)
#define FDTEXT(verbose, code) (code)
#endif
#define FDC(log, ...) [(log) appendFormat:__VA_ARGS__]
