//
//  FDHotdog.m
//  Force Duo
//
//  Glue between Force Duo and hotd0g (Hotd0gShim.h/.m, kept unchanged): the sandbox escape for
//  iOS 15.0 - 27.3 (RC) by Simon Münch (lostfnm), GPL-3.0.
//
//  On iOS 27 lsd keeps the LaunchServices cache in its InternalDaemon data container,
//  /private/var/mobile/Containers/Data/InternalDaemon/<UUID>/Library/Caches. That tree is inside
//  what hotd0g's PhotosFileProvider route can reach, so one call per directory is enough.
//  The shim consumes the scope itself and never hands the extension handle back: access lasts
//  until the app exits, and FDGrantAccess reports it with the FDPersistentGrant marker.
//
//  hotd0g needs no App Group and no extra entitlement.
//

#import "FDSandbox.h"
#import "FDLog.h"
#import "Hotd0gShim.h"
#include <fcntl.h>
#include <unistd.h>

typedef NS_ENUM(int, FDHotdogStatus) { FDHotdogUntried, FDHotdogReady, FDHotdogBroken };

static FDHotdogStatus gStatus = FDHotdogUntried;
static NSString *gBrokenCode = @"hx";   // hx1 siriactionsd did not answer, hx2 no carrier bookmark
static NSMutableSet<NSString *> *gOpenTrees;
static NSMutableString *gNotes;
static NSObject *gHotdogLock;

static NSObject *hotdogLock(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gHotdogLock = [NSObject new]; });
    return gHotdogLock;
}

NSString *FDHotdogDiagnostic(void) {
    @synchronized (hotdogLock()) { return gNotes ? [gNotes copy] : @""; }
}

static void note(NSString *line) {
#if FD_VERBOSE
    if (!gNotes) gNotes = [NSMutableString string];
    [gNotes appendString:line];
    [gNotes appendString:@"\n"];
#else
    (void)line;
#endif
}

/// "/var/..." and "/private/var/..." name the same place; hotd0g compares against the latter.
static NSString *canonical(NSString *path) {
    NSString *clean = path.stringByStandardizingPath;
    NSArray<NSString *> *parts = clean.pathComponents;
    if (parts.count > 1 && [parts[1] isEqualToString:@"var"])
        clean = [@"/private" stringByAppendingPathComponent:clean];
    return clean;
}

static BOOL inside(NSString *path, NSString *tree) {
    return [path isEqualToString:tree] || [path hasPrefix:[tree stringByAppendingString:@"/"]];
}

/// The two trees the PhotosFileProvider traversal can climb into.
static BOOL hotdogCanReach(NSString *path) {
    return inside(path, @"/private/var/mobile/Containers") || inside(path, @"/private/var/mobile/Media");
}

/// Whether the sandbox lets us open `path` now. Only EPERM is a sandbox refusal.
static BOOL opensNow(NSString *path) {
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno != EPERM;
    close(fd);
    return YES;
}

static BOOL connectOnce(NSString **detail) {
    if (gStatus == FDHotdogUntried) {
        hd_force_local_carrier = [FDArguments() containsObject:@"--fd-local-carrier"];   // test the no-iCloud path
        NSDictionary *reply = hd_connect();
        gStatus = [reply[@"ok"] boolValue] ? FDHotdogReady : FDHotdogBroken;
        if (gStatus == FDHotdogBroken) gBrokenCode = @"hx1";
        note([NSString stringWithFormat:@"hotd0g connect ok=%@ control=%@", reply[@"ok"], reply[@"control"] ?: reply[@"error"]]);
    }
    if (gStatus == FDHotdogBroken && detail) *detail = FDTEXT(([NSString stringWithFormat:@"hotd0g unavailable (%@)", gBrokenCode]), gBrokenCode);
    return gStatus == FDHotdogReady;
}

int64_t FDHotdogGrant(NSString *path, NSString **detail) {
    NSString *target = canonical(path);
    if (!hotdogCanReach(target)) {
        if (detail) *detail = FDTEXT(@"hotd0g cannot reach this path", @"hr");
        return -1;
    }
    @synchronized (hotdogLock()) {
        if (!gOpenTrees) gOpenTrees = [NSMutableSet set];
        // A scope on a directory covers everything below it.
        for (NSString *tree in gOpenTrees) {
            if (inside(target, tree) && opensNow(target)) {
                if (detail) *detail = FDTEXT(@"hotd0g (already open)", @"ho");
                return FDPersistentGrant;
            }
        }
        if (!connectOnce(detail)) return -1;

        // Carrier order: the iCloud Drive item hotd0g was written for, then a bookmark of a hidden
        // file in our own Documents (no iCloud needed). The one that works is kept for the run.
        NSDictionary *reply = nil;
        BOOL granted = NO, noCarrierAnywhere = YES;
        BOOL startedLocal = hd_force_local_carrier;
        for (int pass = 0; pass < 2 && !granted; ++pass) {
            if (pass == 1) {
                if (startedLocal) break;
                hd_force_local_carrier = YES;
            }
            if (!hd_force_local_carrier && [FDArguments() containsObject:@"--fd-fail-icloud"]) {
                reply = @{ @"ok": @NO, @"state": @"simulated", @"error": @"simulated iCloud refusal" };   // test switch
            } else {
                reply = hd_photos_grant(target);
            }
            granted = [reply[@"ok"] boolValue] && opensNow(target);
            if (![reply[@"error"] isEqual:@"no carrier"]) noCarrierAnywhere = NO;
            note([NSString stringWithFormat:@"hotd0g [carrier: %@] %@ -> %@ class=%@ resolved=%@ open=%@ %@",
                  hd_force_local_carrier ? @"local" : @"iCloud Drive", target, granted ? @"granted" : @"refused",
                  reply[@"tokenClass"] ?: @"-", reply[@"standardizedResolvedPath"] ?: @"-",
                  reply[@"afterOpenError"] ?: @"-", reply[@"error"] ?: @""]);
        }
        // The local carrier did not help either: go back to iCloud Drive for the next path.
        if (!granted && !startedLocal && !noCarrierAnywhere) hd_force_local_carrier = NO;
        if (!granted) {
            if (noCarrierAnywhere) { gStatus = FDHotdogBroken; gBrokenCode = @"hx2"; }
            if (detail) *detail = gStatus == FDHotdogBroken ? FDTEXT(@"hotd0g: no carrier bookmark", @"hx2")
                : FDTEXT(([NSString stringWithFormat:@"hotd0g refused (%@)", reply[@"error"] ?: reply[@"state"] ?: @"?"]),
                         ([NSString stringWithFormat:@"hn:%@,%@", reply[@"state"] ?: @"-", reply[@"afterOpenError"] ?: @"-"]));
            return -1;
        }
        [gOpenTrees addObject:target];
        if (detail) *detail = FDTEXT(([NSString stringWithFormat:@"hotd0g %@ via %@ carrier", reply[@"tokenClass"] ?: @"",
                                       hd_force_local_carrier ? @"local" : @"iCloud Drive"]),
                                     ([NSString stringWithFormat:@"%@%@", [reply[@"tokenClass"] isEqual:@"read-write"] ? @"hw" : @"hr0",
                                       hd_force_local_carrier ? @"L" : @"C"]));
        return FDPersistentGrant;
    }
}
