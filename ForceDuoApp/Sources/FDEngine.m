#import "FDEngine.h"
#import "FDSandbox.h"
#import "FDLog.h"
#include <dlfcn.h>
#include <mach/mach.h>
#include <fcntl.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <notify.h>
#include <xpc/xpc.h>
#include <objc/message.h>
#include <objc/runtime.h>

NSErrorDomain const FDErrorDomain = @"ForceDuo";

// LaunchServices "Bundle" record layouts (CoreServicesStore v2), keyed by record size.
// 608 bytes: iOS 27.3 beta 3 (24C5058a), verified against an iPhone 11 Pro store. 604 bytes: earlier iOS 27.3
// betas. 592 bytes: iOS 27.1, verified against this Duo's store.
typedef struct {
    uint32_t size;
    NSUInteger identifier, identifier2, kind, sdk, name, name2, signer, bundleName, placeholder;
} FDLayout;
static const FDLayout kLayouts[] = {
    {608, 0x0c, 0x18, 0x1c, 0x48, 0x78, 0x08, 0x88, 0x148, 0x248},
    {604, 0x0c, 0x18, 0x1c, 0x48, 0x78, 0x08, 0x88, 0x144, 0x244},
    {592, 0x0c, 0x14, 0x18, 0x44, 0x74, 0x08, 0x84, 0x140, 0x23c},
};
static const FDLayout *layoutForSize(uint32_t size) {
    for (size_t i = 0; i < sizeof(kLayouts) / sizeof(kLayouts[0]); ++i)
        if (kLayouts[i].size == size) return &kLayouts[i];
    return NULL;
}
static const NSUInteger kMaxStore = 64 * 1024 * 1024;
static NSString *const kStoreDirKey = @"FDStoreDirectory";

#if FD_VERBOSE
#define fdErrorCoded(code, kind, ...) fdError(__VA_ARGS__)
#else
// Quiet build: the user sees what to do and a code to report, not what failed inside.
#define fdErrorCoded(code, kind, ...) fdError([NSString stringWithFormat:(kind) == 1 ? NSLocalizedString(@"Something changed while working. Please try again (code %@).", nil) : (kind) == 2 ? NSLocalizedString(@"This could not finish without a restart. Restart the phone (code %@).", nil) : (kind) == 3 ? NSLocalizedString(@"This copy of Force Duo was signed without App Groups. Sign it again with App Groups enabled (code %@).", nil) : NSLocalizedString(@"The operation could not be completed (code %@). Please send this code to the developer.", nil), code])
#endif
static NSError *fdError(NSString *message) {
    return [NSError errorWithDomain:FDErrorDomain code:1 userInfo:@{NSLocalizedDescriptionKey: message}];
}

#pragma mark - Record

@implementation FDAppRecord
- (BOOL)storeSigned {
    return [self.signer isEqualToString:@"Apple iPhone OS Application Signing"] ||
           [self.signer isEqualToString:@"TestFlight Beta Distribution"];
}
@end

#pragma mark - Store parsing

static uint32_t fd_u32(const uint8_t *bytes, NSUInteger offset) {
    uint32_t value;
    memcpy(&value, bytes + offset, sizeof(value));
    return value;
}

static NSDictionary<NSNumber *, NSNumber *> *fdHashTableEntries(NSData *store, NSUInteger unit) {
    const uint8_t *bytes = store.bytes;
    NSUInteger length = store.length;
    if (unit > length || length - unit < 0x50 || fd_u32(bytes, unit + 4) < 0x48) return nil;
    NSUInteger hash = fd_u32(bytes, unit + 0x4c);
    if (!hash || hash > length || length - hash < 4) return nil;
    NSUInteger buckets = fd_u32(bytes, hash);
    if (buckets > (length - hash - 4) / 8) return nil;
    NSMutableDictionary *units = [NSMutableDictionary dictionary];
    for (NSUInteger bucket = 0; bucket < buckets; ++bucket) {
        NSUInteger header = hash + 4 + bucket * 8;
        NSUInteger count = fd_u32(bytes, header);
        if (!count) continue;
        NSUInteger start = fd_u32(bytes, header + 4);
        if (start > length || count > (length - start) / 8) return nil;
        for (NSUInteger index = 0; index < count; ++index) {
            NSUInteger slot = start + index * 8;
            uint32_t key = fd_u32(bytes, slot);
            NSUInteger offset = fd_u32(bytes, slot + 4);
            if (offset == UINT32_MAX) continue;
            if (offset > length || length - offset < 8 || fd_u32(bytes, offset + 4) > length - offset - 8) return nil;
            if (units[@(key)] && ![units[@(key)] isEqual:@(offset)]) return nil;
            units[@(key)] = @(offset);
        }
    }
    return units;
}

static NSString *fdUnitText(NSData *store, NSUInteger unit, NSUInteger maximum) {
    const uint8_t *bytes = store.bytes;
    NSUInteger size = MIN(fd_u32(bytes, unit + 4), maximum);
    while (size && bytes[unit + 8 + size - 1] == 0) --size;
    return [[NSString alloc] initWithBytes:bytes + unit + 8 length:size encoding:NSUTF8StringEncoding];
}

static NSString *fdRecordText(NSData *store, NSDictionary *strings, NSUInteger body, NSUInteger field) {
    uint32_t key = fd_u32(store.bytes, body + field);
    if (key & 1) {
        const char alphabet[] = "\0 abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        char result[5];
        NSUInteger count = 0;
        for (int index = 4; index >= 0; --index) {
            char value = alphabet[(key >> (2 + 6 * index)) & 63];
            if (value) result[count++] = value;
        }
        return [[NSString alloc] initWithBytes:result length:count encoding:NSASCIIStringEncoding];
    }
    NSNumber *unit = strings[@(key)];
    return unit ? fdUnitText(store, unit.unsignedIntegerValue, 512) : nil;
}

typedef struct {
    NSDictionary *bundles;
    NSDictionary *strings;
} FDTables;

static BOOL storeTables(NSData *store, FDTables *tables, NSMutableString *log) {
    const uint8_t *bytes = store.bytes;
    if (store.length < 0x64 || memcmp(bytes, "bdsl\x02", 5) != 0 || !(fd_u32(bytes, 20) & 0x40000000)) {
        FDV(log, @"Header: not a v2 CoreServicesStore.\n"); FDC(log, @"pe1\n");
        return NO;
    }
    NSDictionary *catalog = fdHashTableEntries(store, 20);
    if (!catalog) { FDV(log, @"Catalog table invalid.\n"); FDC(log, @"pe2\n"); return NO; }
    tables->bundles = nil;
    tables->strings = nil;
    for (NSNumber *entry in catalog.allValues) {
        NSUInteger unit = entry.unsignedIntegerValue;
        NSString *name = fdUnitText(store, unit, 0x30);
        if ([name isEqualToString:@"Bundle"]) tables->bundles = fdHashTableEntries(store, unit);
        if ([name isEqualToString:@"<string>"]) tables->strings = fdHashTableEntries(store, unit);
    }
    if (!tables->bundles.count || !tables->strings.count) {
        FDV(log, @"Bundle/<string> tables missing.\n"); FDC(log, @"pe3\n");
        return NO;
    }
    return YES;
}

#pragma mark - Layout discovery

// Record layouts change between iOS builds. When the record size is not one of the verified
// layouts, the field offsets are worked out from the records themselves: every user app has a
// placeholder path, a bundle name, the identifier twice and two version triples (SDK >= minimum OS).
static const NSUInteger kNoField = NSUIntegerMax;
static FDLayout gDiscovered[4];
static int gDiscoveredCount;

static BOOL fdLooksLikeIdentifier(NSString *text) {
    return text.length >= 3 && [text containsString:@"."] && ![text containsString:@" "] &&
           ![text containsString:@"/"];
}

static NSUInteger fdBest(const NSUInteger *counts, NSUInteger fields, NSUInteger minimum) {
    NSUInteger best = kNoField, top = 0;
    for (NSUInteger f = 0; f < fields; ++f) if (counts[f] > top) { top = counts[f]; best = f; }
    return top >= minimum ? best * 4 : kNoField;
}

static const FDLayout *discoverLayout(NSData *store, FDTables *tables, uint32_t size, NSMutableString *log) {
    for (int i = 0; i < gDiscoveredCount; ++i)
        if (gDiscovered[i].size == size) return gDiscovered[i].placeholder == kNoField ? NULL : &gDiscovered[i];
    if (size < 0x100 || size > 4096 || (size & 3) || gDiscoveredCount >= 4) return NULL;
    const uint8_t *bytes = store.bytes;
    NSUInteger fields = size / 4;
    NSMutableArray<NSNumber *> *bodies = [NSMutableArray array];
    for (NSNumber *entry in tables->bundles.allValues) {
        NSUInteger unit = entry.unsignedIntegerValue;
        if (fd_u32(bytes, unit + 4) == size && unit + 8 + size <= store.length) [bodies addObject:@(unit + 8)];
    }
    NSUInteger *counts = calloc(fields * 4, sizeof(NSUInteger));
    NSUInteger *holder = counts, *apps = counts + fields, *signers = counts + 2 * fields, *idents = counts + 3 * fields;
    FDLayout L = { .size = size };
    const FDLayout *result = NULL;
    NSMutableArray<NSNumber *> *users = [NSMutableArray array];
    NSUInteger holderOffset = kNoField;
    do {
        for (NSNumber *body in bodies)
            for (NSUInteger f = 0; f < fields; ++f)
                if ([fdRecordText(store, tables->strings, body.unsignedIntegerValue, f * 4) hasSuffix:@"/SerializedPlaceholder.ipa"]) holder[f]++;
        L.placeholder = holderOffset = fdBest(holder, fields, 3);
        if (L.placeholder == kNoField) break;
        for (NSNumber *body in bodies)
            if ([fdRecordText(store, tables->strings, body.unsignedIntegerValue, L.placeholder) hasSuffix:@"/SerializedPlaceholder.ipa"]) [users addObject:body];
        NSUInteger n = users.count, most = n - n / 10;
        NSMutableArray<NSMutableSet *> *distinct = [NSMutableArray array];
        for (NSUInteger f = 0; f < fields; ++f) [distinct addObject:[NSMutableSet set]];
        for (NSNumber *body in users) {
            for (NSUInteger f = 0; f < fields; ++f) {
                NSString *text = fdRecordText(store, tables->strings, body.unsignedIntegerValue, f * 4);
                if (!text.length) continue;
                if ([text hasSuffix:@".app"] && ![text containsString:@"/"]) apps[f]++;
                if ([text isEqualToString:@"Apple iPhone OS Application Signing"]) signers[f]++;
                if (fdLooksLikeIdentifier(text)) { idents[f]++; [distinct[f] addObject:text]; }
            }
        }
        L.bundleName = fdBest(apps, fields, most);
        L.signer = fdBest(signers, fields, 1);
        if (L.bundleName == kNoField) break;
        // Identifier: first field that is a distinct identifier in (nearly) every record, and its twin.
        L.identifier = L.identifier2 = kNoField;
        for (NSUInteger f = 0; f < fields && L.identifier == kNoField; ++f)
            if (idents[f] >= most && distinct[f].count + 1 >= idents[f]) L.identifier = f * 4;
        if (L.identifier == kNoField) break;
        // The twin is followed by the record kind (2 for an app). Other copies of the identifier may sit in
        // between, and a few records (placeholders) differ, so neither "first match" nor "every record" works.
        for (NSUInteger f = L.identifier / 4 + 1; f + 1 < fields && L.identifier2 == kNoField; ++f) {
            NSUInteger same = 0;
            for (NSNumber *body in users)
                if (fd_u32(bytes, body.unsignedIntegerValue + f * 4) == fd_u32(bytes, body.unsignedIntegerValue + L.identifier) &&
                    fd_u32(bytes, body.unsignedIntegerValue + f * 4 + 4) == 2) same++;
            if (same >= most) L.identifier2 = f * 4;
        }
        if (L.identifier2 == kNoField || L.identifier2 + 8 > size) break;
        L.kind = L.identifier2 + 4;
        // Version triples: three 64-bit numbers that look like an OS version in every record.
        NSMutableArray<NSNumber *> *triples = [NSMutableArray array];
        for (NSUInteger offset = 0; offset + 24 <= size; offset += 4) {
            NSUInteger plausible = 0;
            for (NSNumber *body in users) {
                uint64_t v[3];
                memcpy(v, bytes + body.unsignedIntegerValue + offset, sizeof(v));
                if (v[0] >= 8 && v[0] <= 60 && v[1] <= 30 && v[2] <= 30) plausible++;
            }
            if (plausible >= n - n / 20) [triples addObject:@(offset)];
        }
        FDC(log, @"tr=%@\n", [triples componentsJoinedByString:@","]);
        // The SDK is the triple that is never below any of the others (an app's SDK >= its minimum OS).
        L.sdk = kNoField;
        for (NSNumber *candidate in triples) {
            BOOL top = YES, differs = triples.count == 1;
            for (NSNumber *other in triples) {
                if (other == candidate) continue;
                NSUInteger below = 0;      // a few records may have been set below their minimum OS by hand
                for (NSNumber *body in users) {
                    uint64_t a[3], b[3];
                    memcpy(a, bytes + body.unsignedIntegerValue + candidate.unsignedIntegerValue, sizeof(a));
                    memcpy(b, bytes + body.unsignedIntegerValue + other.unsignedIntegerValue, sizeof(b));
                    uint64_t x = a[0] * 10000 + a[1] * 100 + a[2], y = b[0] * 10000 + b[1] * 100 + b[2];
                    if (x < y) below++;
                    if (x > y) differs = YES;
                }
                if (below > n / 10) top = NO;
            }
            if (top && differs) {
                if (L.sdk != kNoField) { L.sdk = kNoField; break; }   // two equally good answers: refuse
                L.sdk = candidate.unsignedIntegerValue;
            }
        }
        if (L.sdk == kNoField) break;
        // Our own record: confirms the identifier field and the SDK, and finds the display-name fields.
        NSString *ownID = NSBundle.mainBundle.bundleIdentifier;
        NSString *ownName = NSBundle.mainBundle.infoDictionary[@"CFBundleDisplayName"] ?: NSBundle.mainBundle.infoDictionary[@"CFBundleName"];
        NSArray<NSString *> *ownSDK = [NSBundle.mainBundle.infoDictionary[@"DTPlatformVersion"] componentsSeparatedByString:@"."];
        L.name = L.name2 = kNoField;
        // A discovered layout is only used when our own record proves the SDK field: nothing is
        // ever written through an offset that was merely guessed.
        BOOL contradicted = NO, confirmed = NO;
        for (NSNumber *body in users) {
            if (![fdRecordText(store, tables->strings, body.unsignedIntegerValue, L.identifier) isEqualToString:ownID]) continue;
            uint64_t v[3];
            memcpy(v, bytes + body.unsignedIntegerValue + L.sdk, sizeof(v));
            if (ownSDK.count < 2) continue;
            if (v[0] != (uint64_t)ownSDK[0].integerValue || v[1] != (uint64_t)ownSDK[1].integerValue) contradicted = YES;
            else confirmed = YES;
            for (NSUInteger f = 0; f < fields && ownName.length; ++f) {
                if (![fdRecordText(store, tables->strings, body.unsignedIntegerValue, f * 4) isEqualToString:ownName]) continue;
                if (L.name2 == kNoField) L.name2 = f * 4; else if (L.name == kNoField) L.name = f * 4;
            }
        }
        if (contradicted || !confirmed) { FDC(log, @"own=%d\n", contradicted ? 0 : -1); break; }
        if (L.name == kNoField) L.name = L.name2;
        gDiscovered[gDiscoveredCount] = L;
        result = &gDiscovered[gDiscoveredCount++];
    } while (0);
    free(counts);
    if (!result) {      // remembered as a failure (for this run only)
        FDLayout failed = L;
        failed.placeholder = kNoField;
        gDiscovered[gDiscoveredCount++] = failed;
    }
    FDC(log, @"cal=%u,%lu:%lx,%lx,%lx,%lx,%lx,%lx,%lx,%lx,%lx,%d\n", size, (unsigned long)users.count,
        (unsigned long)L.identifier, (unsigned long)L.identifier2, (unsigned long)L.kind, (unsigned long)L.sdk,
        (unsigned long)L.name, (unsigned long)L.name2, (unsigned long)L.signer, (unsigned long)L.bundleName,
        (unsigned long)(users.count ? holderOffset : kNoField), result != NULL);
    return result;
}

static NSString *fdField(NSData *store, NSDictionary *strings, NSUInteger body, NSUInteger field) {
    return field == kNoField ? nil : fdRecordText(store, strings, body, field);
}

static NSArray<FDAppRecord *> *parseApps(NSData *store, NSMutableString *log) {
    FDTables tables;
    if (!storeTables(store, &tables, log)) return nil;
    const uint8_t *bytes = store.bytes;
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableArray *apps = [NSMutableArray array];
    NSCountedSet *sizes = [NSCountedSet set];
    for (NSNumber *entry in tables.bundles.allValues) {
        NSUInteger unit = entry.unsignedIntegerValue;
        uint32_t size = fd_u32(bytes, unit + 4);
        [sizes addObject:@(size)];
        const FDLayout *L = layoutForSize(size);
#if FD_VERBOSE
        if ([FDArguments() containsObject:@"--fd-calibrate"]) L = NULL;   // test the discovery on a known layout
#endif
        if (!L) L = discoverLayout(store, &tables, size, log);
        if (!L) continue;
        NSUInteger body = unit + 8;
        uint32_t key = fd_u32(bytes, body + L->identifier);
        if (fd_u32(bytes, body + L->identifier2) != key || fd_u32(bytes, body + L->kind) != 2) continue;
        NSString *identifier = fdRecordText(store, tables.strings, body, L->identifier);
        if (!identifier.length || [identifier hasSuffix:@".xctrunner"]) continue;
        NSString *bundleName = fdRecordText(store, tables.strings, body, L->bundleName);
        NSString *placeholder = fdRecordText(store, tables.strings, body, L->placeholder);
        NSString *parent = placeholder.stringByDeletingLastPathComponent;
        if (![bundleName hasSuffix:@".app"] ||
            ![placeholder.lastPathComponent isEqualToString:@"SerializedPlaceholder.ipa"] ||
            ![parent.stringByDeletingLastPathComponent isEqualToString:@"/private/var/containers/Bundle/Application"] ||
            ![[NSUUID alloc] initWithUUIDString:parent.lastPathComponent]) continue;
        if ([seen containsObject:identifier]) {
            FDV(log, @"Duplicate record for %@; refusing ambiguous store.\n", identifier); FDC(log, @"pe4\n");
            return nil;
        }
        [seen addObject:identifier];
        NSUInteger offset = body + L->sdk;
        uint64_t sdk[3];
        memcpy(sdk, bytes + offset, sizeof(sdk));
        if (sdk[0] > 99 || sdk[1] > 99 || sdk[2] > 99) {
            FDV(log, @"Implausible SDK for %@ (%llu.%llu.%llu); layout mismatch.\n", identifier, sdk[0], sdk[1], sdk[2]); FDC(log, @"pe5\n");
            return nil;
        }
        NSString *name = fdField(store, tables.strings, body, L->name);
        if (!name.length) name = fdField(store, tables.strings, body, L->name2);
        if (!name.length) name = [bundleName stringByDeletingPathExtension];
        FDAppRecord *app = [FDAppRecord new];
        app.bundleID = identifier;
        app.name = name.length ? name : identifier;
        app.signer = fdField(store, tables.strings, body, L->signer) ?: @"";
        app.containerUUID = parent.lastPathComponent;
        app.bundleName = bundleName;
        app.sdkOffset = offset;
        app.sdkMajor = (NSInteger)sdk[0];
        app.sdkMinor = (NSInteger)sdk[1];
        app.sdkPatch = (NSInteger)sdk[2];
        [apps addObject:app];
    }
    FDC(log, @"p=%lu,%lu", (unsigned long)tables.bundles.count, (unsigned long)apps.count);
    for (NSNumber *size in sizes) FDC(log, @",%@x%lu", size, (unsigned long)[sizes countForObject:size]);
    FDC(log, @"\n");
    return [apps sortedArrayUsingComparator:^NSComparisonResult(FDAppRecord *a, FDAppRecord *b) {
        return [a.name localizedCaseInsensitiveCompare:b.name];
    }];
}

#pragma mark - CoreServicesStore validation

static BOOL fdStoreOpens(NSString *path, NSError **error) {
    void *handle = dlopen("/System/Library/PrivateFrameworks/CoreServicesStore.framework/CoreServicesStore", RTLD_LAZY | RTLD_LOCAL);
    id (*openStore)(NSURL *, NSError **) = handle ? dlsym(handle, "_CSStoreCreateWithURL") : NULL;
    if (!openStore) return NO;
    id store = openStore([NSURL fileURLWithPath:path], error);
    return store != nil;
}

#pragma mark - File helpers

static NSData *readAll(int fd, NSUInteger maximum) {
    NSMutableData *data = [NSMutableData data];
    char buffer[65536];
    off_t offset = 0;
    ssize_t count;
    while ((count = pread(fd, buffer, sizeof(buffer), offset)) > 0) {
        [data appendBytes:buffer length:(NSUInteger)count];
        offset += count;
        if ((uint64_t)offset > maximum) return nil;
    }
    return count == 0 ? data : nil;
}

static BOOL pwriteAll(int fd, const void *bytes, size_t size, off_t offset) {
    ssize_t result;
    do { result = pwrite(fd, bytes, size, offset); } while (result < 0 && errno == EINTR);
    return result == (ssize_t)size;
}

static BOOL isActiveStoreName(NSString *name) {
    return [name hasPrefix:@"com.apple.LaunchServices-"] && [name hasSuffix:@"-v2.csstore"];
}

static NSString *documentsPath(NSString *sub) {
    // Working copies and backups live in Application Support: Documents is visible in the Files app.
    NSFileManager *files = NSFileManager.defaultManager;
    NSString *path = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject
        stringByAppendingPathComponent:@"State"];
    [files createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    if (sub) {
        path = [path stringByAppendingPathComponent:sub];
        NSString *old = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:sub];
        if (![files fileExistsAtPath:path] && [files fileExistsAtPath:old]) [files moveItemAtPath:old toPath:path error:nil];
        else if ([files fileExistsAtPath:old]) [files removeItemAtPath:old error:nil];   // older versions kept these in Documents
    }
    [files createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    return path;
}

#pragma mark - Store discovery

static NSString *lsdContainerCaches(uint64_t kind) {
    void *manager = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!manager) return nil;
    void *(*create)(void) = dlsym(manager, "container_query_create");
    void (*setClass)(void *, uint64_t) = dlsym(manager, "container_query_set_class");
    void (*setIdentifiers)(void *, xpc_object_t) = dlsym(manager, "container_query_set_identifiers");
    void (*setFlags)(void *, uint64_t) = dlsym(manager, "container_query_operation_set_flags");
    void *(*getOne)(void *) = dlsym(manager, "container_query_get_single_result");
    const char *(*getPath)(void *) = dlsym(manager, "container_object_get_path");
    void (*freeQuery)(void *) = dlsym(manager, "container_query_free");
    NSString *path = nil;
    if (create && setClass && setIdentifiers && setFlags && getOne && getPath && freeQuery) {
        void *q = create();
        if (q) {
            setClass(q, kind);
            setIdentifiers(q, xpc_string_create("com.apple.lsd"));
            setFlags(q, 0x100000000ULL); // metadata only, never create
            void *obj = getOne(q);
            const char *raw = obj ? getPath(obj) : NULL;
            if (raw) path = [NSString stringWithUTF8String:raw];
            freeQuery(q);
        }
    }
    dlclose(manager);
    if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
    if (!([path hasPrefix:@"/private/var/containers/Data/System/"] ||
          [path hasPrefix:@"/private/var/mobile/Containers/Data/InternalDaemon/"])) return nil;
    return [path stringByAppendingPathComponent:@"Library/Caches"];
}

typedef NS_ENUM(NSInteger, FDScanOutcome) { FDScanFound, FDScanTimedOut, FDScanExhausted, FDScanUnavailable };

// APFS hands out inode numbers roughly in creation order and lsd rewrites its store regularly,
// so the store sits close to the newest inodes. A fresh temp file gives the current high-water
// mark; scanning downward from just above it reaches the store in well under a second instead
// of walking up from inode 16 (which timed out before 9.5M inodes on iOS 27.3 beta).
static NSArray<NSString *> *inodeScanStoreDirectories(NSMutableString *log, FDScanOutcome *outcome) {
    *outcome = FDScanUnavailable;
    struct statfs volume;
    if (statfs(NSHomeDirectory().fileSystemRepresentation, &volume) != 0) return @[];
    uint64_t top = 0;
    NSString *probe = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    int fd = open(probe.fileSystemRepresentation, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0) top = st.st_ino;
        close(fd);
        unlink(probe.fileSystemRepresentation);
    }
    const uint64_t margin = 262144, fallbackTop = 40000000, afterHit = 262144;
    uint64_t start = top ? top + margin : fallbackTop;
    NSMutableOrderedSet *dirs = [NSMutableOrderedSet orderedSet];
    char path[PATH_MAX];
    NSTimeInterval began = NSProcessInfo.processInfo.systemUptime;
    uint64_t inode = start, stopAt = 16;
    *outcome = FDScanExhausted;
    for (; inode >= stopAt; --inode) {
        if ((inode & 4095) == 0 && NSProcessInfo.processInfo.systemUptime - began > 20.0) {
            *outcome = dirs.count ? FDScanFound : FDScanTimedOut;
            break;
        }
        if (fsgetpath(path, sizeof(path), &volume.f_fsid, inode) <= 0) continue;
        if (!strstr(path, "LaunchServices-") || !strstr(path, "-v2.csstore")) continue;
        NSString *match = [NSString stringWithUTF8String:path];
        if ([match hasPrefix:@"/var/"]) match = [@"/private" stringByAppendingString:match];
        if (!isActiveStoreName(match.lastPathComponent)) continue;
        if (!dirs.count) stopAt = inode > afterHit + 16 ? inode - afterHit : 16; // look a bit further for siblings
        [dirs addObject:match.stringByDeletingLastPathComponent];
    }
    if (dirs.count) *outcome = FDScanFound;
    FDV(log, @"Inode scan down from %llu (probe inode %llu) to %llu in %.2fs: %lu directories%@.\n",
        start, top, inode, NSProcessInfo.processInfo.systemUptime - began, (unsigned long)dirs.count,
        *outcome == FDScanTimedOut ? @", timed out" : @"");
    FDC(log, @"n=%d,%lu,%.1f\n", (int)*outcome, (unsigned long)dirs.count, NSProcessInfo.processInfo.systemUptime - began);
    return dirs.array;
}

// Directories of csstore files mapped into this process (LaunchServices maps the DB for clients).
static NSArray<NSString *> *mappedStoreDirectories(NSMutableString *log) {
    dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_LAZY | RTLD_LOCAL);
    Class proxy = NSClassFromString(@"LSApplicationProxy");
    SEL selector = NSSelectorFromString(@"applicationProxyForIdentifier:");
    if ([proxy respondsToSelector:selector])
        (void)((id (*)(id, SEL, NSString *))objc_msgSend)(proxy, selector, @"com.apple.mobilesafari");
    int (*regionFilename)(int, uint64_t, void *, uint32_t) = dlsym(RTLD_DEFAULT, "proc_regionfilename");
    if (!regionFilename) return @[];
    NSMutableOrderedSet *dirs = [NSMutableOrderedSet orderedSet];
    vm_address_t address = 0;
    for (unsigned i = 0; i < 16384; ++i) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &address, &size, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &count, &object);
        if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
        if (kr != KERN_SUCCESS || !size || UINTPTR_MAX - address < size) break;
        char buffer[PATH_MAX] = {0};
        if (regionFilename(getpid(), address, buffer, sizeof(buffer)) > 0) {
            NSString *path = [NSString stringWithUTF8String:buffer];
            if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
            if (isActiveStoreName(path.lastPathComponent)) [dirs addObject:path.stringByDeletingLastPathComponent];
        }
        address += size;
    }
    FDC(log, @"m=%lu\n", (unsigned long)dirs.count);
    return dirs.array;
}

@interface FDAccess : NSObject
@property (nonatomic) int64_t token;
@property (nonatomic) int dir;
@property (nonatomic, copy) NSString *directory;
@property (nonatomic, copy) NSString *storeName;
@end
@implementation FDAccess
- (void)close {
    if (self.dir >= 0) close(self.dir);
    self.dir = -1;
    FDReleaseGrant(self.token);
    self.token = -1;
}
- (NSString *)storePath { return [self.directory stringByAppendingPathComponent:self.storeName]; }
@end

@implementation FDEngine {
    NSMutableString *_log;
    NSString *_storePath;
    NSLock *_lock;
}

+ (FDEngine *)shared {
    static FDEngine *engine;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ engine = [FDEngine new]; });
    return engine;
}

- (instancetype)init {
    if ((self = [super init])) {
        _log = [NSMutableString string];
        _lock = [NSLock new];
    }
    return self;
}

- (NSString *)storePath { return _storePath; }
- (NSString *)lastLog { return [_log copy]; }

+ (NSString *)deviceModel {
    char model[64] = {0};
    size_t size = sizeof(model);
    if (sysctlbyname("hw.machine", model, &size, NULL, 0) != 0) return @"unknown";
    return [NSString stringWithUTF8String:model];
}

// Opens a sandbox extension for one directory and finds the active store in it.
- (FDAccess *)accessDirectory:(NSString *)directory {
    return [self accessDirectory:directory quiet:NO];
}

- (FDAccess *)accessDirectory:(NSString *)directory quiet:(BOOL)quiet {
    NSString *method = nil;
    int64_t token = FDGrantAccess(directory, &method);
    if (!quiet) { FDV(_log, @"  %@ → token %lld\n", directory, token); FDC(_log, @"a=%d,%@\n", token < 0 ? (int)token : 1, method); }
    if (token < 0) return nil;
    int dir = open(directory.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) {
        if (!quiet) FDC(_log, @"ad=%d\n", errno);
        FDReleaseGrant(token);
        return nil;
    }
    NSArray *names = [NSFileManager.defaultManager contentsOfDirectoryAtPath:directory error:nil];
    NSString *best = nil;
    struct timespec bestTime = {0};
    for (NSString *name in names) {
        if (!isActiveStoreName(name)) continue;
        struct stat st;
        if (fstatat(dir, name.fileSystemRepresentation, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
        FDV(_log, @"    found %@\n", name); FDC(_log, @"sf=%lld\n", (long long)st.st_size);
        if (!best || st.st_mtimespec.tv_sec > bestTime.tv_sec) {
            best = name;
            bestTime = st.st_mtimespec;
        }
    }
    if (!best) {
        close(dir);
        FDReleaseGrant(token);
        return nil;
    }
    FDAccess *access = [FDAccess new];
    access.token = token;
    access.dir = dir;
    access.directory = directory;
    access.storeName = best;
    return access;
}

- (FDAccess *)openStoreAccess:(NSError **)error {
    FDV(_log, @"App Groups entitled: %@ → using %@\n",
        [FDEntitledAppGroups() componentsJoinedByString:@", "] ?: @"-", FDResolvedAppGroup() ?: @"(none)");
    FDC(_log, @"g=%d\n", FDResolvedAppGroup() != nil);
    NSMutableOrderedSet<NSString *> *candidates = [NSMutableOrderedSet orderedSet];
    NSString *saved = [NSUserDefaults.standardUserDefaults stringForKey:kStoreDirKey];
    if (saved) [candidates addObject:saved];
    for (NSNumber *kind in @[@12, @10]) {
        NSString *path = lsdContainerCaches(kind.unsignedLongLongValue);
        FDV(_log, @"lsd container class %@: %@\n", kind, path ?: @"-"); FDC(_log, @"c%@=%d\n", kind, path != nil);
        if (path) [candidates addObject:path];
    }
    [candidates addObjectsFromArray:@[@"/private/var/containers/Data/System/com.apple.lsd/Library/Caches",
                                       @"/private/var/db/lsd"]];
    for (NSString *directory in candidates) {
        FDAccess *access = [self accessDirectory:directory];
        if (access) return [self rememberAccess:access];
    }
    for (NSString *directory in mappedStoreDirectories(_log)) {
        if ([candidates containsObject:directory]) continue;
        [candidates addObject:directory];
        FDAccess *access = [self accessDirectory:directory];
        if (access) return [self rememberAccess:access];
    }
    for (NSString *root in @[@"/private/var/mobile/Containers/Data/InternalDaemon",
                              @"/private/var/containers/Data/System"]) {
        NSString *rootMethod = nil;
        int64_t token = FDGrantAccess(root, &rootMethod);
        FDC(_log, @"rm=%@\n", rootMethod ?: @"-");
        NSError *listError = nil;
        NSArray<NSString *> *names = [NSFileManager.defaultManager contentsOfDirectoryAtPath:root error:&listError];
        FDReleaseGrant(token);
        FDV(_log, @"Root %@: token %lld\n", root, token);
        FDC(_log, @"r=%d,%lu,%ld\n", token < 0 ? (int)token : 1, (unsigned long)names.count, (long)listError.code);
        // Old or foreign containers can hold a copy of the store too: take the one lsd wrote last.
        FDAccess *newest = nil;
        struct timespec newestTime = {0};
        for (NSString *name in names) {
            if (![[NSUUID alloc] initWithUUIDString:name] && ![name hasPrefix:@"com.apple.lsd"]) continue;
            NSString *directory = [[root stringByAppendingPathComponent:name] stringByAppendingPathComponent:@"Library/Caches"];
            if ([candidates containsObject:directory]) continue;
            [candidates addObject:directory];
            FDAccess *access = [self accessDirectory:directory quiet:YES];
            if (!access) continue;
            struct stat st;
            if (fstatat(access.dir, access.storeName.fileSystemRepresentation, &st, AT_SYMLINK_NOFOLLOW) != 0) { [access close]; continue; }
            FDV(_log, @"  store in %@ (modified %ld)\n", name, (long)st.st_mtimespec.tv_sec);
            if (!newest || st.st_mtimespec.tv_sec > newestTime.tv_sec) {
                [newest close];
                newest = access;
                newestTime = st.st_mtimespec;
            } else {
                [access close];
            }
        }
        if (newest) return [self rememberAccess:newest];
    }
    FDScanOutcome outcome;
    NSArray<NSString *> *scanned = inodeScanStoreDirectories(_log, &outcome);
    NSMutableArray<NSString *> *denied = [NSMutableArray array];
    for (NSString *directory in scanned) {
        FDAccess *access = [self accessDirectory:directory];
        if (access) return [self rememberAccess:access];
        [denied addObject:directory];
    }
#if FD_VERBOSE
    NSString *message;
    if (denied.count) {
        message = [NSString stringWithFormat:NSLocalizedString(@"Found the LaunchServices cache but iOS refused access to it (%@).", nil),
                   FDTEXT(denied.firstObject, @"-")];
    } else if (outcome == FDScanTimedOut) {
        message = NSLocalizedString(@"Could not locate the LaunchServices cache: the search timed out before reaching it.", nil);
    } else {
        message = NSLocalizedString(@"Could not locate the LaunchServices cache on this device.", nil);
    }
    if (error) *error = fdError(message);
#else
    if (error) *error = fdErrorCoded(denied.count ? @"E01a" : outcome == FDScanTimedOut ? @"E01b" : @"E01c", 0, nil);
#endif
    return nil;
}

- (FDAccess *)rememberAccess:(FDAccess *)access {
    [NSUserDefaults.standardUserDefaults setObject:access.directory forKey:kStoreDirKey];
    _storePath = access.storePath;
    FDV(_log, @"Using store %@\n", _storePath); FDC(_log, @"u=1\n");
    return access;
}

- (NSData *)readStore:(FDAccess *)access stat:(struct stat *)st error:(NSError **)error {
    int fd = openat(access.dir, access.storeName.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        FDC(_log, @"ro=%d\n", errno);
        if (error) *error = fdErrorCoded(@"E02", 0, [NSString stringWithFormat:NSLocalizedString(@"Could not read the cache (errno %d).", nil), errno]);
        return nil;
    }
    NSData *data = nil;
    if (!fstat(fd, st) && S_ISREG(st->st_mode)) data = readAll(fd, kMaxStore);
    close(fd);
    if (data.length < 0x64 && error) *error = fdErrorCoded(@"E03", 0, NSLocalizedString(@"The cache is empty or too large.", nil));
    return data.length >= 0x64 ? data : nil;
}

- (NSArray<FDAppRecord *> *)loadApps:(NSError **)error {
    [_lock lock];
    @try {
        [_log setString:@""];
        [_log appendFormat:@"iOS %@, %@\n", NSProcessInfo.processInfo.operatingSystemVersionString, FDEngine.deviceModel];
        FDAccess *access = [self openStoreAccess:error];
        if (!access) return nil;
        fdClearStaleLock(access.dir, access.storeName, _log);
        struct stat st;
        NSData *store = [self readStore:access stat:&st error:error];
        BOOL valid = store && fdStoreOpens(access.storePath, NULL);
        [access close];
        if (!store) return nil;
        if (!valid) { FDV(_log, @"Warning: CoreServicesStore did not open the live file.\n"); FDC(_log, @"sv=0\n"); }
        NSArray *apps = parseApps(store, _log);
        if (!apps || apps.count < 3) {
            if (error) *error = fdErrorCoded(@"E04", 0, NSLocalizedString(@"The cache format does not match a verified layout. Nothing was changed.", nil));
            return nil;
        }
        return apps;
    } @finally {
        [_lock unlock];
    }
}

static BOOL validTriple(NSArray *v) {
    if (![v isKindOfClass:NSArray.class] || v.count != 3) return NO;
    for (NSNumber *n in v) if (![n isKindOfClass:NSNumber.class] || n.integerValue < 0 || n.integerValue > 99) return NO;
    return [v[0] integerValue] >= 1;
}

- (NSString *)applyVersions:(NSDictionary<NSString *, NSArray<NSNumber *> *> *)versions dryRun:(BOOL)dryRun error:(NSError **)error {
    [_lock lock];
    FDAccess *access = nil;
    int fd = -1;
    @try {
        [_log setString:@""];
        access = [self openStoreAccess:error];
        if (!access) return nil;
        struct stat before;
        NSData *original = [self readStore:access stat:&before error:error];
        if (!original) return nil;
        if (!fdStoreOpens(access.storePath, NULL)) {
            if (error) *error = fdErrorCoded(@"E05", 0, NSLocalizedString(@"The current cache failed the CoreServicesStore check. Nothing written.", nil));
            return nil;
        }
        NSArray<FDAppRecord *> *apps = parseApps(original, _log);
        if (!apps) {
            if (error) *error = fdErrorCoded(@"E06", 0, NSLocalizedString(@"The cache format does not match. Nothing written.", nil));
            return nil;
        }

        // Build candidate in memory: only the 24-byte SDK triple of selected records.
        NSMutableData *candidate = [original mutableCopy];
        NSMutableArray<FDAppRecord *> *changed = [NSMutableArray array];
        NSMutableString *summary = [NSMutableString string];
        for (FDAppRecord *app in apps) {
            NSArray *target = versions[app.bundleID];
            if (!target) continue;
            if (!validTriple(target)) {
                if (error) *error = fdErrorCoded(@"E07", 0, [NSString stringWithFormat:NSLocalizedString(@"Invalid version for %@.", nil), app.bundleID]);
                return nil;
            }
            uint64_t sdk[3] = {[target[0] unsignedLongLongValue], [target[1] unsignedLongLongValue], [target[2] unsignedLongLongValue]};
            if ((NSInteger)sdk[0] == app.sdkMajor && (NSInteger)sdk[1] == app.sdkMinor && (NSInteger)sdk[2] == app.sdkPatch) continue;
            memcpy((uint8_t *)candidate.mutableBytes + app.sdkOffset, sdk, sizeof(sdk));
            [changed addObject:app];
            [summary appendFormat:@"• %@: %ld.%ld.%ld → %llu.%llu.%llu\n", app.name,
                (long)app.sdkMajor, (long)app.sdkMinor, (long)app.sdkPatch, sdk[0], sdk[1], sdk[2]];
        }
        if (!changed.count) return NSLocalizedString(@"There are no changes to write.", nil);

        // Recompute the store checksum (uint16 at offset 6) via CoreServicesStore.
        NSString *work = documentsPath(@"Work");
        NSString *candidatePath = [work stringByAppendingPathComponent:@"candidate.csstore"];
        if (![candidate writeToFile:candidatePath atomically:YES]) {
            if (error) *error = fdErrorCoded(@"E08", 0, NSLocalizedString(@"Could not write the draft copy.", nil));
            return nil;
        }
        NSError *storeError = nil;
        if (!fdStoreOpens(candidatePath, &storeError)) {
            NSNumber *checksum = storeError.userInfo[@"CalculatedChecksum"];
            if (![checksum isKindOfClass:NSNumber.class] || checksum.unsignedLongLongValue > UINT16_MAX) {
                FDC(_log, @"ck=%ld\n", (long)storeError.code);
                if (error) *error = fdErrorCoded(@"E09", 0, [NSString stringWithFormat:NSLocalizedString(@"Could not compute the checksum (%@ %ld).", nil), storeError.domain, (long)storeError.code]);
                return nil;
            }
            uint16_t value = checksum.unsignedShortValue;
            memcpy((uint8_t *)candidate.mutableBytes + 6, &value, sizeof(value));
            if (![candidate writeToFile:candidatePath atomically:YES] || !fdStoreOpens(candidatePath, NULL)) {
                if (error) *error = fdErrorCoded(@"E10", 0, NSLocalizedString(@"The draft is invalid after the checksum fix. Nothing written.", nil));
                return nil;
            }
        }
        // Verify the candidate's parse yields exactly the requested SDKs and nothing else changed.
        NSMutableIndexSet *allowed = [NSMutableIndexSet indexSetWithIndexesInRange:NSMakeRange(6, 2)];
        for (FDAppRecord *app in changed) [allowed addIndexesInRange:NSMakeRange(app.sdkOffset, 24)];
        const uint8_t *a = original.bytes, *b = candidate.bytes;
        for (NSUInteger i = 0; i < original.length; ++i) {
            if (a[i] != b[i] && ![allowed containsIndex:i]) {
                if (error) *error = fdErrorCoded(@"E11", 0, NSLocalizedString(@"The draft changed bytes outside the allowed fields. Nothing written.", nil));
                return nil;
            }
        }
        NSMutableString *scratch = [NSMutableString string];
        NSArray<FDAppRecord *> *reparsed = parseApps(candidate, scratch);
        if (reparsed.count != apps.count) {
            if (error) *error = fdErrorCoded(@"E12", 0, NSLocalizedString(@"The draft did not parse back correctly. Nothing written.", nil));
            return nil;
        }

        if (dryRun) {
            fd = openat(access.dir, access.storeName.fileSystemRepresentation, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
            int openErrno = fd < 0 ? errno : 0;
            int lockResult = fd >= 0 ? flock(fd, LOCK_EX | LOCK_NB) : -1;
            if (lockResult == 0) flock(fd, LOCK_UN);
            uint16_t oldSum, newSum;
            memcpy(&oldSum, a + 6, 2);
            memcpy(&newSum, b + 6, 2);
            return [NSString stringWithFormat:@"DRY RUN OK (nothing written). open-for-write errno %d, flock %d, protection %d, checksum %04x→%04x\n%@",
                openErrno, lockResult, fd >= 0 ? fcntl(fd, F_GETPROTECTIONCLASS) : -1, oldSum, newSum, summary];
        }

        // Keep a backup copy of the untouched store.
        NSString *backups = documentsPath(@"Backups");
        NSDateFormatter *formatter = [NSDateFormatter new];
        formatter.dateFormat = @"yyyyMMdd-HHmmss";
        NSString *backupName = [NSString stringWithFormat:@"%@-%@", [formatter stringFromDate:NSDate.date], access.storeName];
        [original writeToFile:[backups stringByAppendingPathComponent:backupName] atomically:YES];
        NSArray *old = [[[NSFileManager.defaultManager contentsOfDirectoryAtPath:backups error:nil]
            sortedArrayUsingSelector:@selector(compare:)] mutableCopy];
        for (NSUInteger i = 0; i + 5 < old.count; ++i)
            [NSFileManager.defaultManager removeItemAtPath:[backups stringByAppendingPathComponent:old[i]] error:nil];

        // Write the live store in place.
        fd = openat(access.dir, access.storeName.fileSystemRepresentation, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            FDC(_log, @"wo=%d\n", errno);
            if (error) *error = fdErrorCoded(@"E13", 0, [NSString stringWithFormat:NSLocalizedString(@"iOS did not allow opening the cache for writing (errno %d).", nil), errno]);
            return nil;
        }
        struct stat live;
        if (flock(fd, LOCK_EX | LOCK_NB) != 0 || fstat(fd, &live) || live.st_ino != before.st_ino ||
            live.st_size != (off_t)original.length || ![readAll(fd, kMaxStore) isEqualToData:original]) {
            if (error) *error = fdErrorCoded(@"E14", 1, NSLocalizedString(@"lsd just changed or locked the cache. Please try again.", nil));
            return nil;
        }
        BOOL wrote = YES;
        for (FDAppRecord *app in changed)
            wrote = wrote && pwriteAll(fd, b + app.sdkOffset, 24, (off_t)app.sdkOffset);
        wrote = wrote && pwriteAll(fd, b + 6, 2, 6) && fsync(fd) == 0;
        NSData *after = readAll(fd, kMaxStore);
        BOOL verified = wrote && [after isEqualToData:candidate] && fdStoreOpens(access.storePath, NULL);
        if (!verified) {
            BOOL restored = YES;
            for (FDAppRecord *app in changed)
                restored = restored && pwriteAll(fd, a + app.sdkOffset, 24, (off_t)app.sdkOffset);
            restored = restored && pwriteAll(fd, a + 6, 2, 6) && fsync(fd) == 0 &&
                [readAll(fd, kMaxStore) isEqualToData:original];
            if (error) *error = fdErrorCoded(@"E15", 0, restored ? NSLocalizedString(@"The write could not be verified; the original bytes were restored.", nil) :
                NSLocalizedString(@"The write failed and could not be restored. A backup is in Documents/Backups.", nil));
            return nil;
        }
        FDV(_log, @"Applied, inode %llu.\n", (unsigned long long)live.st_ino); FDC(_log, @"w=%lu\n", (unsigned long)changed.count);
        return [NSString stringWithFormat:NSLocalizedString(@"Wrote and verified %lu app(s):\n%@", nil), (unsigned long)changed.count, summary];
    } @finally {
        if (fd >= 0) close(fd);
        [access close];
        [_lock unlock];
    }
}

#pragma mark - Reload without a restart

static NSData *fdReadStoreAt(int dir, NSString *name, struct stat *st) {
    int fd = openat(dir, name.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return nil;
    NSData *data = (!fstat(fd, st) && S_ISREG(st->st_mode)) ? readAll(fd, kMaxStore) : nil;
    close(fd);
    return data;
}

/// A lock left behind by a run that died half-way would make every later save of lsd fail.
static void fdClearStaleLock(int dir, NSString *name, NSMutableString *log) {
    int fd = openat(dir, name.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (!fstat(fd, &st) && (st.st_flags & UF_IMMUTABLE)) {
        int result = fchflags(fd, st.st_flags & ~UF_IMMUTABLE);
        FDC(log, @"lk=%d\n", result ? errno : 0);
    }
    close(fd);
}

- (NSString *)reloadLaunchServices:(NSError **)error {
    [_lock lock];
    FDAccess *access = nil;
    int fd = -1, token = -1;
    BOOL locked = NO;
    struct stat before = {0};
    @try {
        [_log setString:@""];
        access = [self openStoreAccess:error];
        if (!access) return nil;
        // These markers make lsd rebuild or resync on its next start: never restart it then.
        for (NSString *marker in @[@"com.apple.launchservices.recreate", @"com.apple.LaunchServices.error",
                                   @"com.apple.LaunchServices.dirty", @"com.apple.LaunchServices.syncInterrupted"]) {
            if (faccessat(access.dir, marker.fileSystemRepresentation, F_OK, AT_SYMLINK_NOFOLLOW) == 0) {
                if (error) *error = fdErrorCoded(@"E16", 2, [NSString stringWithFormat:NSLocalizedString(@"lsd has a pending rebuild (%@). Restart the phone instead.", nil), marker]);
                return nil;
            }
        }
        NSData *wanted = fdReadStoreAt(access.dir, access.storeName, &before);
        if (!wanted || !fdStoreOpens(access.storePath, NULL)) {
            if (error) *error = fdErrorCoded(@"E17", 0, NSLocalizedString(@"The current cache failed the CoreServicesStore check. Nothing written.", nil));
            return nil;
        }
        fd = openat(access.dir, access.storeName.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 || fchflags(fd, before.st_flags | UF_IMMUTABLE) != 0) {
            int code = errno;
            FDC(_log, @"l=%d\n", code);
            if (error) *error = fdErrorCoded(@"E18", 2, [NSString stringWithFormat:NSLocalizedString(@"iOS did not allow locking the cache (errno %d). Restart the phone instead.", nil), code]);
            return nil;
        }
        locked = YES;

        // The new lsd posts this right after it has loaded its database.
        int check = 0;
        if (notify_register_check("com.apple.LaunchServices.database", &token) == NOTIFY_STATUS_OK) notify_check(token, &check);
        uint32_t posted = notify_post("AppleLanguagePreferencesChangedNotification");
        FDC(_log, @"np=%u\n", posted);

        BOOL reloaded = NO;
        CFAbsoluteTime start = CFAbsoluteTimeGetCurrent();
        for (int step = 0; step < 80 && !reloaded; ++step) {      // 8 s
            usleep(100 * 1000);
            if (step == 12 || step == 30 || step == 50) {
                // lsd is started on demand: ask it something so the new one comes up.
                dispatch_async(dispatch_get_main_queue(), ^{
                    (void)[UIApplication.sharedApplication canOpenURL:[NSURL URLWithString:@"https://example.com"]];
                });
            }
            if (token >= 0 && notify_check(token, &check) == NOTIFY_STATUS_OK && check) reloaded = YES;
        }
        double seconds = CFAbsoluteTimeGetCurrent() - start;
        fchflags(fd, before.st_flags & ~UF_IMMUTABLE);
        locked = NO;

        struct stat after = {0};
        NSData *now = fdReadStoreAt(access.dir, access.storeName, &after);
        BOOL intact = now && after.st_ino == before.st_ino && [now isEqualToData:wanted];
        NSMutableArray<NSString *> *strays = [NSMutableArray array];
        for (NSString *name in [NSFileManager.defaultManager contentsOfDirectoryAtPath:access.directory error:nil])
            if ([name containsString:@"~)"]) [strays addObject:name];
        FDC(_log, @"rl=%d,%.1f,%d,%d,%lu\n", reloaded, seconds, intact, after.st_ino == before.st_ino, (unsigned long)strays.count);
        if (!intact) {
            if (error) *error = fdErrorCoded(@"E19", 2, NSLocalizedString(@"lsd replaced the cache while it was locked, so the change was lost. Apply again and restart the phone.", nil));
            return nil;
        }
        if (!reloaded) {
            if (error) *error = fdErrorCoded(@"E20", 2, NSLocalizedString(@"lsd did not restart. The change is still on disk: restart the phone to load it.", nil));
            return nil;
        }
        return [NSString stringWithFormat:NSLocalizedString(@"The change was loaded after %.1f s.", nil), seconds];
    } @finally {
        if (locked && fd >= 0) fchflags(fd, before.st_flags & ~UF_IMMUTABLE);
        if (fd >= 0) close(fd);
        if (token >= 0) notify_cancel(token);
        [access close];
        [_lock unlock];
    }
}

- (NSString *)backupSignature {
    NSString *folder = documentsPath(@"Backups");
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    NSFileManager *files = NSFileManager.defaultManager;
    for (NSString *name in [[files contentsOfDirectoryAtPath:folder error:nil] sortedArrayUsingSelector:@selector(compare:)]) {
        NSDictionary *attributes = [files attributesOfItemAtPath:[folder stringByAppendingPathComponent:name] error:nil];
        [parts addObject:[NSString stringWithFormat:@"%@:%llu", name, attributes.fileSize]];
    }
    return [parts componentsJoinedByString:@";"];
}

- (NSDictionary<NSString *, NSArray<NSNumber *> *> *)backupSDKsForContainers:(NSDictionary<NSString *, NSString *> *)containers {
    NSMutableDictionary<NSString *, NSArray<NSNumber *> *> *lowest = [NSMutableDictionary dictionary];
    if (!containers.count) return lowest;
    NSString *folder = documentsPath(@"Backups");
    NSFileManager *files = NSFileManager.defaultManager;
    for (NSString *name in [files contentsOfDirectoryAtPath:folder error:nil]) {
        if (![name hasSuffix:@".csstore"]) continue;
        @autoreleasepool {
            NSString *path = [folder stringByAppendingPathComponent:name];
            NSDictionary *attributes = [files attributesOfItemAtPath:path error:nil];
            if (attributes.fileSize < 0x64 || attributes.fileSize > kMaxStore) continue;
            NSData *store = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
            NSMutableString *scratch = [NSMutableString string];
            NSArray<FDAppRecord *> *apps = store ? parseApps(store, scratch) : nil;
            for (FDAppRecord *app in apps) {
                NSString *container = containers[app.bundleID];
                if (!container || ![container isEqualToString:app.containerUUID]) continue;
                NSArray<NSNumber *> *known = lowest[app.bundleID];
                NSInteger value = app.sdkMajor * 10000 + app.sdkMinor * 100 + app.sdkPatch;
                NSInteger best = known ? known[0].integerValue * 10000 + known[1].integerValue * 100 + known[2].integerValue : NSIntegerMax;
                if (value < best) lowest[app.bundleID] = @[@(app.sdkMajor), @(app.sdkMinor), @(app.sdkPatch)];
            }
        }
    }
    return lowest;
}

+ (BOOL)verbose { return FD_VERBOSE; }

- (NSString *)exportDiagnostics:(NSError **)error {
    if (!FD_VERBOSE) return @"";      // copies the store and a readable report: developer builds only
    [_lock lock];
    @try {
        [_log setString:@""];
        [_log appendFormat:@"iOS %@, %@\n", NSProcessInfo.processInfo.operatingSystemVersionString, FDEngine.deviceModel];
        FDAccess *access = [self openStoreAccess:error];
        if (!access) {
            NSString *folder = documentsPath(@"Diagnostics");
            [_log writeToFile:[folder stringByAppendingPathComponent:@"report.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
            return nil;
        }
        struct stat st;
        NSData *store = [self readStore:access stat:&st error:error];
        NSError *openError = nil;
        BOOL valid = store && fdStoreOpens(access.storePath, &openError);
        [access close];
        FDV(_log, @"Store %@: inode %llu, mode %o, uid %u (%@)\n",
            access.storeName, (unsigned long long)st.st_ino, st.st_mode, st.st_uid, openError.domain);
        FDC(_log, @"s=%lu,%d,%ld\n", (unsigned long)store.length, valid, (long)openError.code);
        NSString *folder = documentsPath(@"Diagnostics");
        if (store) [store writeToFile:[folder stringByAppendingPathComponent:@"store.csstore"] atomically:YES];
        NSArray<FDAppRecord *> *apps = store ? parseApps(store, _log) : nil;
        for (FDAppRecord *app in apps)
            FDV(_log, @"%@\t%@\t%ld.%ld.%ld\t%@\t0x%lx\n", app.bundleID, app.name,
                (long)app.sdkMajor, (long)app.sdkMinor, (long)app.sdkPatch, app.signer, (unsigned long)app.sdkOffset);
        [_log writeToFile:[folder stringByAppendingPathComponent:@"report.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        return [_log copy];
    } @finally {
        [_lock unlock];
    }
}

@end
