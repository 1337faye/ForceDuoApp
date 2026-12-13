#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The App Group this build was actually signed with.
/// Sideloadly / AltStore / SideStore rewrite group IDs (for example
/// `group.com.34306.forceDuo.<TEAMID>`), so the ID is read from the
/// process's own `com.apple.security.application-groups` entitlement
/// instead of being hardcoded. Returns nil when no usable group is present.
NSString *_Nullable FDResolvedAppGroup(void);

/// Every App Group in this process's entitlements (may be empty).
NSArray<NSString *> *FDEntitledAppGroups(void);

/// Opens a sandbox extension for `path`: first with hotd0g (iOS 15.0 - 27.3 RC, needs no App Group),
/// then with worse_query through the resolved App Group (iOS 26 - 27.3 beta 1).
/// Returns a handle >= 0 on success; give it back with FDReleaseGrant().
int64_t FDGrantAccess(NSString *path, NSString *_Nullable *_Nullable method);
void FDReleaseGrant(int64_t handle);

/// Returned for hotd0g grants: the scope lives until the app exits and has nothing to release.
static const int64_t FDPersistentGrant = INT64_MAX;

/// Process arguments; developer builds also read extra test switches from Library/fd-test-args.
NSArray<NSString *> *FDArguments(void);

// FDHotdog.m
int64_t FDHotdogGrant(NSString *path, NSString *_Nullable *_Nullable detail);
NSString *FDHotdogDiagnostic(void);

NSString *FDLastGrantDiagnostic(void);

NS_ASSUME_NONNULL_END
