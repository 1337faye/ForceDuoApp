#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

extern NSErrorDomain const FDErrorDomain;

@interface FDAppRecord : NSObject
@property (nonatomic, copy) NSString *bundleID;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSString *signer;
@property (nonatomic, copy) NSString *containerUUID;
@property (nonatomic, copy) NSString *bundleName;
@property (nonatomic) NSUInteger sdkOffset;
@property (nonatomic) NSInteger sdkMajor;
@property (nonatomic) NSInteger sdkMinor;
@property (nonatomic) NSInteger sdkPatch;
@property (nonatomic, readonly) BOOL storeSigned;
@end

@interface FDEngine : NSObject
@property (class, nonatomic, readonly) FDEngine *shared;
@property (nonatomic, readonly, nullable) NSString *storePath;
@property (nonatomic, readonly) NSString *lastLog;

/// Grants access to the lsd cache with worse_query, reads and parses every user app.
- (nullable NSArray<FDAppRecord *> *)loadApps:(NSError **)error;

/// bundleID -> @[major, minor, patch]. Writes only the SDK fields of those records
/// (and the store checksum), verifies the result, and returns a human-readable summary.
- (nullable NSString *)applyVersions:(NSDictionary<NSString *, NSArray<NSNumber *> *> *)versions
                              dryRun:(BOOL)dryRun
                               error:(NSError **)error;

/// Read-only: copies the active store into Documents/Diagnostics with a layout report.
- (nullable NSString *)exportDiagnostics:(NSError **)error;

/// Lowest SDK each bundle ID had in the backups under Documents/Backups, limited to backups in
/// which the app has the given bundle container UUID (bundleID -> container UUID).
- (NSDictionary<NSString *, NSArray<NSNumber *> *> *)backupSDKsForContainers:(NSDictionary<NSString *, NSString *> *)containers;
/// Names and sizes of the backups, to notice when there is something new to scan.
- (NSString *)backupSignature;

/// Experimental, no restart: makes lsd save, exit and load the cache from disk again while the
/// patched file is locked against lsd's own save. SpringBoard still has to be restarted afterwards.
/// Returns a short report, or nil with an error when the running lsd could not be replaced.
- (nullable NSString *)reloadLaunchServices:(NSError **)error;

/// YES in developer builds (FD_VERBOSE): readable logs and diagnostics are available.
@property (class, nonatomic, readonly) BOOL verbose;

+ (NSString *)deviceModel;
@end

NS_ASSUME_NONNULL_END
