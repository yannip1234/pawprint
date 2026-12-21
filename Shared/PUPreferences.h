#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

extern NSString * const kPUPreferencesDomain;
extern NSString * const kPUNotifyPreferencesDomain;
extern NSString * const kPUGlobalPopupPrefsPath;
extern NSString * const kPUGlobalNotifyPrefsPath;

@interface PUPreferences : NSObject

+ (instancetype)sharedPreferences;

- (NSInteger)popupServerPort;
- (NSInteger)popupServerTimeout;
- (NSInteger)popupClientPort;
- (BOOL)showAllCostCenters;
- (NSInteger)lastAnswersPurgeTimeMinutes;
- (BOOL)showCostCenterNotifications;
- (NSInteger)notifyClientPort;

- (nullable NSString *)stringForKey:(NSString *)key inDomain:(NSString *)domain;
- (nullable id)objectForKey:(NSString *)key;

@end

NS_ASSUME_NONNULL_END
