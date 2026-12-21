#import "PUPreferences.h"

NSString * const kPUPreferencesDomain       = @"com.pharos.popup";
NSString * const kPUNotifyPreferencesDomain = @"com.pharos.notify";
NSString * const kPUGlobalPopupPrefsPath    = @"/Library/Preferences/com.pharos.popup.plist";
NSString * const kPUGlobalNotifyPrefsPath   = @"/Library/Preferences/com.pharos.notify.plist";

@implementation PUPreferences

+ (instancetype)sharedPreferences {
    static PUPreferences *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[PUPreferences alloc] init];
    });
    return inst;
}

- (NSDictionary *)mergedPopupPreferences {
    NSMutableDictionary *merged = [NSMutableDictionary dictionaryWithDictionary:@{
        @"Popup Server Port": @"28203",
        @"Popup Server Timeout": @"30",
        @"Popup Client Port": @"28213",
        @"ShowAllCostcenters": @"0",
        @"LastAnswersPurgeTime": @"0",
        @"ShowCostCenterNotifications": @"1",
    }];

    NSDictionary *global = [NSDictionary dictionaryWithContentsOfFile:kPUGlobalPopupPrefsPath];
    if ([global isKindOfClass:[NSDictionary class]]) {
        [merged addEntriesFromDictionary:global];
    }

    NSDictionary *userDomain = [[NSUserDefaults standardUserDefaults] persistentDomainForName:kPUPreferencesDomain];
    if ([userDomain isKindOfClass:[NSDictionary class]]) {
        [merged addEntriesFromDictionary:userDomain];
    }
    return merged;
}

- (nullable id)objectForKey:(NSString *)key {
    return [self mergedPopupPreferences][key];
}

- (nullable NSString *)stringForKey:(NSString *)key inDomain:(NSString *)domain {
    NSDictionary *dom = [[NSUserDefaults standardUserDefaults] persistentDomainForName:domain];
    id val = dom[key];
    if (!val) {
        NSString *globalPath = [NSString stringWithFormat:@"/Library/Preferences/%@.plist", domain];
        NSDictionary *global = [NSDictionary dictionaryWithContentsOfFile:globalPath];
        val = global[key];
    }
    if ([val isKindOfClass:[NSString class]]) return val;
    if ([val respondsToSelector:@selector(stringValue)]) return [val stringValue];
    return nil;
}

- (NSInteger)popupServerPort {
    id v = [self objectForKey:@"Popup Server Port"];
    NSInteger port = [v respondsToSelector:@selector(integerValue)] ? [v integerValue] : 28203;
    return (port > 0 && port <= 65535) ? port : 28203;
}

- (NSInteger)popupServerTimeout {
    id v = [self objectForKey:@"Popup Server Timeout"];
    NSInteger t = [v respondsToSelector:@selector(integerValue)] ? [v integerValue] : 30;
    return (t > 0) ? t : 30;
}

- (NSInteger)popupClientPort {
    id v = [self objectForKey:@"Popup Client Port"];
    NSInteger port = [v respondsToSelector:@selector(integerValue)] ? [v integerValue] : 28213;
    return (port > 0 && port <= 65535) ? port : 28213;
}

- (BOOL)showAllCostCenters {
    id v = [self objectForKey:@"ShowAllCostcenters"];
    return [v respondsToSelector:@selector(boolValue)] ? [v boolValue] : NO;
}

- (NSInteger)lastAnswersPurgeTimeMinutes {
    id v = [self objectForKey:@"LastAnswersPurgeTime"];
    NSInteger m = [v respondsToSelector:@selector(integerValue)] ? [v integerValue] : 0;
    return (m >= 0) ? m : 0;
}

- (BOOL)showCostCenterNotifications {
    id v = [self objectForKey:@"ShowCostCenterNotifications"];
    return [v respondsToSelector:@selector(boolValue)] ? [v boolValue] : YES;
}

- (NSInteger)notifyClientPort {
    NSDictionary *global = [NSDictionary dictionaryWithContentsOfFile:kPUGlobalNotifyPrefsPath];
    id v = global[@"Notify Client Port"];
    NSInteger port = [v respondsToSelector:@selector(integerValue)] ? [v integerValue] : 28201;
    return (port > 0 && port <= 65535) ? port : 28201;
}

@end
