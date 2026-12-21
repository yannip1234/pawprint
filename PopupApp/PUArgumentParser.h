#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface PUArgumentParser : NSObject

@property (nonatomic, copy) NSArray<NSString *> *arguments;
@property (nonatomic, copy) NSDictionary<NSString *, NSString *> *environment;
@property (nonatomic, copy, nullable) NSString *usernameOverride;

+ (instancetype)sharedParser;

- (void)configureWithArguments:(NSArray<NSString *> *)arguments
                   environment:(NSDictionary<NSString *, NSString *> *)environment;

- (NSString *)deviceURI;
- (NSString *)deviceName;      // Server hostname from popup://host/queue
- (NSString *)deviceQueue;     // Queue name from popup://host/queue
- (NSString *)printerName;     // Local CUPS printer name
- (NSString *)hostName;        // Local client hostname
- (NSString *)userName;        // usernameOverride -> signup shared -> argv[2]
- (NSString *)jobName;         // argv[3]
- (NSInteger)copies;           // argv[4] (min 1)
- (NSInteger)sidesImaged;      // Parsed from options or 0
- (NSString *)applicationName; // Parsed from options or "Unknown"
- (NSDictionary<NSString *, NSString *> *)printerOptions;

@end

NS_ASSUME_NONNULL_END
