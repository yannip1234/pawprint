#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Descriptor dictionary keys (matching Pharos Popup 9.0.11 exact keys)
extern NSString * const PUDescName;
extern NSString * const PUDescPrompt;
extern NSString * const PUDescDescription;
extern NSString * const PUDescType;
extern NSString * const PUDescLength;
extern NSString * const PUDescMax;
extern NSString * const PUDescMin;
extern NSString * const PUDescMandatory;
extern NSString * const PUDescDefault;
extern NSString * const PUDescListEntries;
extern NSString * const PUDescSQLListEntries;
extern NSString * const PUDescFlags;
extern NSString * const PUDescHierarchyLevel;
extern NSString * const PUDescAnswer;
extern NSString * const PUDescCCList;
extern NSString * const PUDescCCDesc;
extern NSString * const PUDescSkipped;
extern NSString * const PUDescSkipValidation;
extern NSString * const PUDescExpiryDate;

// Descriptor Type values
extern NSString * const PUTypeString;
extern NSString * const PUTypePhone;
extern NSString * const PUTypeInt;
extern NSString * const PUTypeFloat;
extern NSString * const PUTypeMoney;
extern NSString * const PUTypeList;
extern NSString * const PUTypeSQLList;
extern NSString * const PUTypeCostCenter;
extern NSString * const PUTypeGuest;

// Descriptor flag bitmasks
static const NSInteger PUFlagPassword          = 0x001; // secure text field
static const NSInteger PUFlagConfirmPassword   = 0x002; // require confirm entry
static const NSInteger PUFlagHidden            = 0x010;
static const NSInteger PUFlagNoCommonGroup     = 0x100;

@interface PUClient : NSObject

@property (nonatomic, copy, readonly) NSString *host;
@property (nonatomic, assign, readonly) NSInteger port;
@property (nonatomic, assign, readonly) NSTimeInterval timeout;
@property (nonatomic, copy, nullable) NSString *serverVersion;
@property (nonatomic, copy, nullable) NSData *sessionKey;
@property (nonatomic, copy, readonly, nullable) NSString *localIPAddress;

- (instancetype)initWithHost:(NSString *)host port:(NSInteger)port timeout:(NSTimeInterval)timeout;
- (BOOL)connectWithError:(NSError * _Nullable * _Nullable)error;
- (void)disconnect;

/// Sends a PSPOPUP framed field array and reads/validates the server response.
- (nullable NSArray<NSString *> *)responseArrayForPacketArray:(NSArray<NSString *> *)fields
                                               expectedFields:(NSUInteger)minFields
                                                        error:(NSError * _Nullable * _Nullable)error;

/// Framing helpers exposed for unit testing.
- (nullable NSData *)packetDataFromArray:(NSArray<NSString *> *)fields;
- (nullable NSArray<NSString *> *)fieldArrayFromPacketPayload:(NSData *)payload;

@end

@interface PUJob : NSObject

@property (nonatomic, strong, readonly) PUClient *client;
@property (nonatomic, copy, readonly, nullable) NSString *transactionNumber;
@property (nonatomic, assign, readonly) BOOL allowsLastAnswers;
@property (nonatomic, copy, readonly, nullable) NSString *printServerNetBIOSName;
@property (nonatomic, copy, readonly, nullable) NSString *questionGroupName;
@property (nonatomic, copy, readonly, nullable) NSString *configurationFlags;
@property (nonatomic, assign, readonly) BOOL queueHasNoQuestions;
@property (nonatomic, strong, readonly) NSMutableArray<NSMutableDictionary *> *descriptors;

- (instancetype)initWithClient:(PUClient *)client;

/// Performs GETPUBLICKEY + SETSESSIONKEY (AES-128-CBC encryption for all subsequent Popup packets).
- (BOOL)negotiateSessionKeyWithError:(NSError * _Nullable * _Nullable)error;

/// Performs INITNEWJOB and fetches all question descriptors via GETNEXTDESCRIPTOR.
- (BOOL)initializeJobWithHostName:(NSString *)hostName
                       deviceName:(NSString *)deviceName
                      deviceQueue:(NSString *)deviceQueue
                         userName:(NSString *)userName
                          jobName:(NSString *)jobName
                            error:(NSError * _Nullable * _Nullable)error;

/// Optional Pharos Popup Server queries for SQL lists and Cost Centers.
- (nullable NSArray<NSString *> *)fetchSQLListForQuestion:(NSString *)questionName;
- (nullable NSArray<NSString *> *)findCostCentersMatching:(NSString *)searchString
                                                 forLevel:(NSString *)hierarchyLevel
                                                 userName:(NSString *)userName;
- (BOOL)checkCostCenter:(NSString *)code
               forLevel:(NSString *)hierarchyLevel
               userName:(NSString *)userName;

@end

@interface PUBlockBuilder : NSObject

/// Builds the complete Pharos Popup Block:
/// 32-byte plaintext signature header + RC4-encrypted (jobData + answers + staticNotifyIP + XMLProperties).
+ (NSData *)popupBlockForDescriptors:(NSArray<NSDictionary *> *)descriptors
                            hostName:(NSString *)hostName
                            userName:(NSString *)userName
                             jobName:(NSString *)jobName
                         sidesImaged:(NSInteger)sidesImaged
                              copies:(NSInteger)copies
                     applicationName:(NSString *)applicationName
                      staticNotifyIP:(nullable NSString *)staticNotifyIP;

@end

@interface PUValidator : NSObject

+ (BOOL)validateValue:(NSString *)value
        forDescriptor:(NSDictionary *)descriptor
         errorMessage:(NSString * _Nullable * _Nullable)errorMessage;

@end

@interface PULastAnswersManager : NSObject

+ (instancetype)sharedManager;

- (nullable NSDictionary<NSString *, NSString *> *)savedAnswersForQueueKey:(NSString *)queueKey;
- (void)saveAnswersFromDescriptors:(NSArray<NSDictionary *> *)descriptors forQueueKey:(NSString *)queueKey;
- (BOOL)clearAllSavedAnswersWithError:(NSError * _Nullable * _Nullable)error;
- (NSURL *)cacheFileURL;

@end

NS_ASSUME_NONNULL_END
