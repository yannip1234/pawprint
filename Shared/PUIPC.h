#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Modern Unix-domain-socket binary-plist RPC replacing removed NSConnection/Distributed Objects.

typedef NSDictionary * _Nullable (^PUIPCRequestHandler)(NSDictionary *request);

@interface PUIPC : NSObject

+ (nullable NSDictionary *)sendMessage:(NSDictionary *)message
                          toSocketPath:(NSString *)socketPath
                               timeout:(NSTimeInterval)timeoutSeconds
                                 error:(NSError * _Nullable * _Nullable)error;

@end

@interface PUIPCServer : NSObject

@property (nonatomic, copy, readonly) NSString *socketPath;

- (nullable instancetype)initWithSocketPath:(NSString *)socketPath
                                permissions:(mode_t)mode
                                    handler:(PUIPCRequestHandler)handler;

- (BOOL)startWithError:(NSError * _Nullable * _Nullable)error;
- (void)stop;

@end

NS_ASSUME_NONNULL_END
