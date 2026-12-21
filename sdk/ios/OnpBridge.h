#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^OnpConnectCompletion)(BOOL success, NSString * _Nullable error);
typedef void (^OnpMessageCallback)(uint16_t opcode, NSData *payload);

/**
 * High-level iOS Bridge for Opela Nexus Protocol (ONP).
 * Works in native iOS applications, sideloaded IPAs, and injected tweak dynamic libraries (.dylib).
 */
@interface OnpClient : NSObject

@property (nonatomic, readonly) BOOL isConnected;
@property (nonatomic, readonly) BOOL isAuthenticated;

+ (instancetype)sharedClient;

/**
 * Connect to an ONP Gateway via WebSocket (TLS wss:// or ws://).
 * Automatically performs the Handshake SYN/ACK exchange and establishes the cryptographic session.
 */
- (void)connectToURL:(NSURL *)gatewayURL completion:(OnpConnectCompletion)completion;

/**
 * Disconnects and resets session state.
 */
- (void)disconnect;

/**
 * Sends an encrypted ONP message with the specified logical opcode.
 */
- (void)sendOpcode:(uint16_t)logicalOpcode payload:(NSData *)payload completion:(nullable void (^)(NSError * _Nullable error))completion;

/**
 * Registers a handler for incoming decrypted ONP messages.
 */
- (void)onMessageReceived:(OnpMessageCallback)callback;

@end

NS_ASSUME_NONNULL_END
